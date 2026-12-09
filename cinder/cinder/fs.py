"""Read-only access to a filesystem tree that may be a live host or a mounted image.

Every path the rest of cinder handles is an *image path* ("/etc/passwd"), interpreted
inside ``Root.base``. Symlinks are resolved by hand so that an absolute link inside a
mounted image ("/etc/foo -> /etc/shadow") points into the image, never at the
examiner's own machine, and no link can climb out of the root.
"""

from __future__ import annotations

import fnmatch
import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

MAX_LINK_HOPS = 40
# Pseudo filesystems: reading them on a live host is either meaningless or can block.
PSEUDO = ("/proc", "/sys", "/dev", "/run")


class OutsideRoot(Exception):
    pass


@dataclass(frozen=True)
class Entry:
    path: str
    st: os.stat_result

    @property
    def is_file(self) -> bool:
        return stat.S_ISREG(self.st.st_mode)

    @property
    def is_dir(self) -> bool:
        return stat.S_ISDIR(self.st.st_mode)

    @property
    def is_link(self) -> bool:
        return stat.S_ISLNK(self.st.st_mode)


def _norm(path: str) -> list[str]:
    parts = []
    for part in PurePosixPath("/" + path).parts[1:]:
        if part == "..":
            if parts:
                parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return parts


def is_pseudo(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in PSEUDO)


class Root:
    def __init__(self, base: str):
        self.base = os.path.realpath(base)
        self.live = self.base == "/"

    def _host(self, parts: list[str]) -> str:
        return os.path.join(self.base, *parts) if parts else self.base

    def resolve(self, path: str, follow_last: bool = True) -> str:
        """Return the host path for an image path, resolving symlinks inside the root."""
        todo = _norm(path)
        done: list[str] = []
        hops = 0
        while todo:
            part = todo.pop(0)
            candidate = [*done, part]
            host = self._host(candidate)
            try:
                st = os.lstat(host)
            except OSError:  # missing, or not ours to look at: no further links can be resolved
                return self._host(candidate + todo)
            if stat.S_ISLNK(st.st_mode) and (todo or follow_last):
                hops += 1
                if hops > MAX_LINK_HOPS:
                    raise OutsideRoot(f"symlink loop at {path}")
                try:
                    target = os.readlink(host)
                except OSError:
                    return self._host(candidate + todo)
                todo = _norm(target if target.startswith("/") else "/".join([*done, target])) + todo
                done = []
            else:
                done = candidate
        return self._host(done)

    def lstat(self, path: str) -> os.stat_result | None:
        try:
            return os.lstat(self.resolve(path, follow_last=False))
        except (OSError, OutsideRoot):
            return None

    def stat(self, path: str) -> os.stat_result | None:
        try:
            return os.lstat(self.resolve(path))
        except (OSError, OutsideRoot):
            return None

    def exists(self, path: str) -> bool:
        return self.stat(path) is not None

    def read_bytes(self, path: str, limit: int = 32 * 1024 * 1024) -> bytes | None:
        """Read a regular file without following a final symlink or opening devices and FIFOs."""
        if self.live and is_pseudo(path):
            return None
        try:
            fd = os.open(self.resolve(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except (OSError, OutsideRoot):
            return None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            chunks, size = [], 0
            while size < limit:
                chunk = os.read(fd, min(1 << 20, limit - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def read_text(self, path: str, limit: int = 32 * 1024 * 1024) -> str | None:
        data = self.read_bytes(path, limit)
        return None if data is None else data.decode("utf-8", "replace")

    def readlink(self, path: str) -> str | None:
        try:
            return os.readlink(self.resolve(path, follow_last=False))
        except (OSError, OutsideRoot):
            return None

    def listdir(self, path: str) -> list[str]:
        if self.live and is_pseudo(path):
            return []
        try:
            return sorted(os.listdir(self.resolve(path)))
        except (OSError, OutsideRoot):
            return []

    def glob(self, pattern: str) -> list[str]:
        """Expand a glob of image paths. ``**`` matches any depth (links are not descended)."""
        results: list[str] = []
        self._glob("/", _norm(pattern), results)
        return sorted(set(results))

    def _glob(self, cur: str, parts: list[str], out: list[str]) -> None:
        if not parts:
            out.append(cur)
            return
        head, rest = parts[0], parts[1:]

        def join(name: str) -> str:
            return f"{cur.rstrip('/')}/{name}"

        if head == "**":
            self._glob(cur, rest, out)
            for name in self.listdir(cur):
                child = join(name)
                st = self.lstat(child)
                if st and stat.S_ISDIR(st.st_mode):
                    self._glob(child, parts, out)
            return
        if any(c in head for c in "*?["):
            for name in self.listdir(cur):
                if fnmatch.fnmatchcase(name, head):
                    child = join(name)
                    if rest or self.lstat(child):
                        self._glob(child, rest, out)
            return
        child = join(head)
        if self.lstat(child) is not None:
            self._glob(child, rest, out)

    def walk(self, top: str, max_entries: int = 500_000) -> Iterator[Entry]:
        """Yield every entry under ``top`` without following symlinks or crossing into pseudo filesystems."""
        stack = [top]
        seen = 0
        while stack:
            directory = stack.pop()
            if self.live and is_pseudo(directory):
                continue
            for name in self.listdir(directory):
                path = f"{directory.rstrip('/')}/{name}"
                st = self.lstat(path)
                if st is None:
                    continue
                seen += 1
                if seen > max_entries:
                    return
                yield Entry(path, st)
                if stat.S_ISDIR(st.st_mode):
                    stack.append(path)

    def home_dirs(self) -> list[str]:
        """Home directories from /etc/passwd plus anything under /home and /root."""
        homes = {"/root"}
        text = self.read_text("/etc/passwd") or ""
        for line in text.splitlines():
            fields = line.split(":")
            if len(fields) >= 7 and fields[5].startswith("/") and fields[5] not in ("/", "/nonexistent"):
                homes.add(fields[5])
        homes.update(f"/home/{name}" for name in self.listdir("/home"))
        return sorted(h for h in homes if (st := self.stat(h)) and stat.S_ISDIR(st.st_mode))
