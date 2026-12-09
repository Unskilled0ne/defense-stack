"""Package-database verification: which files a package owns, and whether they still match.

Reads the package manager's own records from inside the root (never the examiner's), so
it works on a mounted image as well as a live host. Supports dpkg (Debian, Ubuntu) and
pacman (Arch). Only executable code is hash-checked: configuration files are expected to
change.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import re
from dataclasses import dataclass, field

from .fs import Root

CODE_DIRS = (
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/lib/security/",
    "/lib64/security/",
    "/usr/lib/security/",
    "/usr/lib64/security/",
    "/lib/x86_64-linux-gnu/security/",
    "/usr/lib/x86_64-linux-gnu/security/",
    "/lib/aarch64-linux-gnu/security/",
    "/usr/lib/aarch64-linux-gnu/security/",
)
MAX_HASH_BYTES = 256 * 1024 * 1024


@dataclass
class PackageDB:
    manager: str | None = None
    owned: set[str] = field(default_factory=set)  # canonical host paths
    digests: dict[str, tuple[str, str, str]] = field(default_factory=dict)  # image path -> (algo, digest, package)
    canon: Canon | None = field(default=None, repr=False)

    @property
    def available(self) -> bool:
        return self.manager is not None


class Canon:
    """Resolve image paths to host paths, memoising directory resolution (merged /usr makes this matter)."""

    def __init__(self, root: Root):
        self.root = root
        self._dirs: dict[str, str] = {}

    def __call__(self, path: str) -> str:
        parent, _, name = path.rstrip("/").rpartition("/")
        parent = parent or "/"
        if parent not in self._dirs:
            self._dirs[parent] = self.root.resolve(parent)
        return os.path.join(self._dirs[parent], name)


def _in_code_dir(path: str) -> bool:
    return path.startswith(CODE_DIRS)


def _load_dpkg(root: Root, canon: Canon, db: PackageDB) -> None:
    info = "/var/lib/dpkg/info"
    for name in root.listdir(info):
        package = name.rsplit(".", 1)[0].split(":")[0]
        if name.endswith(".list"):
            for line in (root.read_text(f"{info}/{name}") or "").splitlines():
                if line.startswith("/") and line != "/.":
                    db.owned.add(canon(line))
        elif name.endswith(".md5sums"):
            for line in (root.read_text(f"{info}/{name}") or "").splitlines():
                digest, _, rel = line.partition("  ")
                path = "/" + rel.strip()
                if rel and _in_code_dir(path):
                    db.digests[path] = ("md5", digest.strip(), package)


_MTREE_ESC = re.compile(r"\\([0-7]{3})")


def _load_pacman(root: Root, canon: Canon, db: PackageDB) -> None:
    local = "/var/lib/pacman/local"
    for entry in root.listdir(local):
        package = entry.rsplit("-", 2)[0]
        files = root.read_text(f"{local}/{entry}/files") or ""
        in_files = False
        for line in files.splitlines():
            if line.startswith("%"):
                in_files = line == "%FILES%"
                continue
            if in_files and line and not line.endswith("/"):
                db.owned.add(canon("/" + line))
        raw = root.read_bytes(f"{local}/{entry}/mtree")
        if not raw:
            continue
        try:
            text = gzip.decompress(raw).decode("utf-8", "replace")
        except (OSError, EOFError):
            continue
        for line in text.splitlines():
            if not line.startswith("./") or "sha256digest=" not in line:
                continue
            name, *attrs = line.split()
            path = _MTREE_ESC.sub(lambda m: chr(int(m.group(1), 8)), name[1:])
            if not _in_code_dir(path):
                continue
            for attr in attrs:
                if attr.startswith("sha256digest="):
                    db.digests[path] = ("sha256", attr.split("=", 1)[1], package)


def load(root: Root) -> PackageDB:
    canon = Canon(root)
    db = PackageDB(canon=canon)
    if root.listdir("/var/lib/dpkg/info"):
        db.manager = "dpkg"
        _load_dpkg(root, canon, db)
    elif root.listdir("/var/lib/pacman/local"):
        db.manager = "pacman"
        _load_pacman(root, canon, db)
    return db


def owns(db: PackageDB, root: Root, path: str) -> bool:
    return (db.canon or Canon(root))(path) in db.owned


def file_digest(root: Root, path: str, algo: str) -> str | None:
    data = root.read_bytes(path, MAX_HASH_BYTES)
    if data is None:
        return None
    return hashlib.new(algo, data, usedforsecurity=False).hexdigest()


@dataclass
class Mismatch:
    path: str
    package: str
    algo: str
    expected: str
    actual: str


def verify(root: Root, db: PackageDB) -> tuple[list[Mismatch], int]:
    """Hash every package-owned executable and return the ones that differ, plus how many were checked."""
    mismatches: list[Mismatch] = []
    checked = 0
    seen: set[str] = set()
    canon = db.canon or Canon(root)
    for path, (algo, expected, package) in sorted(db.digests.items()):
        host = canon(path)
        if host in seen:
            continue
        seen.add(host)
        st = root.lstat(path)
        if st is None or (st.st_mode & 0o170000) != 0o100000:
            continue
        actual = file_digest(root, path, algo)
        if actual is None:
            continue
        checked += 1
        if actual != expected:
            mismatches.append(Mismatch(path, package, algo, expected, actual))
    return mismatches, checked
