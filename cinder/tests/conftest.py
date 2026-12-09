from __future__ import annotations

import os
import pathlib

import pytest

from cinder.fs import Root


class Tree:
    """Build a fake filesystem root for a test."""

    def __init__(self, base: pathlib.Path):
        self.base = base

    def file(self, path: str, content: str | bytes = "", mode: int = 0o644, mtime: float | None = None) -> pathlib.Path:
        target = self.base / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode() if isinstance(content, str) else content)
        os.chmod(target, mode)
        if mtime is not None:
            os.utime(target, (mtime, mtime))
        return target

    def link(self, path: str, target: str) -> None:
        link = self.base / path.lstrip("/")
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target)

    def dir(self, path: str) -> None:
        (self.base / path.lstrip("/")).mkdir(parents=True, exist_ok=True)

    @property
    def root(self) -> Root:
        return Root(str(self.base))


@pytest.fixture
def tree(tmp_path) -> Tree:
    t = Tree(tmp_path / "root")
    t.dir("/")
    t.file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\n")
    t.dir("/root")
    t.dir("/home/user")
    return t
