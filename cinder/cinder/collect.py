"""Evidence acquisition: copy artifacts into a hashed, tamper-evident bundle with a custody record.

Bundle layout (a gzip'd tar):

    custody.json      who, when, where, how; SHA-256 of manifest.json
    manifest.json     one entry per artifact: image path, SHA-256, size, mode, owner, timestamps
    artifacts/<path>  the artifact bytes, at their image path

Nothing on the source is written to. Password hashes in /etc/shadow and /etc/gshadow are
replaced by their algorithm marker before they enter the bundle (the manifest records
both the original and stored digest), so a bundle can be shared without leaking
crackable hashes.
"""

from __future__ import annotations

import getpass
import hashlib
import io
import json
import os
import platform
import re
import socket
import stat
import sys
import tarfile
import time
from pathlib import Path

from . import __version__
from .artifacts import collectable
from .fs import Root
from .timeline import iso

REDACT = ("/etc/shadow", "/etc/gshadow")
MAX_ARTIFACT = 256 * 1024 * 1024
HASH_FIELD = re.compile(r"^(\$[^$]+\$).*$")


def redact_shadow(data: bytes) -> bytes:
    out = []
    for line in data.decode("utf-8", "replace").splitlines():
        fields = line.split(":")
        if len(fields) >= 2 and fields[1] and fields[1][0] not in "!*":
            m = HASH_FIELD.match(fields[1])
            fields[1] = f"{m[1] if m else ''}<redacted>"
        elif len(fields) >= 2 and fields[1].startswith("!") and len(fields[1]) > 2:
            fields[1] = "!<redacted>"
        out.append(":".join(fields))
    return ("\n".join(out) + "\n").encode()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _add(tar: tarfile.TarFile, name: str, data: bytes, mtime: float) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = int(mtime)
    info.mode = 0o600
    tar.addfile(info, io.BytesIO(data))


def collect(root: Root, out: Path, case: str, examiner: str | None = None) -> dict:
    started = time.time()
    entries = []
    skipped = []
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for path, location in sorted(collectable(root).items()):
            st = root.lstat(path)
            if st is None:
                continue
            meta = {
                "path": path,
                "category": location.name,
                "mode": stat.filemode(st.st_mode),
                "uid": st.st_uid,
                "gid": st.st_gid,
                "size": st.st_size,
                "mtime": iso(st.st_mtime),
                "atime": iso(st.st_atime),
                "ctime": iso(st.st_ctime),
            }
            if stat.S_ISLNK(st.st_mode):
                meta["link_target"] = root.readlink(path)
                entries.append(meta)
                continue
            data = root.read_bytes(path, MAX_ARTIFACT + 1)
            if data is None:
                skipped.append({"path": path, "reason": "unreadable"})
                continue
            if len(data) > MAX_ARTIFACT:
                skipped.append({"path": path, "reason": f"larger than {MAX_ARTIFACT} bytes"})
                continue
            meta["sha256"] = _sha256(data)
            if path in REDACT:
                data = redact_shadow(data)
                meta["transform"] = "password-hashes-redacted"
                meta["stored_sha256"] = _sha256(data)
            _add(tar, "artifacts" + path, data, st.st_mtime)
            entries.append(meta)
        manifest = json.dumps({"artifacts": entries, "skipped": skipped}, indent=2).encode()
        _add(tar, "manifest.json", manifest, time.time())
        custody = {
            "case": case,
            "tool": f"cinder {__version__}",
            "examiner": examiner or getpass.getuser(),
            "collected_on": socket.gethostname(),
            "source_root": root.base,
            "source_mode": "live" if root.live else "mounted image or directory",
            "source_hostname": (root.read_text("/etc/hostname") or "").strip() or None,
            "command": " ".join(sys.argv),
            "python": platform.python_version(),
            "started_utc": iso(started),
            "finished_utc": iso(time.time()),
            "artifact_count": len([e for e in entries if "sha256" in e]),
            "manifest_sha256": _sha256(manifest),
        }
        _add(tar, "custody.json", json.dumps(custody, indent=2).encode(), time.time())
    digest = _sha256(out.read_bytes())
    sidecar = out.with_name(out.name + ".sha256")
    sidecar.write_text(f"{digest}  {out.name}\n")
    os.chmod(sidecar, 0o600)
    custody["bundle_sha256"] = digest
    return custody


def verify(bundle: Path) -> list[str]:
    """Return a list of problems; empty means every artifact matches the manifest and the manifest matches custody."""
    problems = []
    sidecar = bundle.with_name(bundle.name + ".sha256")
    if sidecar.exists():
        expected = sidecar.read_text().split()[0]
        if _sha256(bundle.read_bytes()) != expected:
            problems.append("bundle digest does not match its .sha256 file")
    with tarfile.open(bundle, "r:gz") as tar:
        members = {m.name: m for m in tar.getmembers()}

        def read(name):
            f = tar.extractfile(members[name]) if name in members else None
            return f.read() if f else None

        manifest_raw, custody_raw = read("manifest.json"), read("custody.json")
        if manifest_raw is None or custody_raw is None:
            return [*problems, "manifest.json or custody.json missing"]
        if _sha256(manifest_raw) != json.loads(custody_raw)["manifest_sha256"]:
            problems.append("manifest.json does not match the digest in custody.json")
        listed = set()
        for entry in json.loads(manifest_raw)["artifacts"]:
            if "sha256" not in entry:
                continue
            name = "artifacts" + entry["path"]
            listed.add(name)
            data = read(name)
            want = entry.get("stored_sha256", entry["sha256"])
            if data is None:
                problems.append(f"missing from bundle: {entry['path']}")
            elif _sha256(data) != want:
                problems.append(f"altered: {entry['path']}")
        extra = sorted(n for n in members if n.startswith("artifacts/") and n not in listed)
        problems += [f"not in manifest: {n[len('artifacts') :]}" for n in extra]
    return problems


def extract(bundle: Path, dest: Path) -> Root:
    """Unpack a bundle's artifacts for offline hunting. Uses tarfile's data filter: no links out, no devices."""
    with tarfile.open(bundle, "r:gz") as tar:
        members = [m for m in tar.getmembers() if m.name.startswith("artifacts/")]
        tar.extractall(dest, members=members, filter="data")
    return Root(str(dest / "artifacts"))
