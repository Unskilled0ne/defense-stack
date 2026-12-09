"""Merge filesystem timestamps, authentication records and package-manager history into one timeline."""

from __future__ import annotations

import csv
import re
import stat
from datetime import UTC, datetime

from . import logs
from .artifacts import collectable
from .fs import Root
from .model import Event, Finding

DPKG_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade|remove|purge) (\S+) (\S+)(?: (\S+))?")
PACMAN_LINE = re.compile(
    r"^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4})\] \[ALPM\] (installed|upgraded|removed|downgraded) (\S+) \((.*)\)"
)
APT_START = re.compile(r"^Start-Date: (\d{4}-\d\d-\d\d\s+\d\d:\d\d:\d\d)")
APT_CMD = re.compile(r"^Commandline: (.*)")


def _file_events(root: Root, paths) -> list[Event]:
    out = []
    for path in paths:
        st = root.lstat(path)
        if st is None:
            continue
        kind = "link" if stat.S_ISLNK(st.st_mode) else "file"
        detail = f"{stat.filemode(st.st_mode)} uid={st.st_uid} size={st.st_size}"
        out.append(Event(st.st_mtime, "fs", f"{kind}-modified", path, detail))
        if int(st.st_ctime) != int(st.st_mtime):
            out.append(Event(st.st_ctime, "fs", f"{kind}-changed", path, detail))
    return out


def _package_events(root: Root) -> list[Event]:
    out = []
    for path in root.glob("/var/log/dpkg.log*"):
        for line in (logs._read_log(root, path) or "").splitlines():
            if m := DPKG_LINE.match(line):
                ts = datetime.strptime(m[1], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC).timestamp()
                out.append(
                    Event(
                        ts, "dpkg", f"package-{m[2]}", m[3], " -> ".join(v for v in (m[4], m[5]) if v and v != "<none>")
                    )
                )
    for line in (root.read_text("/var/log/pacman.log") or "").splitlines():
        if m := PACMAN_LINE.match(line):
            ts = datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S%z").timestamp()
            out.append(Event(ts, "pacman", f"package-{m[2]}", m[3], m[4]))
    for path in root.glob("/var/log/apt/history.log*"):
        start = None
        for line in (logs._read_log(root, path) or "").splitlines():
            if m := APT_START.match(line):
                start = datetime.strptime(" ".join(m[1].split()), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC).timestamp()
            elif (m := APT_CMD.match(line)) and start is not None:
                out.append(Event(start, "apt", "apt-command", m[1]))
    return out


def build(root: Root, findings: list[Finding], records: list[logs.AuthRecord] | None = None) -> list[Event]:
    paths = set(collectable(root))
    paths.update(f.path for f in findings if f.path and f.path.startswith("/") and not f.path.startswith("/var/log/"))
    events = _file_events(root, sorted(paths))
    if records is None:
        records = logs.parse_auth(root)
    events += logs.events(records)
    for path in root.glob("/var/log/wtmp*") + root.glob("/var/log/btmp*"):
        events += logs.parse_utmp(root, path)
    events += _package_events(root)
    flagged = {f.path: f for f in findings if f.path and f.severity in ("critical", "high")}
    for event in events:
        if event.source == "fs" and event.subject in flagged:
            event.detail += f" [{flagged[event.subject].rule}]"
    events.sort(key=lambda e: (e.ts, e.source, e.subject))
    return events


def window(events: list[Event], since: float | None, until: float | None) -> list[Event]:
    return [e for e in events if (since is None or e.ts >= since) and (until is None or e.ts <= until)]


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def write_csv(events: list[Event], path) -> None:
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["timestamp_utc", "source", "event", "subject", "detail"])
        for e in events:
            w.writerow([iso(e.ts), e.source, e.kind, e.subject, e.detail])
