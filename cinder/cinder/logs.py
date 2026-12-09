"""Authentication evidence: syslog-style auth logs and the binary utmp records (wtmp, btmp)."""

from __future__ import annotations

import gzip
import ipaddress
import re
import struct
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone

from .fs import Root
from .model import Event, Finding

MONTHS = {
    m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)
}
SYSLOG_TS = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+(?P<msg>.*)$"
)
ISO_TS = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+(?P<host>\S+)\s+(?P<msg>.*)$"
)

PATTERNS = [
    (
        "ssh-failed",
        re.compile(r"sshd\[\d+\]: Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"),
    ),
    ("ssh-invalid-user", re.compile(r"sshd\[\d+\]: Invalid user (?P<user>\S*) from (?P<ip>\S+)")),
    ("ssh-accepted", re.compile(r"sshd\[\d+\]: Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)")),
    ("sudo", re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : .*?COMMAND=(?P<command>.*)$")),
    (
        "sudo-failed",
        re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : .*?(?:incorrect password attempts|authentication failure)"),
    ),
    ("user-added", re.compile(r"useradd\[\d+\]: new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")),
    (
        "group-member-added",
        re.compile(r"usermod\[\d+\]: add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"),
    ),
    ("user-modified", re.compile(r"usermod\[\d+\]: (?P<what>.+?) '?(?P<user>[\w.-]+)'?(?: to | from |$)")),
    ("password-changed", re.compile(r"(?:passwd|chpasswd)\[\d+\]: .*password changed for (?P<user>\S+)")),
    (
        "su",
        re.compile(r"\bsu(?:\[\d+\])?: .*session opened for user (?P<target>\S+?)(?:\(uid=\d+\))? by (?P<user>\S*)"),
    ),
]
BRUTE_FORCE_THRESHOLD = 10
PRIVILEGED_GROUPS = {"root", "sudo", "wheel", "admin", "adm", "docker", "lxd", "disk", "shadow"}


@dataclass
class AuthRecord:
    ts: float
    kind: str
    fields: dict
    source: str
    line: int


def _read_log(root: Root, path: str) -> str | None:
    data = root.read_bytes(path, 256 * 1024 * 1024)
    if data is None:
        return None
    if path.endswith(".gz") or data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)
        except (OSError, EOFError):
            return None
    return data.decode("utf-8", "replace")


def _syslog_time(m: re.Match, anchor: datetime) -> float:
    """Syslog lines carry no year. Take it from the file's mtime, stepping back a year when the month is later."""
    month, day = MONTHS[m["mon"]], int(m["day"])
    hh, mm, ss = (int(x) for x in m["time"].split(":"))
    for year in (anchor.year, anchor.year - 1):
        try:
            when = datetime(year, month, day, hh, mm, ss, tzinfo=anchor.tzinfo)
        except ValueError:  # Feb 29 in a non-leap year
            continue
        if when - anchor <= timedelta(days=2):
            return when.timestamp()
    return 0.0


def parse_auth(root: Root, tz: timezone = UTC) -> list[AuthRecord]:
    records: list[AuthRecord] = []
    paths = root.glob("/var/log/auth.log*") + root.glob("/var/log/secure*")
    for path in paths:
        text = _read_log(root, path)
        st = root.stat(path)
        if text is None or st is None:
            continue
        anchor = datetime.fromtimestamp(st.st_mtime, tz)
        for number, raw in enumerate(text.splitlines(), 1):
            if m := ISO_TS.match(raw):
                try:
                    ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00"))
                except ValueError:
                    continue
                ts_value = (ts if ts.tzinfo else ts.replace(tzinfo=tz)).timestamp()
                msg = m["msg"]
            elif m := SYSLOG_TS.match(raw):
                ts_value = _syslog_time(m, anchor)
                msg = m["msg"]
            else:
                continue
            for kind, pattern in PATTERNS:
                if hit := pattern.search(msg):
                    records.append(AuthRecord(ts_value, kind, hit.groupdict(), path, number))
                    break
    records.sort(key=lambda r: r.ts)
    return records


UTMP = struct.Struct("<hhi32s4s32s256shhiii4i20s")
UT_TYPES = {1: "run-level", 2: "boot", 6: "login-prompt", 7: "login", 8: "logout"}


def parse_utmp(root: Root, path: str) -> list[Event]:
    data = root.read_bytes(path, 256 * 1024 * 1024)
    if not data:
        return []
    events = []
    failed = "btmp" in path
    for offset in range(0, len(data) - UTMP.size + 1, UTMP.size):
        rec = UTMP.unpack_from(data, offset)
        ut_type, line, user, host, sec = rec[0], rec[3], rec[5], rec[6], rec[10]
        if ut_type not in (2, 7, 8) and not failed:
            continue

        def s(b):
            return b.split(b"\0", 1)[0].decode("utf-8", "replace")

        kind = "login-failed" if failed else UT_TYPES.get(ut_type, str(ut_type))
        subject = s(user) or ("system" if ut_type == 2 else "")
        detail = " ".join(x for x in (s(line), f"from {s(host)}" if s(host) else "") if x)
        events.append(Event(float(sec), path.rsplit("/", 1)[-1], kind, subject, detail))
    return events


def _public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def events(records: list[AuthRecord]) -> list[Event]:
    out = []
    for r in records:
        f = r.fields
        subject = f.get("user") or f.get("target") or ""
        detail = ", ".join(f"{k}={v}" for k, v in f.items() if k != "user" and v)
        out.append(Event(r.ts, r.source.rsplit("/", 1)[-1], r.kind, subject, detail))
    return out


def findings(records: list[AuthRecord]) -> list[Finding]:
    out: list[Finding] = []
    failures: dict[str, int] = defaultdict(int)
    failed_users: dict[str, set] = defaultdict(set)
    reported: set[tuple] = set()
    for r in records:
        f = r.fields
        if r.kind in ("ssh-failed", "ssh-invalid-user"):
            failures[f["ip"]] += 1
            failed_users[f["ip"]].add(f.get("user", ""))
        elif r.kind == "ssh-accepted":
            ip, user = f["ip"], f["user"]
            if failures[ip] >= BRUTE_FORCE_THRESHOLD and (ip, user) not in reported:
                reported.add((ip, user))
                out.append(
                    Finding(
                        "CIN-L001",
                        "Successful SSH login after a password-guessing run from the same address",
                        "critical" if f.get("method") == "password" else "high",
                        ["T1110.001", "T1078"],
                        r.source,
                        r.line,
                        f"{user} accepted ({f.get('method')}) from {ip} after {failures[ip]} failures",
                        f"{len(failed_users[ip])} distinct usernames tried",
                    )
                )
            elif user == "root" and f.get("method") == "password" and _public(ip) and ("root", ip) not in reported:
                reported.add(("root", ip))
                out.append(
                    Finding(
                        "CIN-L002",
                        "Root logged in over SSH with a password from a public address",
                        "medium",
                        ["T1078.003", "T1021.004"],
                        r.source,
                        r.line,
                        f"root from {ip}",
                    )
                )
        elif r.kind == "user-added":
            out.append(
                Finding(
                    "CIN-L003",
                    "Local account created",
                    "critical" if f.get("uid") == "0" else "medium",
                    ["T1136.001"],
                    r.source,
                    r.line,
                    f"{f['user']} (uid {f.get('uid')})",
                )
            )
        elif r.kind == "group-member-added" and f.get("group") in PRIVILEGED_GROUPS:
            out.append(
                Finding(
                    "CIN-L004",
                    "Account added to a privileged group",
                    "high",
                    ["T1098"],
                    r.source,
                    r.line,
                    f"{f['user']} -> {f['group']}",
                )
            )
    noisy = {ip: n for ip, n in failures.items() if n >= BRUTE_FORCE_THRESHOLD}
    if noisy:
        top = sorted(noisy.items(), key=lambda kv: -kv[1])[:10]
        out.append(
            Finding(
                "CIN-L005",
                "SSH password guessing",
                "low",
                ["T1110.001"],
                evidence=", ".join(f"{ip} ({n})" for ip, n in top),
                detail=f"{len(noisy)} source addresses with {BRUTE_FORCE_THRESHOLD}+ failures",
            )
        )
    return out
