"""Persistence and compromise checks over a root, each finding mapped to MITRE ATT&CK."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from importlib import resources

import yaml

from . import integrity, logs
from .artifacts import LOCATIONS, expand
from .fs import Root
from .model import Finding

TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
INTERACTIVE_SHELLS = (
    "/bin/sh",
    "/bin/bash",
    "/bin/zsh",
    "/bin/dash",
    "/bin/ksh",
    "/bin/fish",
    "/usr/bin/bash",
    "/usr/bin/zsh",
    "/usr/bin/sh",
    "/usr/bin/fish",
)
# Separate partitions that are still part of this host and are walked even across a device boundary.
SYSTEM_MOUNTS = ("/home", "/boot", "/var", "/usr", "/opt", "/srv", "/tmp", "/root", "/efi", "/nix")
WALK_SKIP = (
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/lib/docker",
    "/var/lib/containers",
    "/snap",
    "/nix/store",
    "/var/cache",
)


@dataclass
class Indicator:
    id: str
    title: str
    severity: str
    techniques: list[str]
    scope: list[str]
    regex: re.Pattern


@dataclass
class Result:
    findings: list[Finding] = field(default_factory=list)
    coverage: dict[str, str] = field(default_factory=dict)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)


def load_indicators() -> list[Indicator]:
    raw = yaml.safe_load(resources.files("cinder").joinpath("rules/indicators.yaml").read_text())
    return [
        Indicator(r["id"], r["title"], r["severity"], r["techniques"], r["scope"], re.compile(r["regex"])) for r in raw
    ]


def _lines(root: Root, path: str):
    text = root.read_text(path, 8 * 1024 * 1024)
    if text is None:
        return
    yield from enumerate(text.splitlines(), 1)


def _clip(text: str, n: int = 240) -> str:
    text = text.strip()
    return text if len(text) <= n else text[: n - 1] + "…"


def check_indicators(root: Root, result: Result, indicators: list[Indicator]) -> None:
    scanned = 0
    seen: set[str] = set()  # real files already scanned: a .wants/ link or /bin -> /usr/bin must not double-report
    for location in LOCATIONS:
        scope = "persistence" if location.persistence else ("history" if location.name == "history" else None)
        if scope is None:
            continue
        active = [i for i in indicators if scope in i.scope]
        for path in expand(root, location):
            st = root.stat(path)
            if st is None or not stat.S_ISREG(st.st_mode):
                continue
            real = root.resolve(path)
            if real in seen:
                continue
            seen.add(real)
            scanned += 1
            for number, line in _lines(root, path):
                if scope == "persistence" and line.lstrip().startswith(("#", ";", "//")):
                    continue
                for ind in active:
                    if ind.regex.search(line):
                        techniques = list(
                            dict.fromkeys([*ind.techniques, *([location.technique] if location.technique else [])])
                        )
                        result.add(
                            Finding(
                                ind.id,
                                ind.title,
                                ind.severity,
                                techniques,
                                path,
                                number,
                                _clip(line),
                                tags=[location.name],
                            )
                        )
    result.coverage["indicators"] = f"{len(indicators)} indicators over {scanned} persistence and history files"


def _passwd(root: Root) -> list[list[str]]:
    rows = []
    for line in (root.read_text("/etc/passwd") or "").splitlines():
        fields = line.split(":")
        if len(fields) == 7 and not line.startswith("#"):
            rows.append(fields)
    return rows


def _shadow(root: Root) -> dict[str, str]:
    out = {}
    for line in (root.read_text("/etc/shadow") or "").splitlines():
        fields = line.split(":")
        if len(fields) >= 2:
            out[fields[0]] = fields[1]
    return out


def check_accounts(root: Root, result: Result) -> None:
    rows = _passwd(root)
    if not rows:
        result.coverage["accounts"] = "skipped: no /etc/passwd"
        return
    shadow = _shadow(root)
    uids: dict[str, list[str]] = {}
    for name, pw, uid, _gid, _gecos, home, shell in rows:
        uids.setdefault(uid, []).append(name)
        interactive = shell in INTERACTIVE_SHELLS
        if uid == "0" and name != "root":
            result.add(
                Finding(
                    "CIN-A001",
                    "Non-root account with UID 0",
                    "critical",
                    ["T1136.001", "T1078.003"],
                    "/etc/passwd",
                    evidence=f"{name}:x:0 home={home} shell={shell}",
                )
            )
        secret = shadow.get(name, pw if pw not in ("x", "*") else None)
        if secret == "" and interactive:
            result.add(
                Finding(
                    "CIN-A002",
                    "Account with an empty password and a login shell",
                    "high",
                    ["T1078.003"],
                    "/etc/shadow" if name in shadow else "/etc/passwd",
                    evidence=name,
                )
            )
        if pw not in ("x", "*", "!", "") and not pw.startswith("!"):
            result.add(
                Finding(
                    "CIN-A003",
                    "Password hash stored in world-readable /etc/passwd",
                    "high",
                    ["T1136.001"],
                    "/etc/passwd",
                    evidence=name,
                )
            )
        has_password = bool(secret) and not secret.startswith(("!", "*"))
        if uid.isdigit() and 0 < int(uid) < 1000 and interactive and has_password:
            result.add(
                Finding(
                    "CIN-A004",
                    "System account with a password and an interactive shell",
                    "medium",
                    ["T1078.003"],
                    "/etc/passwd",
                    evidence=f"{name} (uid {uid}, {shell})",
                )
            )
    for uid, names in uids.items():
        if len(names) > 1:
            result.add(
                Finding(
                    "CIN-A005",
                    "Several accounts share one UID",
                    "high" if uid == "0" else "medium",
                    ["T1136.001"],
                    "/etc/passwd",
                    evidence=f"uid {uid}: {', '.join(names)}",
                )
            )
    result.coverage["accounts"] = f"{len(rows)} accounts" + ("" if shadow else " (no /etc/shadow)")


def check_sudoers(root: Root, result: Result) -> None:
    files = root.glob("/etc/sudoers") + root.glob("/etc/sudoers.d/*")
    for path in files:
        for number, line in _lines(root, path):
            body = line.split("#", 1)[0].strip()
            if not body:
                continue
            if re.search(r"Defaults\s+.*!authenticate", body):
                result.add(
                    Finding(
                        "CIN-S001",
                        "sudo authentication disabled globally",
                        "critical",
                        ["T1548.003"],
                        path,
                        number,
                        _clip(line),
                    )
                )
            elif "NOPASSWD" in body:
                principal = body.split()[0]
                severity = "medium" if principal.startswith("%") else "high"
                if re.search(r"NOPASSWD:\s*ALL\b", body):
                    severity = "high"
                result.add(
                    Finding("CIN-S002", "Passwordless sudo rule", severity, ["T1548.003"], path, number, _clip(line))
                )
    result.coverage["sudoers"] = f"{len(files)} files"


def _fingerprint(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob, validate=True)
    except ValueError:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


KEY_TYPES = re.compile(r"(?:^|\s)((?:ssh|ecdsa|sk)-[\w@.-]+)\s+([A-Za-z0-9+/=]{40,})(?:\s+(.*))?$")


def check_ssh(root: Root, result: Result, db: integrity.PackageDB | None = None) -> None:
    owners = {row[5].rstrip("/"): row for row in _passwd(root)}
    files = 0
    for home in root.home_dirs():
        for path in root.glob(home + "/.ssh/authorized_keys") + root.glob(home + "/.ssh/authorized_keys2"):
            files += 1
            row = owners.get(home)
            account = row[0] if row else home
            keys = []
            for number, line in _lines(root, path):
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                m = KEY_TYPES.search(line)
                if not m:
                    continue
                options = line[: m.start(1)].strip()
                keys.append(f"{m[1]} {_fingerprint(m[2]) or '?'} {m[3] or ''}".strip())
                if "command=" in options:
                    result.add(
                        Finding(
                            "CIN-K002",
                            "SSH key restricted to a forced command",
                            "info",
                            ["T1098.004"],
                            path,
                            number,
                            _clip(options),
                        )
                    )
            if not keys:
                continue
            if row and row[2].isdigit() and 0 < int(row[2]) < 1000:
                result.add(
                    Finding(
                        "CIN-K001",
                        "SSH keys installed for a system account",
                        "high",
                        ["T1098.004"],
                        path,
                        evidence=f"{account}: {len(keys)} key(s)",
                        detail="; ".join(keys),
                    )
                )
            else:
                result.add(
                    Finding(
                        "CIN-K000",
                        "SSH key inventory",
                        "info",
                        ["T1098.004"],
                        path,
                        evidence=f"{account}: {len(keys)} key(s)",
                        detail="; ".join(keys),
                    )
                )
            if path.endswith("authorized_keys2"):
                result.add(
                    Finding(
                        "CIN-K003",
                        "Legacy authorized_keys2 file in use",
                        "medium",
                        ["T1098.004"],
                        path,
                        evidence=account,
                    )
                )
    for path in root.glob("/etc/ssh/sshd_config") + root.glob("/etc/ssh/sshd_config.d/*"):
        for number, line in _lines(root, path):
            body = line.split("#", 1)[0].strip()
            low = body.lower()
            if re.match(r"permitemptypasswords\s+yes", low):
                result.add(
                    Finding("CIN-K004", "sshd permits empty passwords", "high", ["T1098.004"], path, number, body)
                )
            elif re.match(r"permitrootlogin\s+yes", low):
                result.add(
                    Finding(
                        "CIN-K005", "sshd permits root login with a password", "low", ["T1021.004"], path, number, body
                    )
                )
            elif low.startswith("authorizedkeysfile"):
                extra = [
                    p
                    for p in body.split()[1:]
                    if p not in (".ssh/authorized_keys", ".ssh/authorized_keys2", "%h/.ssh/authorized_keys")
                ]
                if extra:
                    result.add(
                        Finding(
                            "CIN-K006",
                            "sshd reads keys from a non-standard location",
                            "medium",
                            ["T1098.004"],
                            path,
                            number,
                            body,
                        )
                    )
            elif low.startswith(("authorizedkeyscommand ", "authorizedprincipalscommand ")):
                program = body.split()[1] if len(body.split()) > 1 else ""
                packaged = db is not None and db.available and integrity.owns(db, root, program)
                result.add(
                    Finding(
                        "CIN-K007",
                        "sshd runs a program to look up keys" + ("" if packaged else " that no package owns"),
                        "info" if packaged else "high",
                        ["T1098.004"],
                        path,
                        number,
                        body,
                    )
                )
    result.coverage["ssh"] = f"{files} authorized_keys files"


def check_preload(root: Root, result: Result) -> None:
    for number, line in _lines(root, "/etc/ld.so.preload") or ():
        body = line.split("#", 1)[0].strip()
        if body:
            result.add(
                Finding(
                    "CIN-P001",
                    "Library force-loaded into every process via /etc/ld.so.preload",
                    "critical",
                    ["T1574.006"],
                    "/etc/ld.so.preload",
                    number,
                    body,
                )
            )


# Stacks that guard interactive or remote logins. Some distributions legitimately use
# pam_permit in non-login stacks (Arch's system-services, for systemd-run units).
PAM_LOGIN_STACKS = {
    "common-auth",
    "system-auth",
    "password-auth",
    "system-login",
    "system-local-login",
    "system-remote-login",
    "login",
    "remote",
    "sshd",
    "su",
    "su-l",
    "sudo",
    "sudo-i",
    "passwd",
    "polkit-1",
    "gdm-password",
    "lightdm",
    "sddm",
    "xscreensaver",
    "cockpit",
    "vsftpd",
    "common-account",
}
PAM_LINE = re.compile(r"^-?(?P<kind>auth|account|password|session)\s+(?P<control>\[[^\]]*\]|\S+)\s+(?P<module>\S+)")


def check_pam(root: Root, result: Result, db: integrity.PackageDB) -> None:
    files = root.glob("/etc/pam.d/*")
    for path in files:
        for number, line in _lines(root, path):
            body = line.split("#", 1)[0].strip()
            if not body:
                continue
            m = PAM_LINE.match(body)
            if not m:
                continue
            kind, control, module = m["kind"], m["control"], m["module"]
            if (
                module.endswith("pam_permit.so")
                and kind == "auth"
                and (control == "sufficient" or "success=done" in control)
                and path.rsplit("/", 1)[-1] in PAM_LOGIN_STACKS
            ):
                result.add(
                    Finding(
                        "CIN-M001",
                        "PAM accepts any password (pam_permit as sufficient auth)",
                        "critical",
                        ["T1556.003"],
                        path,
                        number,
                        body,
                    )
                )
            if "pam_exec.so" in module:
                result.add(
                    Finding("CIN-M002", "PAM runs an external program", "medium", ["T1556.003"], path, number, body)
                )
            if module.startswith("/") and db.available and not integrity.owns(db, root, module):
                result.add(
                    Finding(
                        "CIN-M003", "PAM loads a module no package owns", "critical", ["T1556.003"], path, number, body
                    )
                )
    result.coverage["pam"] = f"{len(files)} files"


def check_kernel_modules(root: Root, result: Result) -> None:
    known = set()
    for base in ("/usr/lib/modules", "/lib/modules"):
        for entry in root.walk(base, max_entries=400_000):
            name = entry.path.rsplit("/", 1)[-1]
            if ".ko" in name:
                known.add(name.split(".ko", 1)[0].replace("-", "_"))
    if not known:
        result.coverage["kernel-modules"] = "skipped: no kernel module tree (container or minimal image)"
        return
    for path in root.glob("/etc/modules") + root.glob("/etc/modules-load.d/*"):
        for number, line in _lines(root, path):
            name = line.split("#", 1)[0].strip()
            if name and name.replace("-", "_") not in known:
                result.add(
                    Finding(
                        "CIN-N001",
                        "Boot-time kernel module not shipped with any installed kernel",
                        "high",
                        ["T1547.006"],
                        path,
                        number,
                        name,
                    )
                )
    result.coverage["kernel-modules"] = f"{len(known)} modules known"


def _skip(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in WALK_SKIP)


def check_filesystem(root: Root, result: Result, db: integrity.PackageDB) -> None:
    """One walk for SUID/SGID files, executables in temp directories and odd hidden directories."""
    walked = 0
    stack = ["/"]
    root_dev = (root.lstat("/") or os.stat_result((0,) * 10)).st_dev
    foreign: list[str] = []
    temp_hits: list[Finding] = []
    while stack:
        directory = stack.pop()
        for name in root.listdir(directory):
            path = f"{directory.rstrip('/')}/{name}"
            if _skip(path):
                continue
            st = root.lstat(path)
            if st is None:
                continue
            walked += 1
            in_temp = path.startswith(tuple(t + "/" for t in TEMP_DIRS))
            if stat.S_ISDIR(st.st_mode):
                if st.st_dev != root_dev and not path.startswith(SYSTEM_MOUNTS):
                    foreign.append(path)  # another filesystem mounted here (USB disk, second OS): not this host
                    continue
                stack.append(path)
                if in_temp and (name.strip(". ") == "" or name.startswith(". ")):
                    result.add(
                        Finding(
                            "CIN-F003",
                            "Deceptively named directory in a temp location",
                            "high",
                            ["T1564.001"],
                            path,
                            evidence=repr(name),
                        )
                    )
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                bit = "setuid" if st.st_mode & stat.S_ISUID else "setgid"
                if in_temp or path.startswith(("/home/", "/root/")):
                    result.add(
                        Finding(
                            "CIN-F001",
                            f"{bit} file in a user-writable location",
                            "critical",
                            ["T1548.001"],
                            path,
                            evidence=f"mode {stat.filemode(st.st_mode)} uid {st.st_uid}",
                        )
                    )
                elif db.available and not integrity.owns(db, root, path):
                    result.add(
                        Finding(
                            "CIN-F002",
                            f"{bit} file not owned by any package",
                            "high",
                            ["T1548.001"],
                            path,
                            evidence=f"mode {stat.filemode(st.st_mode)} uid {st.st_uid}",
                        )
                    )
            if in_temp:
                head = root.read_bytes(path, 4) or b""
                if head == b"\x7fELF":
                    temp_hits.append(
                        Finding(
                            "CIN-F004",
                            "ELF executable in a temp directory",
                            "high",
                            ["T1105", "T1036"],
                            path,
                            evidence=f"{st.st_size} bytes, mode {stat.filemode(st.st_mode)}",
                        )
                    )
                elif head[:2] == b"#!" and st.st_mode & 0o111:
                    temp_hits.append(
                        Finding(
                            "CIN-F005",
                            "Executable script in a temp directory",
                            "medium",
                            ["T1059.004"],
                            path,
                            evidence=f"mode {stat.filemode(st.st_mode)}",
                        )
                    )
    for finding in _group_temp(temp_hits):
        result.add(finding)
    result.coverage["filesystem"] = f"{walked} entries walked (skipped {', '.join(WALK_SKIP)})" + (
        f"; did not cross into other mounted filesystems: {', '.join(sorted(foreign)[:10])}" if foreign else ""
    )


TEMP_GROUP_LIMIT = 5


def _group_temp(hits: list[Finding]) -> list[Finding]:
    """Collapse many hits under one temp subtree (an unpacked toolchain, a virtualenv) into one finding each."""
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in hits:
        parts = (f.path or "").split("/")
        depth = 4 if f.path.startswith("/var/tmp/") else 3
        groups.setdefault((f.rule, "/".join(parts[:depth])), []).append(f)
    out = []
    for (_rule, top), group in groups.items():
        if len(group) <= TEMP_GROUP_LIMIT:
            out.extend(group)
            continue
        first = group[0]
        sample = ", ".join(g.path.rsplit("/", 1)[-1] for g in group[:3])
        out.append(
            Finding(
                first.rule,
                first.title + "s (grouped)",
                first.severity,
                first.techniques,
                top,
                evidence=f"{len(group)} files under {top}, e.g. {sample}",
                detail="Grouped to keep the report readable; list them with: find " + top + " -type f -perm /111",
            )
        )
    return out


def check_integrity(root: Root, result: Result, db: integrity.PackageDB) -> None:
    if not db.available:
        result.coverage["integrity"] = "skipped: no dpkg or pacman database"
        return
    mismatches, checked = integrity.verify(root, db)
    for m in mismatches:
        result.add(
            Finding(
                "CIN-V001",
                "Package-owned executable differs from the package database",
                "high",
                ["T1554"],
                m.path,
                evidence=f"{m.package}: {m.algo} expected {m.expected[:16]}…, found {m.actual[:16]}…",
            )
        )
    unowned: dict[str, str] = {}
    for directory in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"):
        for name in root.listdir(directory):
            path = f"{directory}/{name}"
            st = root.lstat(path)
            if st and stat.S_ISREG(st.st_mode) and not integrity.owns(db, root, path):
                unowned.setdefault(root.resolve(path), path)
    for path in sorted(unowned.values()):
        result.add(
            Finding("CIN-V002", "Executable in a system directory that no package owns", "medium", ["T1036.005"], path)
        )
    result.coverage["integrity"] = f"{db.manager}: {checked} package executables hashed, {len(db.owned)} owned paths"


def check_logs(root: Root, result: Result) -> list[logs.AuthRecord]:
    records = logs.parse_auth(root)
    for finding in logs.findings(records):
        result.add(finding)
    result.coverage["auth-logs"] = (
        f"{len(records)} auth events parsed"
        if records
        else "no syslog-format auth log found (journald-only hosts: export with journalctl first)"
    )
    return records


def hunt(root: Root) -> tuple[Result, list[logs.AuthRecord]]:
    result = Result()
    db = integrity.load(root)
    check_indicators(root, result, load_indicators())
    check_accounts(root, result)
    check_sudoers(root, result)
    check_ssh(root, result, db)
    check_preload(root, result)
    check_pam(root, result, db)
    check_kernel_modules(root, result)
    check_filesystem(root, result, db)
    check_integrity(root, result, db)
    records = check_logs(root, result)
    result.findings.sort(key=Finding.key)
    return result, records
