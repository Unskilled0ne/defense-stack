# cinder

Collects evidence from a Linux system that may be compromised, builds a timeline, and looks for ways an attacker could return.

It works on a live system or a mounted disk image. It does not change the source or run anything from it.

```
$ cinder triage --root /mnt/evidence/web01 -o case-web01 --case IR-2026-1128 --since 2026-11-28T00:00:00Z
cinder 0.1.0: triage of /mnt/evidence/web01 -> case-web01
  critical=7  high=16  medium=9  low=2  info=0
  [critical] CIN-A001 Non-root account with UID 0  /etc/passwd
  [critical] CIN-F001 setuid file in a user-writable location  /var/tmp/. /.s
  [critical] CIN-I003 Bash /dev/tcp or /dev/udp network redirection (reverse shell)  /etc/systemd/system/dbus-helper.service:5
  [critical] CIN-L001 Successful SSH login after a password-guessing run from the same address  /var/log/auth.log:31
  [critical] CIN-L003 Local account created  /var/log/auth.log:32
  [critical] CIN-M001 PAM accepts any password (pam_permit as sufficient auth)  /etc/pam.d/common-auth:17
  [critical] CIN-P001 Library force-loaded into every process via /etc/ld.so.preload  /etc/ld.so.preload:1
  [high    ] CIN-V001 Package-owned executable differs from the package database  /usr/bin/whoami
  ...
```

Full example: [report](docs/sample-report.md) and [timeline](docs/sample-timeline.csv).

## What it does

| Step | Output |
|---|---|
| Collect | `evidence.tar.gz` with accounts, cron, systemd, SSH, PAM, logs and other files, each with a SHA-256 hash |
| Timeline | `timeline.csv` with file changes, logins, sudo use and package installs in UTC |
| Hunt | 49 rules, each linked to MITRE ATT&CK |
| Report | `report.md` and `findings.json` |

## Usage

Requires Python 3.11.4 or later.

```bash
pip install "git+https://github.com/Unskilled0ne/defense-stack#subdirectory=cinder"

# Live system
sudo cinder triage -o /cases/web01 --case IR-2026-1128

# Disk image, mounted read-only
sudo mount -o ro,noexec,nodev,nosuid,noload /dev/mapper/evidence /mnt/evidence
cinder triage --root /mnt/evidence -o case-web01 --case IR-2026-1128 --since 2026-11-28T00:00:00Z

# Single steps
cinder collect --root /mnt/evidence -o web01.tar.gz --case IR-2026-1128 --examiner "J. Analyst"
cinder verify web01.tar.gz
cinder hunt --bundle web01.tar.gz --json
cinder hunt --root / --fail-on high
cinder timeline --root /mnt/evidence -o tl.csv --since 2026-11-27T00:00:00Z
```

## Evidence handling

- Files are opened read-only, and links cannot lead outside the examined system.
- `cinder verify` detects changed, missing or added files.
- Password hashes are removed before files are saved.
- The report lists what could not be checked.

## Rules

| ID | Finding | ATT&CK |
| --- | --- | --- |
| CIN-I001 to I017 | Command-line indicators in persistence files and shell history ([rules/indicators.yaml](cinder/rules/indicators.yaml)) | per indicator + location (e.g. T1059.004 + T1053.003) |
| CIN-A001 to A005 | UID-0 backdoor, empty password, hash in passwd, system account with password and shell, shared UIDs | T1136.001, T1078.003 |
| CIN-S001 to S002 | sudo authentication disabled, passwordless sudo | T1548.003 |
| CIN-K000 to K007 | SSH key inventory with OpenSSH-compatible fingerprints, keys on system accounts, forced commands, authorized_keys2, sshd empty passwords / root login / extra key files / key-lookup programs | T1098.004, T1021.004 |
| CIN-P001 | `/etc/ld.so.preload` in use | T1574.006 |
| CIN-M001 to M003 | PAM `pam_permit` in a login stack, `pam_exec`, module no package owns | T1556.003 |
| CIN-N001 | Boot-time kernel module absent from every installed kernel | T1547.006 |
| CIN-F001 to F005 | SUID/SGID in writable paths or outside packages, deceptive temp directories, ELF and scripts in temp | T1548.001, T1564.001, T1105, T1036 |
| CIN-V001 to V002 | Package executable hash mismatch, unowned executables in system directories | T1554, T1036.005 |
| CIN-L001 to L005 | Login after brute force, root password login from a public address, account creation, privileged-group change, password guessing | T1110.001, T1078, T1136.001, T1098 |

## Tests

CI builds a compromised Debian system and checks that all 28 expected findings are reported. It also checks that clean Debian and Ubuntu systems produce no high or critical findings.

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest -q tests
.venv/bin/python tests/e2e/run.py     # requires Docker
```

## Limits

- It does not capture memory or recover deleted files.
- It does not read journald logs. Export them first with `journalctl -o short-iso > auth.log`.
- A kernel rootkit can hide from it on a live system. Use a disk image instead.
- File times can be forged, so treat the timeline as a lead.
- Package checks support Debian and Arch based systems.

## License

[MIT](LICENSE)
