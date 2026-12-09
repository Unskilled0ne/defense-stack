# cinder

**Linux DFIR triage: forensically sound evidence collection, a merged incident timeline, and persistence hunting mapped to MITRE ATT&CK.**

When a Linux host is suspected compromised, the first hour decides the investigation: preserve evidence before it changes, reconstruct what happened, and find every way the attacker can get back in. cinder does those three things from one command, against a live host or a mounted disk image, without writing to the source and without executing anything on it.

```
$ cinder triage --root /mnt/evidence/web01 -o case-web01 --case IR-2026-1128 --since 2026-11-28T00:00:00Z
cinder 0.1.0: triage of /mnt/evidence/web01 -> case-web01
  collected 58 artifacts (sha256 ede250bff69d3b2c…)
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

Full output of that run: [`docs/sample-report.md`](docs/sample-report.md) and [`docs/sample-timeline.csv`](docs/sample-timeline.csv).

## What it does

| Stage | What you get |
| --- | --- |
| **Collect** | `evidence.tar.gz`: 20 artifact categories, 86 path patterns (accounts, cron/at, systemd, rc/init, shell init, SSH keys and sshd, sudoers, PAM, dynamic linker, kernel modules, udev, motd, package hooks, XDG autostart, shell histories, auth/audit/package logs, wtmp/btmp). Every file hashed (SHA-256) with full stat metadata into `manifest.json`; `custody.json` records case, examiner, source, command and times, and pins the manifest digest. A `.sha256` sidecar pins the bundle. `cinder verify` re-proves all of it. |
| **Timeline** | `timeline.csv`: file modification/change times of every collected or flagged file, SSH and sudo activity, account changes from auth logs, logins/logouts/boots from wtmp, failed logins from btmp, and package installs from dpkg/apt/pacman logs, in one UTC-sorted view. Rows tied to a high-severity finding are tagged with the rule. `--since/--until` cut it to the incident window. |
| **Hunt** | 49 rules: 17 command-line indicators (reverse shells, download-and-execute, miners, history wiping, defence evasion, ...) applied to every persistence location, plus 32 structural checks: UID-0 backdoor accounts, empty passwords, passwordless sudo, SSH keys on service accounts, sshd key-lookup backdoors, `ld.so.preload`, PAM `pam_permit`/`pam_exec`/unowned modules, boot-time kernel modules missing from the kernel tree, SUID/SGID files outside packages or in writable paths, ELF payloads and deceptively named directories in temp locations, **package-database verification** of every system executable (dpkg MD5, pacman SHA-256), and brute-force-then-success, account creation and privileged-group changes in auth logs. Every finding carries its ATT&CK technique(s), the file and line, and the evidence. |
| **Report** | `report.md` (severity summary, ATT&CK technique table with links, every finding with evidence, and a coverage table stating what each check could and could not see) and `findings.json` for SIEM/SOAR ingestion. `--fail-on high` exits 3 for pipeline use. |

## Proof

CI does not just unit-test the rules. [`tests/e2e/compromised.Dockerfile`](tests/e2e/compromised.Dockerfile) builds a Debian host after a realistic intrusion: an SSH password-guessing run that ends in a root login, then a UID-0 backdoor account, a cron download-and-execute, an enabled systemd reverse-shell unit, an rc.local miner, `.bashrc` persistence, an SSH key on `www-data` plus a hidden sshd key path, passwordless sudo, `ld.so.preload`, a PAM `pam_permit` backdoor, a trojanised `/usr/bin/whoami`, a setuid shell in `/var/tmp/. /`, an unpackaged setuid binary, a staged payload and the operator's shell history. Nothing in the image is executed: it is exported to a directory and examined offline, the way a mounted disk image is.

[`tests/e2e/run.py`](tests/e2e/run.py) then requires **every one of the 28 expected findings** at the right file, rule, severity and ATT&CK technique, checks that the timeline carries the intrusion, that the evidence bundle verifies, and that password hashes never enter it. It also triages **pristine Debian and Ubuntu images and fails if anything at high or critical is reported**: a triage tool that cries wolf gets ignored.

The rule set was also run against a real, heavily customised Arch workstation (1.26M filesystem entries, 3,621 package executables hashed): the false positives it surfaced (Arch's stock `system-services` PAM stack, systemd's own `userdbctl` key helper, Python virtualenvs in `/tmp`, a second disk mounted under `/mnt`) are fixed and covered by tests.

## Forensic soundness

- **Read-only.** Files are opened `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and only if they are regular files, so FIFOs and device nodes planted by an attacker cannot hang or trigger anything. Nothing on the source is executed, including its own package manager: dpkg and pacman databases are parsed directly.
- **Contained.** Every path is resolved inside the examined root by hand. An absolute symlink in an image (`/etc/x -> /etc/shadow`) points into the image, never at the examiner's machine, and `..` or link loops cannot climb out ([tests](tests/test_fs.py)). On a live host, `/proc`, `/sys`, `/dev` and `/run` are never read, and the filesystem walk does not cross into other mounted filesystems (USB disks, second OS installs), which it names in the coverage table instead.
- **Tamper-evident.** Bundle, manifest and artifacts are chained by SHA-256; `cinder verify` detects an altered, missing or injected artifact ([test](tests/test_logs_and_bundle.py)). Bundles are created `O_EXCL` (never overwritten) with mode 0600, and output directories 0700.
- **Shareable.** Password hashes in `/etc/shadow` and `/etc/gshadow` are replaced by their algorithm marker before entering the bundle; the manifest keeps the digest of both the original and the stored version.
- **Honest about coverage.** Each check reports what it examined and what it skipped (for example "no kernel module tree (container or minimal image)", or that auth evidence lives only in journald), so a clean report is never mistaken for a clean host.

## Usage

```bash
pip install "git+https://github.com/Unskilled0ne/defense-stack#subdirectory=cinder"

# Live host (run as root to read shadow, sudoers and every home directory)
sudo cinder triage -o /cases/web01 --case IR-2026-1128

# Mounted disk image, read-only, focused on the incident window
# noload (ext4) stops even a read-only mount from replaying the journal onto the evidence
sudo mount -o ro,noexec,nodev,nosuid,noload /dev/mapper/evidence /mnt/evidence
cinder triage --root /mnt/evidence -o case-web01 --case IR-2026-1128 --since 2026-11-28T00:00:00Z

# Pieces on their own
cinder collect --root /mnt/evidence -o web01.tar.gz --case IR-2026-1128 --examiner "J. Analyst"
cinder verify web01.tar.gz
cinder hunt --bundle web01.tar.gz --json          # hunt inside a bundle, e.g. on an analysis box
cinder hunt --root / --fail-on high               # exit 3 if anything high or worse
cinder timeline --root /mnt/evidence -o tl.csv --since 2026-11-27T00:00:00Z
```

Requires Python 3.11.4+ and PyYAML. Supports dpkg-based (Debian, Ubuntu, Kali) and pacman-based (Arch) systems for package verification; every other check is distribution-independent.

## Rule reference

| ID | Finding | ATT&CK |
| --- | --- | --- |
| CIN-I001…I017 | Command-line indicators in persistence files and shell history ([rules/indicators.yaml](cinder/rules/indicators.yaml)) | per indicator + location (e.g. T1059.004 + T1053.003) |
| CIN-A001…A005 | UID-0 backdoor, empty password, hash in passwd, system account with password and shell, shared UIDs | T1136.001, T1078.003 |
| CIN-S001…S002 | sudo authentication disabled, passwordless sudo | T1548.003 |
| CIN-K000…K007 | SSH key inventory with OpenSSH-compatible fingerprints, keys on system accounts, forced commands, authorized_keys2, sshd empty passwords / root login / extra key files / key-lookup programs | T1098.004, T1021.004 |
| CIN-P001 | `/etc/ld.so.preload` in use | T1574.006 |
| CIN-M001…M003 | PAM `pam_permit` in a login stack, `pam_exec`, module no package owns | T1556.003 |
| CIN-N001 | Boot-time kernel module absent from every installed kernel | T1547.006 |
| CIN-F001…F005 | SUID/SGID in writable paths or outside packages, deceptive temp directories, ELF and scripts in temp | T1548.001, T1564.001, T1105, T1036 |
| CIN-V001…V002 | Package executable hash mismatch, unowned executables in system directories | T1554, T1036.005 |
| CIN-L001…L005 | Login after brute force, root password login from a public address, account creation, privileged-group change, password guessing | T1110.001, T1078, T1136.001, T1098 |

## Limits

cinder is a triage tool, not a full forensic suite: it does not acquire memory (pair it with LiME or AVML), parse journald's binary format (export with `journalctl -o short-iso > auth.log` first), carve deleted files, or detect kernel-level rootkits that lie to userspace on a live host (examine a disk image from a trusted system for that). ctime is meaningless on an extracted archive, and timestamps can be forged (`touch`), so treat the timeline as a lead, not proof.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/ruff check cinder tests && .venv/bin/python -m pytest -q tests
.venv/bin/python tests/e2e/run.py     # needs Docker
```

MIT licensed.
