"""What cinder collects, and which ATT&CK persistence technique each location serves."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Location:
    name: str
    patterns: tuple[str, ...]
    technique: str | None = None  # ATT&CK technique an attacker uses this location for
    home_patterns: tuple[str, ...] = ()  # relative to every home directory
    persistence: bool = True


LOCATIONS: tuple[Location, ...] = (
    Location(
        "cron",
        (
            "/etc/crontab",
            "/etc/cron.d/*",
            "/etc/cron.hourly/*",
            "/etc/cron.daily/*",
            "/etc/cron.weekly/*",
            "/etc/cron.monthly/*",
            "/var/spool/cron/*",
            "/var/spool/cron/crontabs/*",
            "/etc/anacrontab",
        ),
        "T1053.003",
    ),
    Location("at", ("/var/spool/at/*", "/var/spool/cron/atjobs/*"), "T1053.002"),
    Location(
        "systemd",
        ("/etc/systemd/system/**/*.service", "/etc/systemd/system/**/*.timer", "/etc/systemd/system/**/*.socket"),
        "T1543.002",
        ("/.config/systemd/user/**/*.service", "/.config/systemd/user/**/*.timer"),
    ),
    Location(
        "systemd-generators",
        ("/etc/systemd/system-generators/*", "/usr/local/lib/systemd/system-generators/*"),
        "T1543.002",
    ),
    Location("init", ("/etc/rc.local", "/etc/init.d/*", "/etc/rc.d/rc.local"), "T1037.004"),
    Location("ssh-keys", (), "T1098.004", ("/.ssh/authorized_keys", "/.ssh/authorized_keys2")),
    Location("sshd", ("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*"), "T1098.004"),
    Location(
        "shell-init",
        ("/etc/profile", "/etc/profile.d/*", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh/zshrc", "/etc/environment"),
        "T1546.004",
        (
            "/.bashrc",
            "/.bash_profile",
            "/.bash_login",
            "/.profile",
            "/.bash_logout",
            "/.zshrc",
            "/.zprofile",
            "/.zshenv",
        ),
    ),
    Location("preload", ("/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d/*"), "T1574.006"),
    Location("pam", ("/etc/pam.d/*", "/etc/security/pam_env.conf"), "T1556.003"),
    Location("sudoers", ("/etc/sudoers", "/etc/sudoers.d/*"), "T1548.003"),
    Location(
        "kernel-modules",
        ("/etc/modules", "/etc/modules-load.d/*", "/etc/modprobe.d/*", "/usr/lib/modules-load.d/*"),
        "T1547.006",
    ),
    Location("udev", ("/etc/udev/rules.d/*",), "T1546.017"),
    Location("motd", ("/etc/update-motd.d/*",), "T1037"),
    Location("package-hooks", ("/etc/apt/apt.conf.d/*", "/etc/yum/pluginconf.d/*", "/etc/pacman.d/hooks/*"), "T1546"),
    Location("xdg-autostart", ("/etc/xdg/autostart/*",), "T1547.013", ("/.config/autostart/*",)),
    Location(
        "accounts",
        ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"),
        "T1136.001",
        persistence=False,
    ),
    Location(
        "history",
        (),
        None,
        ("/.bash_history", "/.zsh_history", "/.ash_history", "/.python_history", "/.mysql_history", "/.viminfo"),
        persistence=False,
    ),
    Location(
        "logs",
        (
            "/var/log/auth.log*",
            "/var/log/secure*",
            "/var/log/wtmp*",
            "/var/log/btmp*",
            "/var/log/lastlog",
            "/var/log/audit/audit.log*",
            "/var/log/cron*",
            "/var/log/dpkg.log*",
            "/var/log/pacman.log",
            "/var/log/apt/history.log*",
        ),
        None,
        persistence=False,
    ),
    Location(
        "host",
        (
            "/etc/hostname",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/os-release",
            "/usr/lib/os-release",
            "/etc/machine-id",
            "/etc/timezone",
            "/etc/localtime",
            "/etc/fstab",
        ),
        None,
        persistence=False,
    ),
)


def expand(root, location: Location) -> list[str]:
    paths: list[str] = []
    for pattern in location.patterns:
        paths.extend(root.glob(pattern))
    if location.home_patterns:
        for home in root.home_dirs():
            for rel in location.home_patterns:
                paths.extend(root.glob(home.rstrip("/") + rel))
    return sorted(set(paths))


def collectable(root) -> dict[str, Location]:
    """Every regular file to collect, mapped to the location it came from."""
    out: dict[str, Location] = {}
    for location in LOCATIONS:
        for path in expand(root, location):
            st = root.lstat(path)
            if st is not None and (st.st_mode & 0o170000) in (0o100000, 0o120000):
                out.setdefault(path, location)
    return out
