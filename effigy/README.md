# effigy

Runs attacker techniques in a container and checks that each one is detected.

`strace` records the system calls, and detection rules are applied to them. Each technique must trigger its own rule. Normal activity must trigger none.

| ATT&CK | Technique | Action |
|---|---|---|
| T1136.001 | Create a local account | `useradd shadowadmin` |
| T1053.003 | Cron job | Write to `/etc/cron.d/` |
| T1059.004 | Obfuscated shell command | `base64 -d \| bash` |
| T1548.001 | Setuid | `chmod u+s` on a copied shell |
| T1070.002 | Clear system logs | Empty `/var/log/auth.log` |
| T1548.003 | Sudo rule | Write to `/etc/sudoers.d/` |

## Run

Requires Docker.

```bash
docker build -t effigy .
docker run --rm --cap-add SYS_PTRACE effigy
```

## Add a technique

1. Add a script as `techniques/T1234.001_name.sh`.
2. Add a rule with the same `attack_id` to [`detections/rules.yaml`](detections/rules.yaml).

## Limits

- It covers six techniques.
- `strace` is not an EDR, so the results do not describe any commercial product.
- The same technique done in another way may not be detected.
- Everything runs inside the container, with no real payloads.

## License

[MIT](LICENSE)
