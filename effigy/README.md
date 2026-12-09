# effigy

**A purple-team range that detonates ATT&CK techniques and scores whether they're detected — in CI.**

`effigy` runs a set of real Linux attacker techniques inside a disposable
container, captures the **real syscalls** each one makes with an `strace` sensor,
and scores them against a detection rule pack mapped to MITRE ATT&CK. Every run
proves two things:

1. **Coverage** — each technique trips exactly the detection meant to catch it.
2. **No false positives** — a benign baseline trips nothing.

CI detonates the whole set on every push and fails if any technique goes
undetected or if benign activity raises an alert. No mocks: the techniques
really create the account, write the cron job, set the setuid bit, and the
sensor records the syscalls that result.

```
technique (real action)  ─►  strace sensor  ─►  rule pack  ─►  ATT&CK coverage
benign baseline          ─►  strace sensor  ─►  rule pack  ─►  0 detections (FP check)
```

## Technique coverage

| ATT&CK | Technique | What the effigy does | Detection signal |
|---|---|---|---|
| T1136.001 | Create Account: Local | `useradd shadowadmin` | `execve` of `useradd` |
| T1053.003 | Scheduled Task/Job: Cron | write `/etc/cron.d/…` | file create under `/etc/cron.d` |
| T1059.004 | Unix Shell (obfuscated) | `base64 -d \| bash` | `execve` of `base64 -d` |
| T1548.001 | Setuid/Setgid | `chmod u+s` on a copied shell | `execve` of `chmod u+s` |
| T1070.002 | Clear Linux System Logs | truncate `/var/log/auth.log` | `openat … O_TRUNC` on the log |
| T1548.003 | Sudo and Sudo Caching | write `/etc/sudoers.d/…` | file create under `/etc/sudoers.d` |

Techniques live in [`techniques/`](techniques); detections in
[`detections/rules.yaml`](detections/rules.yaml). The scorer confirms the
*right* rule fires on the *right* technique — a technique that tripped some
other rule counts as a miss, not a hit.

## Run it

Requires Docker. The sensor needs `CAP_SYS_PTRACE`.

```bash
docker build -t effigy .
docker run --rm --cap-add SYS_PTRACE effigy
```

Expected tail:

```
 techniques: 6 | checks passed: 7 | failed: 0
```

## Layout

```
techniques/        one script per ATT&CK technique (real, container-local action)
detections/        the rule pack (regex over syscall traces, tagged with ATT&CK ids)
harness/           run_technique.sh (strace sensor) + score.py (rule matcher/scorer)
samples/benign.sh  the false-positive baseline
tests/             run_emulation.sh — the coverage + FP scoreboard
.github/           CI: detonate + score, plus shellcheck
```

## Extending it

Add a technique as `techniques/T1234.001_name.sh` (the ATT&CK id must be the
leading filename token) and a matching rule in `detections/rules.yaml` with that
`attack_id`. The runner picks it up automatically and asserts it is detected.

## Limits (what this does and does not prove)

- **The sensor is `strace`, not a production EDR.** It proves the detection
  *logic* fires on the syscalls a technique actually makes; it is not a
  benchmark of any commercial sensor's coverage or evasion resistance.
- **Detections are syscall-trace rules**, deliberately simple and transparent so
  the coverage proof is deterministic. They match behaviour (an `execve`, a file
  write), so a technique that reached the same end state by a very different
  syscall path could evade them — that gap is the point of a purple-team loop,
  not a defect hidden here.
- **The technique set is representative, not exhaustive.** Six techniques across
  persistence, execution, privilege abuse and defense evasion; it is a harness to
  grow, not a complete ATT&CK matrix.
- **Everything is container-local and benign-by-design.** No network egress, no
  real credentials, no payloads — the "attacks" act only on the throwaway range.

## License

MIT — see [LICENSE](LICENSE).
