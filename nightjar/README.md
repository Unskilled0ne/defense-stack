# nightjar

Detects suspicious activity on Linux with eBPF. The kernel programs are written in C and the user program in Go, with [cilium/ebpf](https://github.com/cilium/ebpf).

I built it to learn how tools such as Falco work.

## Detections

| ID | Detects | How | ATT&CK |
|---|---|---|---|
| NJ001 | Reverse shell | A shell starts with a network socket as input or output | T1059.004, T1071 |
| NJ002 | Fileless execution | A program runs from memory (`memfd`) | T1620, T1027 |
| NJ003 | Privilege escalation | A process becomes root outside a normal program start | T1068 |
| NJ004 | Kernel module load | `init_module` or `finit_module` | T1547.006, T1014 |
| NJ005 | Process injection | `ptrace` attach or memory write | T1055.008, T1622 |
| NJ006 | Program run from a writable folder | `/tmp`, `/dev/shm`, `/var/tmp`, `/run/user` | T1204.002, T1036 |
| NJ007 | Unexpected eBPF program | Loaded by a process that is not on the allowlist | T1014 |
| NJ008 | Shell opens a connection | A shell connects to another host | T1071, T1059.004 |

Alerts are JSON lines. `-metrics :9310` adds Prometheus metrics.

## Run

Requires Linux 5.8 or later with BTF, and Docker for the build.

```bash
./build.sh sh -c 'cd internal/sensor && go generate ./...'
./build.sh sh -c 'go test ./... && CGO_ENABLED=0 go build -o bin/nightjar ./cmd/nightjar'

sudo bin/nightjar -output /var/log/nightjar/alerts.jsonl -metrics :9310
```

With Docker:

```bash
docker build -t nightjar . && docker run --privileged --pid=host \
  -v /sys/kernel/tracing:/sys/kernel/tracing nightjar -output -
```

## Tests

`test/e2e.sh` loads the sensor into the running kernel, performs harmless versions of each activity, and checks that all eight rules fire. It runs in CI. The critical case of NJ003, a real kernel exploit, is covered only by unit tests.

## What I learned

- runc and systemd start programs through `/proc/self/fd`, so that path alone does not mean fileless execution.
- `sudo` changes its user ID by design, so NJ003 ignores that case.
- Code editors start shells with Unix sockets, so NJ001 checks only for network sockets.
- The `finit_module` tracepoint did not work on GitHub's kernel. NJ004 uses `sys_enter` with a filter instead.

## Limits

- Very short processes can be missed.
- Command lines are cut at 512 bytes and file names at 256.
- An attacker with root can remove the sensor.
- Docker blocks module and eBPF loading in normal containers before the sensor sees it.

## License

The code in `bpf/` is GPL-2.0, as the kernel requires. The rest is [MIT](LICENSE).
