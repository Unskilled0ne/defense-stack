# specimen

Analyses malware captured by the [ShadowPot](https://github.com/Unskilled0ne/defense-stack/tree/main/shadowpot) honeypot.

It runs each file in an isolated container, records what it does, and maps the behaviour to MITRE ATT&CK. It supports x86-64, ARM, MIPS and PowerPC files, because many honeypot samples are built for routers.

## What it checks

| Step | Result |
|---|---|
| Static analysis | Hashes, ELF structure, entropy, URLs, IP addresses and domains |
| YARA-X | Malware families, such as Mirai and XMRig, and capabilities |
| Sandbox | Processes, file changes and network attempts |
| Report | Score from 0 to 100, with evidence for each ATT&CK technique |

## Isolation

- No network access
- Read-only filesystem, except a small temporary folder
- No capabilities and no root
- Limits on memory, CPU, processes and time
- Optional gVisor with `SPECIMEN_RUNTIME=runsc`

Tools such as `wget` and `curl` are replaced with harmless versions that record how they were called.

## Usage

Requires Docker.

```bash
pip install -e '.[dev]'
docker build -t specimen-sandbox:local sandbox/

specimen analyze suspicious.bin                  # Markdown report
specimen analyze suspicious.bin --format json
specimen analyze suspicious.bin --format stix
specimen analyze suspicious.bin --no-detonate    # do not run the file
```

`analyze` exits with 1 if the file is suspicious or malicious.

To analyse new honeypot files automatically:

```bash
specimen watch \
  --quarantine /srv/shadowpot/quarantine \
  --events     /srv/shadowpot/logs/shadowpot.json \
  --reports    /var/lib/specimen/reports \
  --outbox     /var/lib/specimen/stix-outbox \
  --wazuh-list /var/lib/specimen/wazuh/specimen-malware \
  --herald-url http://127.0.0.1:9095/event
```

Results can go to:

- **OpenCTI**, as STIX 2.1
- **Wazuh**, as a list of malicious hashes. `specimen wazuh-rule` prints the matching rule.
- **Discord**, through Herald in my [homelab](https://github.com/Unskilled0ne/homelab)

## Tests

```bash
pytest -v
```

No real malware is stored here. The tests use harmless programs that behave like a bot.

## Limits

- Malware can detect the sandbox and behave differently.
- Files that need a specific router may stop early.
- Without network access, only the first stage runs. The download addresses are still recorded.
- Containers share the host kernel. Use gVisor for untrusted files outside a lab.

## License

[MIT](LICENSE)
