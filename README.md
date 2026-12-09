# defense-stack

Blue-team tooling that covers detection, deception, response and assessment.
Each tool is proven in CI against real engines: a Wazuh manager, the runner's
kernel, a compromised container, a live STIX feed.

Each project lives in its own directory with its own README and workflow
(`.github/workflows/<project>.yml`, triggered only by changes to that project).
They used to be separate repositories; their history was imported here intact.

## Sensors and deception

| Project | What it does | CI |
|---|---|---|
| [`nightjar`](nightjar/) | eBPF runtime sensor: CO-RE C programs, Go userspace, eight detections verified in the runner's kernel | [![nightjar](https://github.com/Unskilled0ne/defense-stack/actions/workflows/nightjar.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/nightjar.yml) |
| [`pi4-ndr-sensor`](pi4-ndr-sensor/) | Network detection on a Raspberry Pi 4: Suricata and Zeek with a forwarder into aegis-soar | [![pi4-ndr-sensor](https://github.com/Unskilled0ne/defense-stack/actions/workflows/pi4-ndr-sensor.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/pi4-ndr-sensor.yml) |
| [`shadowpot`](shadowpot/) | Interactive SSH honeypot with a payload trap, live dashboard and Wazuh integration; signed image | [![shadowpot](https://github.com/Unskilled0ne/defense-stack/actions/workflows/shadowpot.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/shadowpot.yml) |

## Detection engineering and intel

| Project | What it does | CI |
|---|---|---|
| [`detection-forge`](detection-forge/) | Compiles Sigma to Wazuh rules and proves every compiled rule in a real Wazuh manager | [![detection-forge](https://github.com/Unskilled0ne/defense-stack/actions/workflows/detection-forge.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/detection-forge.yml) |
| [`effigy`](effigy/) | Purple-team range: detonates Linux ATT&CK techniques under an strace sensor; each must trip its rule, benign activity none | [![effigy](https://github.com/Unskilled0ne/defense-stack/actions/workflows/effigy.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/effigy.yml) |
| [`harbinger`](harbinger/) | Matches a STIX 2.1 indicator feed against event streams; known-bad flagged and enriched, benign silent | [![harbinger](https://github.com/Unskilled0ne/defense-stack/actions/workflows/harbinger.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/harbinger.yml) |

## Response and forensics

| Project | What it does | CI |
|---|---|---|
| [`aegis-soar`](aegis-soar/) | SOAR with LLM triage, human approval and real response drivers (nftables, Okta, Entra, TheHive, Wazuh); signed image | [![aegis-soar](https://github.com/Unskilled0ne/defense-stack/actions/workflows/aegis-soar.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/aegis-soar.yml) [![aegis-soar-container](https://github.com/Unskilled0ne/defense-stack/actions/workflows/aegis-soar-container.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/aegis-soar-container.yml) |
| [`specimen`](specimen/) | Triage for honeypot-captured malware: cross-architecture sandbox detonation, YARA-X, ATT&CK mapping, STIX to OpenCTI | [![specimen](https://github.com/Unskilled0ne/defense-stack/actions/workflows/specimen.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/specimen.yml) |
| [`cinder`](cinder/) | Linux DFIR triage: sound evidence collection, timelines and persistence hunting, proven against a compromised host | [![cinder](https://github.com/Unskilled0ne/defense-stack/actions/workflows/cinder.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/cinder.yml) |

## Assessment

| Project | What it does | CI |
|---|---|---|
| [`nist-csf-assessment`](nist-csf-assessment/) | NIST CSF 2.0 assessment with POA&M reporting; `--evidence` maps findings from the other tools to CSF subcategories | [![nist-csf-assessment](https://github.com/Unskilled0ne/defense-stack/actions/workflows/nist-csf-assessment.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/nist-csf-assessment.yml) |

The stack runs together in [homelab](https://github.com/Unskilled0ne/homelab).
Related: [offensive](https://github.com/Unskilled0ne/offensive),
[ai-redteam](https://github.com/Unskilled0ne/ai-redteam),
[hardening-labs](https://github.com/Unskilled0ne/hardening-labs) and
[appsec-gates](https://github.com/Unskilled0ne/appsec-gates).

## License

MIT, see [LICENSE](LICENSE).
