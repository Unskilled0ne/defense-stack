# defense-stack

Defensive security tools for detection, incident response and forensics.

Each project has its own README and tests.

## Sensors and deception

| Project | What it does | CI |
|---|---|---|
| [`nightjar`](nightjar/) | Detects suspicious activity on Linux with eBPF | [![nightjar](https://github.com/Unskilled0ne/defense-stack/actions/workflows/nightjar.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/nightjar.yml) |
| [`pi4-ndr-sensor`](pi4-ndr-sensor/) | Network monitoring on a Raspberry Pi with Suricata and Zeek | [![pi4-ndr-sensor](https://github.com/Unskilled0ne/defense-stack/actions/workflows/pi4-ndr-sensor.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/pi4-ndr-sensor.yml) |
| [`shadowpot`](shadowpot/) | SSH honeypot that records commands and captures downloads | [![shadowpot](https://github.com/Unskilled0ne/defense-stack/actions/workflows/shadowpot.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/shadowpot.yml) |

## Detection engineering and intel

| Project | What it does | CI |
|---|---|---|
| [`detection-forge`](detection-forge/) | Converts Sigma rules to Wazuh and tests them in Wazuh | [![detection-forge](https://github.com/Unskilled0ne/defense-stack/actions/workflows/detection-forge.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/detection-forge.yml) |
| [`effigy`](effigy/) | Runs attacker techniques in a container and checks that they are detected | [![effigy](https://github.com/Unskilled0ne/defense-stack/actions/workflows/effigy.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/effigy.yml) |
| [`harbinger`](harbinger/) | Compares events with a STIX threat feed | [![harbinger](https://github.com/Unskilled0ne/defense-stack/actions/workflows/harbinger.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/harbinger.yml) |

## Response and forensics

| Project | What it does | CI |
|---|---|---|
| [`aegis-soar`](aegis-soar/) | Investigates alerts and responds, with human approval | [![aegis-soar](https://github.com/Unskilled0ne/defense-stack/actions/workflows/aegis-soar.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/aegis-soar.yml) [![aegis-soar-container](https://github.com/Unskilled0ne/defense-stack/actions/workflows/aegis-soar-container.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/aegis-soar-container.yml) |
| [`specimen`](specimen/) | Analyses malware in a sandbox | [![specimen](https://github.com/Unskilled0ne/defense-stack/actions/workflows/specimen.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/specimen.yml) |
| [`cinder`](cinder/) | Collects evidence from a Linux system and looks for signs of compromise | [![cinder](https://github.com/Unskilled0ne/defense-stack/actions/workflows/cinder.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/cinder.yml) |

## Assessment

| Project | What it does | CI |
|---|---|---|
| [`nist-csf-assessment`](nist-csf-assessment/) | Scores an organisation against NIST CSF 2.0 and plans the fixes | [![nist-csf-assessment](https://github.com/Unskilled0ne/defense-stack/actions/workflows/nist-csf-assessment.yml/badge.svg)](https://github.com/Unskilled0ne/defense-stack/actions/workflows/nist-csf-assessment.yml) |

Several of these run in my [homelab](https://github.com/Unskilled0ne/homelab).
Related: [offensive](https://github.com/Unskilled0ne/offensive),
[ai-redteam](https://github.com/Unskilled0ne/ai-redteam),
[hardening-labs](https://github.com/Unskilled0ne/hardening-labs) and
[appsec-gates](https://github.com/Unskilled0ne/appsec-gates).

## License

[MIT](LICENSE)
