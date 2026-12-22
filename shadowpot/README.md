# shadowpot

An SSH honeypot. Attackers log in to a fake Ubuntu shell, and it records their passwords, commands and downloads as JSON.

| Activity | ATT&CK |
|---|---|
| Login attempt | T1110.001 |
| Successful login | T1078.003 |
| System information (`uname`, `uptime`) | T1082 |
| Account information (`whoami`, `id`) | T1087.001 |
| Network information (`ip a`, `netstat`) | T1016 |
| Download (`curl`, `wget`) | T1105 |
| Any other command | T1059.004 |

## Run

```bash
git clone https://github.com/Unskilled0ne/defense-stack.git
cd defense-stack/shadowpot
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt

./run.py                            # SSH on 2222, dashboard on 8080
./run.py --ssh-port 22 --no-web     # no dashboard
python3 tests/simulate_attack.py    # send a test attack
pytest
```

Events are written to `logs/shadowpot.json`. Settings are in `config.yaml`. By default, every password is accepted.

**Before you expose it:** the dashboard has no login and listens on all interfaces. Set `dashboard.host` to `127.0.0.1`.

## Safe downloads

The honeypot downloads files that attackers request, so they could use it to reach the internal network. [`safefetch.py`](shadowpot/safefetch.py) prevents this:

- Only public addresses are allowed.
- The address is checked when connecting, which also covers redirects and DNS rebinding.
- Downloads are limited to 10 MB and three redirects.
- Saved files are never executable.

## Wazuh

1. Copy `wazuh/shadowpot_decoders.xml` to `/var/ossec/etc/decoders/` on the manager.
2. Copy `wazuh/shadowpot_rules.xml` to `/var/ossec/etc/rules/`.
3. Add `wazuh/ossec.conf.snippet` to the agent's `ossec.conf`.
4. Restart the manager and the agent.

Brute-force attacks and captured files can also be sent to [aegis-soar](https://github.com/Unskilled0ne/defense-stack/tree/main/aegis-soar). See `integrations.soar` in the configuration.

## Privacy

IP location uses ip-api.com over HTTP, so attacker addresses are sent to that service. To turn it off, set `threat_intel.enable_geoip: false`.

## Container image

Images are signed. To verify one:

```bash
cosign verify ghcr.io/unskilled0ne/defense-stack/shadowpot:latest \
  --certificate-identity-regexp '^https://github.com/Unskilled0ne/defense-stack/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
