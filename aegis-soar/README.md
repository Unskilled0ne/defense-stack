# aegis-soar

Receives security alerts, adds context, and responds automatically or after a person approves.

It accepts alerts from Wazuh, [shadowpot](https://github.com/Unskilled0ne/defense-stack/tree/main/shadowpot), [pi4-ndr-sensor](https://github.com/Unskilled0ne/defense-stack/tree/main/pi4-ndr-sensor) and other tools.

## How it works

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/alerts/webhook` | Runs a playbook immediately (phishing or brute force) |
| `POST /api/v1/alerts/wazuh` | The same, for Wazuh alerts |
| `POST /api/v1/alerts/investigate` | Investigates the alert and waits for approval |
| `GET /api/v1/verdicts/pending` | Lists decisions that need approval |
| `POST /api/v1/verdicts/{id}/approve` or `/reject` | Approves or rejects a decision |

Investigations use fixed rules, or an LLM if one is configured. Alert text is checked for prompt injection first, because attackers can control it.

## Run

```bash
git clone https://github.com/Unskilled0ne/defense-stack.git
cd defense-stack/aegis-soar
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt

./run_soar.py --test                 # three sample incidents
./run_soar.py --serve --port 8082    # API and dashboard
pytest
```

By default, every response is simulated and nothing outside the program changes.

## Integrations

| Purpose | Options | Setting |
|---|---|---|
| Block an IP address | `simulated`, `nftables`, `wazuh` | `SOAR_FIREWALL_DRIVER` |
| Disable an account | `simulated`, `okta`, `entra` | `SOAR_IDENTITY_DRIVER` |
| Create a case | `memory`, `thehive` | `SOAR_CASES_DRIVER` |
| Check reputation | VirusTotal, AbuseIPDB | `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` |
| Send a notification | Slack, Discord | `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL` |
| Block a domain | AdGuard Home | `adguard_url`, `ADGUARD_PASSWORD` |
| Investigate with an LLM | `ollama`, `openai`, `custom_api` | `llm` in `config.yaml` |

Each action is reported as `applied`, `simulated`, `refused` or `failed`.

Addresses in `firewall.never_block` are never blocked. Add your gateway, management hosts and the SOAR host.

### Settings for each service

```bash
# Okta
OKTA_ORG_URL=https://example.okta.com OKTA_API_TOKEN=... SOAR_IDENTITY_DRIVER=okta

# Entra ID: needs User.RevokeSessions.All and User.EnableDisableAccount.All
ENTRA_TENANT_ID=... ENTRA_CLIENT_ID=... ENTRA_CLIENT_SECRET=... SOAR_IDENTITY_DRIVER=entra

# Wazuh: set WAZUH_CA_BUNDLE for a self-signed certificate
WAZUH_API_URL=https://wazuh-manager:55000 WAZUH_API_USER=... WAZUH_API_PASSWORD=... SOAR_FIREWALL_DRIVER=wazuh

# TheHive 5
THEHIVE_URL=https://thehive.example THEHIVE_API_KEY=... SOAR_CASES_DRIVER=thehive
```

```yaml
# LLM, in config.yaml
llm:
  provider: "ollama"                 # or openai / custom_api with api_url and api_key
  ollama_url: "http://localhost:11434/api/generate"
  model: "qwen2.5-coder:7b"
```

### Real blocking with Docker

```bash
docker compose -f docker-compose.yml -f docker-compose.firewall.yml up -d
sudo nft list set inet aegis blocklist4    # blocked addresses and time left
```

This runs the container on the host network with `NET_ADMIN`. Blocks end automatically.

## Authentication

Every `/api/v1` endpoint needs a token. If nothing is configured, the API returns 503.

| Variable | Purpose |
|---|---|
| `SOAR_API_TOKENS` | Comma-separated tokens, one per client |
| `SOAR_PROXY_SECRET` | Secret sent by a reverse proxy in `X-Soar-Proxy-Secret` |
| `SOAR_AUTH_DISABLED` | `true` turns authentication off, for local development only |

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8082/api/v1/executions
```

## Evaluation

`python -m evaluation.harness` tests six sample incidents. The fixed rules classify all six correctly, and a simpler baseline gets five. Add `--require-llm` to test a model.

## Container image

Images are signed. To verify one:

```bash
cosign verify ghcr.io/unskilled0ne/defense-stack/aegis-soar:latest \
  --certificate-identity-regexp '^https://github.com/Unskilled0ne/defense-stack/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Limits

- Six incidents are too few to measure accuracy on real alerts.
- The nftables driver is tested on a real kernel. Okta, Entra ID, Wazuh, TheHive and the webhooks are tested only against local test servers.

`playbooks/` contains the same workflows for Tines and Shuffle.
