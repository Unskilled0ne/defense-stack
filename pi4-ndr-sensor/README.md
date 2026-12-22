# pi4-ndr-sensor

Network monitoring on a Raspberry Pi 4. Suricata and Zeek watch the traffic, and a Python service sends their events to a SOAR such as [aegis-soar](https://github.com/Unskilled0ne/defense-stack/tree/main/aegis-soar).

| Part | Purpose |
|---|---|
| Suricata | Known attack signatures, reduced to 3,500 rules to fit the Pi |
| Zeek | DNS, HTTP, TLS and connection logs |
| `dns-tunnel-detect.zeek` | Possible DNS tunnels |
| Forwarder | Combines, filters and sends events |

The forwarder:

- removes repeated alerts
- raises the severity when an IP address or domain is on the blocklist
- continues from the same place after a restart or log rotation
- drops old low-severity events first if its queue is full
- serves `/health` and Prometheus `/metrics` on port 9100

## Install

Requires Raspberry Pi OS Lite (64-bit) and a switch mirror port connected to `eth0`.

```bash
git clone https://github.com/Unskilled0ne/defense-stack.git
cd defense-stack/pi4-ndr-sensor
sudo ./deploy/install.sh
```

Set the SOAR address in `/etc/pi4-ndr/forwarder.yaml`:

```yaml
sensor:
  id: "pi4-ndr-01"
forwarding:
  endpoint_url: "https://<soar-host>:8000/api/v1/alerts/investigate"
  mode: "aegis_soar"     # or ndr_spec for plain events
  batch_size: 50
  flush_interval_seconds: 2.0
```

Start it:

```bash
sudo systemctl start promiscuous-tap suricata pi4-ndr-forwarder
python3 run_forwarder.py test-config -c /etc/pi4-ndr/forwarder.yaml
python3 run_forwarder.py top
```

Optional steps:

```bash
sudo ./deploy/setup_storage.sh LOOT        # store logs on a USB drive labelled LOOT
sudo ./deploy/setup_ram_storage.sh 256M    # or store logs in memory
echo '15 4 * * * root /opt/pi4-ndr-sensor/scripts/update_threat_intel.sh' | sudo tee /etc/cron.d/pi4-ndr-intel   # update the blocklist daily
```

The health page listens on all interfaces. Use `--health-host 127.0.0.1` to limit it.

## Search the logs

```bash
python3 run_forwarder.py hunt --ip 192.168.1.100 -s dns,ssl -o host.md
python3 run_forwarder.py hunt -q 'beacon|c2' --regex --format json
```

## Test

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest
python3 scripts/simulate_attack_pipeline.py    # sends a simulated attack through the forwarder
```

## Limits

- The memory limits have not been measured on a busy network.
- Encrypted traffic shows only the destination and server name.

## License

[MIT](LICENSE)
