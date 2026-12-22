# harbinger

Compares JSON events with a STIX 2.1 threat feed and reports matches.

| Indicator | Event fields checked |
|---|---|
| IP address | `src_ip`, `dst_ip` |
| Domain | `domain`, `dns_query` |
| SHA-256 hash | `sha256` |

Each alert shows the matched value and the indicator's name, confidence and labels.

## Run

```bash
pip install -r requirements.txt
python3 harbinger.py feed/indicators.stix.json events/stream.jsonl
python3 harbinger.py feed/indicators.stix.json events/stream.jsonl --json
```

Run the tests with Docker:

```bash
bash tests/run_match.sh
```

The tests check that all three known bad events are reported and that normal events are not.

## Limits

- Only simple patterns such as `[ipv4-addr:value = '203.0.113.66']` are supported.
- Matching is exact. IP ranges, parent domains and expiry dates are not supported.
- The feed and events are samples.

## License

[MIT](LICENSE)
