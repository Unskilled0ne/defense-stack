# harbinger

**A threat-intel pipeline that proves — in CI — it flags every known-bad event and stays silent on benign traffic.**

`harbinger` loads a **STIX 2.1** indicator feed (parsed and validated by the
official [`stix2`](https://stix2.readthedocs.io/) library), extracts the IOC
from each indicator's pattern, and matches the feed against a stream of JSON
events. Matches are enriched with the indicator's name, confidence and labels
and emitted as alerts.

```
STIX feed (C2 IP, exfil domain, dropper hash)
        │
        ▼
malicious stream ─► 3 alerts, each tied to its indicator   → DETECT
benign stream    ─► 0 alerts                                → NO FALSE POSITIVES
```

Both directions are asserted on every push. A detection pipeline that fires on
the bad traffic is only half the story — one that also stays quiet on normal
traffic is the half that keeps an analyst sane.

## What it matches

The feed ([`feed/indicators.stix.json`](feed/indicators.stix.json)) holds three
STIX indicators; harbinger maps each observable to the event fields it belongs
in:

| STIX object path | Example IOC | Event fields checked |
|---|---|---|
| `ipv4-addr:value` | `203.0.113.66` (Cobalt Strike C2) | `src_ip`, `dst_ip` |
| `domain-name:value` | `exfil.badguy.example` | `domain`, `dns_query` |
| `file:hashes.'SHA-256'` | `e3b0c4…b855` (dropper) | `sha256` |

Each alert carries the matched field, the IOC, the indicator name, its
confidence and its labels (e.g. `cobalt-strike`, `exfiltration`).

## Run it

Requires Docker.

```bash
bash tests/run_match.sh
```

Or directly:

```bash
pip install -r requirements.txt
python3 harbinger.py feed/indicators.stix.json events/stream.jsonl        # table
python3 harbinger.py feed/indicators.stix.json events/stream.jsonl --json  # machine-readable
```

Expected tail of the test:

```
 harbinger threat-intel: 7 passed, 0 failed
```

## Layout

```
feed/indicators.stix.json   the STIX 2.1 indicator bundle
events/stream.jsonl         events containing the three IOCs + benign lines
events/benign.jsonl         all-benign stream (must raise nothing)
harbinger.py                parse feed (stix2) -> extract IOCs -> match -> enrich
tests/test_harbinger.py     the two-way proof
tests/run_match.sh          runs it in a pinned Python image
.github/workflows/          CI: the match proof + shellcheck
```

## Limits (what this does and does not prove)

- **It models simple-equality STIX patterns** of the form
  `[ object-path = 'value' ]`, which is the shape of the vast majority of shared
  IOCs. Compound patterns (`AND`/`OR`/`FOLLOWEDBY`, comparison operators,
  qualifiers) are out of scope; a production matcher would use a full STIX
  pattern evaluator such as `stix2-matcher` against observed-data.
- **Matching is exact-value, point-in-time.** It does not do CIDR/range
  matching, domain-parent matching, fuzzy/defanged-IOC normalisation, or
  indicator expiry (`valid_until`). Those are deliberate next steps, not
  claims made here.
- **The feed and events are fixtures.** Real deployments pull indicators from a
  TIP/feed (MISP, OpenCTI, commercial) and run the match over a live event bus;
  this repo proves the *shape* of the pipeline and that it is correct in both
  directions, not throughput or feed management.
- **IOC matching is one detection layer.** It catches known-bad; it says nothing
  about novel infrastructure. Pair it with behavioural detections (see the
  companion `snare` and `effigy` repos).

## License

MIT — see [LICENSE](LICENSE).
