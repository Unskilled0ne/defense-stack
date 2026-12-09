#!/usr/bin/env python3
"""harbinger - a small threat-intel matching pipeline.

Load a STIX 2.1 bundle of indicators (parsed and validated by the official
`stix2` library), extract the IOC from each indicator's pattern, and match the
indicators against a stream of JSON events. Each match is enriched with the
indicator's name, confidence and labels and emitted as an alert.

Usage:
    harbinger.py FEED.stix.json EVENTS.jsonl [--json]

Exit code = number of alerts (0 when the stream is clean), so it gates in CI.

Pattern support: simple equality comparisons of the form
    [ <object-path> = '<value>' ]
which is the shape of the overwhelming majority of shared IOCs. Compound STIX
patterns are out of scope (see README).
"""
from __future__ import annotations

import json
import re
import sys

import stix2

# STIX observable object-path -> the event fields it should be compared against.
FIELD_MAP = {
    "ipv4-addr:value": ("src_ip", "dst_ip"),
    "ipv6-addr:value": ("src_ip", "dst_ip"),
    "domain-name:value": ("domain", "dns_query"),
    "url:value": ("url",),
    "file:hashes.'SHA-256'": ("sha256",),
    "file:hashes.SHA-256": ("sha256",),
    "file:hashes.'MD5'": ("md5",),
}

_EQ = re.compile(r"\[\s*(?P<path>[^=\]]+?)\s*=\s*'(?P<value>[^']+)'\s*\]")


def load_indicators(feed_path: str) -> list[dict]:
    """Parse + validate the STIX bundle, returning simplified indicator dicts."""
    with open(feed_path, encoding="utf-8") as fh:
        bundle = stix2.parse(fh.read())
    indicators = []
    for obj in bundle.objects:
        if getattr(obj, "type", None) != "indicator":
            continue
        m = _EQ.search(obj.pattern)
        if not m:
            continue  # skip patterns we do not model
        path = m.group("path").strip()
        indicators.append({
            "id": obj.id,
            "name": obj.name,
            "path": path,
            "value": m.group("value"),
            "fields": FIELD_MAP.get(path, ()),
            "confidence": getattr(obj, "confidence", None),
            "labels": list(getattr(obj, "labels", []) or []),
        })
    return indicators


def match_events(indicators: list[dict], events_path: str) -> list[dict]:
    alerts = []
    with open(events_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            for ind in indicators:
                for field in ind["fields"]:
                    if str(event.get(field, "")) == ind["value"]:
                        alerts.append({
                            "ts": event.get("ts"),
                            "event_type": event.get("event_type"),
                            "matched_field": field,
                            "ioc": ind["value"],
                            "indicator": ind["name"],
                            "indicator_id": ind["id"],
                            "confidence": ind["confidence"],
                            "labels": ind["labels"],
                        })
                        break
    return alerts


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    as_json = "--json" in argv
    if len(args) != 2:
        print("usage: harbinger.py FEED.stix.json EVENTS.jsonl [--json]", file=sys.stderr)
        return 255
    indicators = load_indicators(args[0])
    alerts = match_events(indicators, args[1])

    if as_json:
        print(json.dumps(alerts, indent=2))
    else:
        print(f"loaded {len(indicators)} indicator(s); scanned events -> {len(alerts)} alert(s)")
        for a in alerts:
            labels = ",".join(a["labels"]) or "-"
            print(f"  ALERT {a['ts']} {a['event_type']}: {a['matched_field']}={a['ioc']} "
                  f"-> {a['indicator']} (conf {a['confidence']}, {labels})")
    return min(len(alerts), 254)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
