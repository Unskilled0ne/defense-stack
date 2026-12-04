#!/usr/bin/env python3
"""Two-way proof for harbinger: the malicious stream must raise exactly the
three expected alerts (each tied to the right indicator), and the benign stream
must raise none."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("harbinger", os.path.join(HERE, "..", "harbinger.py"))
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

FEED = os.path.join(HERE, "..", "feed", "indicators.stix.json")
STREAM = os.path.join(HERE, "..", "events", "stream.jsonl")
BENIGN = os.path.join(HERE, "..", "events", "benign.jsonl")

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    indicators = h.load_indicators(FEED)
    check("STIX feed parsed to 3 indicators", len(indicators) == 3, f"(got {len(indicators)})")

    alerts = h.match_events(indicators, STREAM)
    check("malicious stream raised exactly 3 alerts", len(alerts) == 3, f"(got {len(alerts)})")

    def matched(ioc, name):
        return any(a["ioc"] == ioc and a["indicator"] == name for a in alerts)

    check("C2 IP matched its indicator", matched("203.0.113.66", "Cobalt Strike C2 IP"))
    check("exfil domain matched its indicator", matched("exfil.badguy.example", "Exfil domain"))
    check("dropper hash matched its indicator",
          matched("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "Dropper SHA-256"))

    # every alert should carry enrichment (confidence + at least one label)
    check("alerts are enriched with confidence and labels",
          all(a["confidence"] is not None and a["labels"] for a in alerts))

    benign = h.match_events(indicators, BENIGN)
    check("benign stream raised no alerts (no false positives)", len(benign) == 0, f"(got {len(benign)})")

    print()
    print("=" * 46)
    print(f" harbinger threat-intel: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
