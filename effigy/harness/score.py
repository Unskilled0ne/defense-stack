#!/usr/bin/env python3
"""Score a strace trace against the effigy detection rules.

Reads the rule pack and a syscall trace, reports which rules matched, and (with
--expect ATTACK_ID) exits non-zero unless exactly the expected rule fired and
nothing else. With --expect-none, exits non-zero if any rule fired (the
false-positive check against benign activity).
"""
from __future__ import annotations

import argparse
import re
import sys


def load_rules(path):
    # Minimal YAML reader for this fixed schema (no external deps in the image).
    rules = []
    cur = None
    with open(path) as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if re.match(r"\s*#", line) or not line.strip():
                continue
            m = re.match(r"\s*-\s+id:\s*(.+)$", line)
            if m:
                if cur:
                    rules.append(cur)
                cur = {"id": m.group(1).strip()}
                continue
            m = re.match(r"\s+(\w+):\s*(.*)$", line)
            if m and cur is not None:
                key, val = m.group(1), m.group(2).strip()
                if val.startswith("'") and val.endswith("'"):
                    val = val[1:-1]
                cur[key] = val
    if cur:
        rules.append(cur)
    return rules


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", required=True)
    ap.add_argument("--trace", required=True)
    ap.add_argument("--expect", help="ATT&CK id that must be the only match")
    ap.add_argument("--expect-none", action="store_true")
    args = ap.parse_args()

    rules = load_rules(args.rules)
    with open(args.trace, errors="replace") as fh:
        trace = fh.read()

    fired = []
    for r in rules:
        pat = r.get("pattern", "")
        if pat and re.search(pat, trace):
            fired.append(r)

    for r in fired:
        print(f"  DETECTED {r['attack_id']} [{r['id']}] {r['name']}")

    if args.expect_none:
        if fired:
            print(f"[score] FAIL: {len(fired)} rule(s) fired on benign activity", file=sys.stderr)
            return 1
        print("[score] no detections on benign activity (good)", file=sys.stderr)
        return 0

    if args.expect:
        ids = {r["attack_id"] for r in fired}
        if ids == {args.expect}:
            print(f"[score] OK: {args.expect} detected, no spurious rules", file=sys.stderr)
            return 0
        print(f"[score] FAIL: expected only {args.expect}, got {sorted(ids)}", file=sys.stderr)
        return 1

    return 0 if fired else 1


if __name__ == "__main__":
    sys.exit(main())
