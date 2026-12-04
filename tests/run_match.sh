#!/usr/bin/env bash
# Run the harbinger two-way proof inside a pinned Python image (installs the
# real stix2 library, which parses and validates the STIX feed).
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
docker run --rm -v "$PWD":/w -w /w python:3.12-slim sh -c '
  pip install -q -r requirements.txt >/dev/null 2>&1
  python3 tests/test_harbinger.py
'
