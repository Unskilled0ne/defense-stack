#!/usr/bin/env bash
# effigy purple-team run: detonate every technique under the strace sensor and
# assert the matching detection fires, then run a benign baseline and assert no
# detection fires. Prints an ATT&CK coverage scoreboard.
#
# Runs inside the effigy container (needs CAP_SYS_PTRACE for strace).
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
RULES=detections/rules.yaml
TRACE=/tmp/effigy.trace

PASS=0; FAIL=0
echo "=============== effigy emulation ==============="

for tech in techniques/*.sh; do
  # the ATT&CK id is the leading token of the filename (e.g. T1053.003_cron.sh)
  aid="$(basename "$tech" | sed -E 's/_.*//')"
  bash harness/run_technique.sh "$tech" "$TRACE"
  if python3 harness/score.py --rules "$RULES" --trace "$TRACE" --expect "$aid"; then
    PASS=$((PASS+1))
  else
    echo "  MISS: $aid ($tech) not detected as expected"
    FAIL=$((FAIL+1))
  fi
done

echo "------------------------------------------------"
echo "false-positive check: benign baseline"
bash harness/run_technique.sh samples/benign.sh "$TRACE"
if python3 harness/score.py --rules "$RULES" --trace "$TRACE" --expect-none; then
  PASS=$((PASS+1))
else
  echo "  FALSE POSITIVE: benign activity tripped a rule"
  FAIL=$((FAIL+1))
fi

echo "================================================"
TOTAL=$(find techniques -name '*.sh' | wc -l)
echo " techniques: ${TOTAL} | checks passed: ${PASS} | failed: ${FAIL}"
echo "================================================"
[[ "$FAIL" -eq 0 ]]
