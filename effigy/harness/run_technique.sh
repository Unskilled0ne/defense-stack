#!/usr/bin/env bash
# Execute one technique under strace and emit the trace path.
# Usage: run_technique.sh <technique.sh> <out-trace>
set -euo pipefail
tech="$1"; out="$2"
strace -f -s 256 -e trace=execve,openat -o "$out" bash "$tech" >/dev/null 2>&1 || true
