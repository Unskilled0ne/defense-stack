#!/usr/bin/env bash
# T1059.004 - Command and Scripting Interpreter: Unix Shell (base64-obfuscated)
set -e
# echo "id" | base64  -> aWQK ; decode and run
echo 'aWQK' | base64 -d | bash >/dev/null 2>&1 || true
