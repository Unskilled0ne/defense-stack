#!/usr/bin/env bash
# Benign baseline: ordinary admin activity that must NOT trip any rule.
set -e
ls -la /tmp >/dev/null
cat /etc/hostname >/dev/null
echo "healthy" > /tmp/status.txt
date >/dev/null
grep -c . /etc/hosts >/dev/null || true
