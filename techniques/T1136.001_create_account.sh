#!/usr/bin/env bash
# T1136.001 - Create Account: Local Account
set -e
useradd -m -s /bin/bash shadowadmin 2>/dev/null || true
