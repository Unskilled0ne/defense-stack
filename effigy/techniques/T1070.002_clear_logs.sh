#!/usr/bin/env bash
# T1070.002 - Indicator Removal: Clear Linux System Logs
set -e
mkdir -p /var/log
: > /var/log/auth.log
