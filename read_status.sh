#!/bin/sh
# Run in Home Assistant Core or the SSH app. No network calls.
file="$(dirname "$0")/status.json"
stamp=$(stat -c %Y "$file" 2>/dev/null) || stamp=0
now=$(date +%s)
if [ "$stamp" -gt 0 ] && [ "$now" -ge "$stamp" ] && [ "$((now-stamp))" -le 120 ]; then
    cat "$file" 2>/dev/null && exit 0
fi
printf '%s\n' '{"health":"stale","fiber":"unknown","lte":"unknown","active":"unknown"}'
