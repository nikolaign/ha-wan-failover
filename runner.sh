#!/bin/bash
set -u
cd -- "$(dirname -- "$0")" || exit 1
base=$(pwd -P)
command -v flock >/dev/null 2>&1 || exit 1
exec 9>runner.lock
flock -n 9 || exit 0
rm -f simulate_primary_down
child=''
stop() {
  if [ -n "$child" ]; then
    kill -TERM "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
  fi
  exit 0
}
trap stop TERM INT
while true; do
  python3 "$base/watchdog.py" --auto &
  child=$!
  wait "$child"
  child=''
  sleep 20 &
  child=$!
  wait "$child"
  child=''
done
