#!/usr/bin/env bash
# Daily crt.sh sweep: finds certificates issued in the last 3 days that the
# live watcher may have missed while it was down. New hits go to
# logs/crtsh_hits_<date>.csv and hits.jsonl, and one alert is sent to every
# channel configured in ~/.config/crtsh_hunt.env (see notify.py).
set -u
cd "$(dirname "$0")/.." || exit 1
mkdir -p logs

# Use the project's virtual environment if it exists, else system Python.
PY=".venv/bin/python"
[ -x "$PY" ] || PY="/usr/bin/python3"

out="logs/crtsh_hits_$(date +%F).csv"
"$PY" crtsh_hunt.py -p patterns.txt -a allowlist.txt \
    --days 3 --state crtsh_seen.json -o "$out" --notify
rc=$?

echo "$(date -Is) crtsh_hunt exit=$rc"
[ "$rc" -eq 2 ] && exit 0 || exit "$rc"
