#!/usr/bin/env bash
# One-time setup: system packages, Python virtual environment, local config files.
# Safe to re-run.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Installing system packages (sudo)..."
sudo apt-get update -qq
sudo apt-get install -y python3-venv postgresql-client

if [ ! -x .venv/bin/python ]; then
    echo "[*] Creating virtual environment in .venv"
    python3 -m venv .venv
fi
echo "[*] Installing Python packages"
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt

for f in patterns allowlist; do
    if [ ! -f "$f.txt" ]; then
        cp "$f.example.txt" "$f.txt"
        echo "[*] Created $f.txt from the example: edit it before running"
    fi
done
chmod +x crtsh_hunt.py certstream_watch.py cron/run_daily.sh setup.sh
mkdir -p logs

echo "[*] Checking..."
.venv/bin/python crtsh_hunt.py -h > /dev/null
.venv/bin/python -c "import websocket" && echo "[+] Setup complete. Use .venv/bin/python, or: source .venv/bin/activate"
