# crtsh_hunt

Find phishing domains that impersonate your organization by watching
**Certificate Transparency (CT) logs**: every publicly trusted TLS certificate
is logged, so a phishing site usually shows up in the logs before anyone
is targeted with it.

The project has two tools that share one patterns file:

| Tool | What it does | When to use it |
|---|---|---|
| `crtsh_hunt.py` | Searches crt.sh for certificates that are already logged | Historical sweeps and a daily catch-up |
| `certstream_watch.py` | Checks each new certificate against your regexes as it is issued | Always-on, real-time alerting |

## Requirements

- Linux (tested on Kali rolling), Python 3.9+
- `postgresql-client` for the crt.sh database backend
- Docker, for the self-hosted Certstream feed
- Python packages listed in `requirements.txt`, installed into a virtual
  environment (`.venv`) by `setup.sh`

Docker, one time:

```bash
sudo apt install -y docker.io docker-compose
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"      # then log out and back in
```

## Setup

```bash
git clone https://github.com/ppelis/crtsh_hunt.git ~/tools/crtsh_hunt
cd ~/tools/crtsh_hunt
./setup.sh          # apt packages, .venv, and patterns.txt / allowlist.txt from the examples
```

Then edit `patterns.txt` (your brand/tag and known bad domains) and
`allowlist.txt` (your legitimate domains).

`patterns.txt`, `allowlist.txt`, `.venv/`, results and state files are
git-ignored, so your organization-specific data never gets committed.

### Using the virtual environment

Run the scripts with the environment's Python:

```bash
.venv/bin/python crtsh_hunt.py ...
```

Or activate it once per terminal, after which `./crtsh_hunt.py` works as normal:

```bash
source .venv/bin/activate
```

The systemd service and the daily cron job already use `.venv/bin/python`.

### Patterns format

```
regex  || crt.sh search terms
^acme\.                         || acme.%
(set|my|get)[-]?passkey         || %setpasskey%, %mypasskey%
```

- **Regex** (left of `||`): matched against every hostname locally,
  case-insensitive. Used by both tools.
- **crt.sh terms** (right of `||`): wildcard searches sent to crt.sh. `%` is the
  wildcard. Each term must be a **whole label or domain**: crt.sh can't find
  `passkey` inside `setpasskey`. The live watcher handles partial-word matches.

## Historical search: `crtsh_hunt.py`

```bash
source .venv/bin/activate
./crtsh_hunt.py -p patterns.txt -a allowlist.txt --include-expired -o hits.csv
./crtsh_hunt.py -p patterns.txt -a allowlist.txt --days 30 --state crtsh_seen.json -o new.csv
```

| Option | Meaning |
|---|---|
| `--backend db` | Default. Queries crt.sh's public PostgreSQL database (`psql`); reliable |
| `--backend web` | Uses the crt.sh website JSON; frequent 502/timeouts |
| `--days N` | Only certificates issued in the last N days |
| `--include-expired` | Include expired certificates |
| `--state FILE` | Report only hostnames not seen in earlier runs |

Exit code `2` = new hits found (useful for alerting), `0` = none.

## Live monitoring: `certstream_watch.py`

1. Start a self-hosted Certstream feed:

   ```bash
   docker compose up -d          # or: docker-compose up -d
   docker compose logs -f certstream
   ```

2. Run the watcher:

   ```bash
   ./certstream_watch.py -p patterns.txt -a allowlist.txt \
       -o live_hits.csv --state live_seen.json
   ```

   Default feed URL is `ws://localhost:8080/domains-only`. Change it with `-u`
   if your Certstream server uses another port or path.

### "client's buffer is full" in the Certstream log

This means the watcher read certificates more slowly than the server sent them,
so the server skipped some for it. Skipped certificates are never checked.

- **Watcher speed:** it skips websocket-client's slow pure-Python UTF-8 check,
  which roughly doubled throughput in testing. It also prints its rate every
  5 minutes (`--stats-seconds`).
- **Bursts:** the server can send far more than its usual rate, for example
  while catching up after a CT log worker restarts. Give it a bigger per-client
  buffer:

  ```bash
  ls /usr/share/doc/certstream-server-go/examples/      # from: sudo apt install certstream-server-go
  zcat -f /usr/share/doc/certstream-server-go/examples/config.sample.yaml* > certstream-config.yaml
  grep -n -A4 buffer_sizes certstream-config.yaml       # raise the websocket / per-client value, e.g. x10
  ```

  Then uncomment the `volumes:` lines in `docker-compose.yml` and run
  `docker compose up -d`.
- **Check the result:** `docker logs --since 10m certstream | grep -c "buffer is full"`
  should drop to 0, or only appear during short bursts.

## Alerts

Both tools send alerts through `notify.py` to every channel you configure in
`~/.config/crtsh_hunt.env`. That file lives outside the repo, so passwords are
never committed.

```bash
mkdir -p ~/.config
cp crtsh_hunt.env.example ~/.config/crtsh_hunt.env
chmod 600 ~/.config/crtsh_hunt.env
nano ~/.config/crtsh_hunt.env          # uncomment and fill in a channel
.venv/bin/python notify.py --test      # sends a test alert to each channel
```

| Channel | Settings |
|---|---|
| Slack / Teams | `CT_WEBHOOK` |
| Email (SMTP) | `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `ALERT_EMAIL_TO` |

How alerts behave:

- **Live watcher:** hits are batched for 60 seconds (`--batch-seconds`), so a
  burst of certificates sends one alert. Use `--no-notify` to log hits only.
- **`crtsh_hunt.py`:** add `--notify` to send one alert for all new hits.
  The daily cron job does this.
- **Defanged hostnames:** hostnames in alerts are written as
  `login[.]example[.]com`, so they can't be clicked by accident.

For Microsoft 365 email, the sending mailbox needs SMTP AUTH enabled.
Alternatively, use your mail relay with `SMTP_SECURITY=none` on an internal host.

New channels (for example SMS) plug into `SENDERS` in `notify.py`.

## Hit records for verification (`hits.jsonl`)

Every new hit from either tool is appended to `hits.jsonl` (change with
`--jsonl`), one JSON object per line. This is the hand-off point for automated
verification before anyone takes action.

```json
{
  "schema": "crtsh_hunt.hit/v1",
  "detected_at": "2026-12-13T12:33:13Z",
  "source": "crtsh | certstream",
  "hostname": "acme.setpasskey.net",
  "base_domain": "setpasskey.net",
  "matched_pattern": "^acme\\.",
  "cert": {"names": ["..."], "issuer": "...", "not_before": "...",
           "not_after": "...", "crtsh_id": "...", "ct_log": "..."},
  "links": {"crtsh": "https://crt.sh/?q=...", "urlscan_search": "https://urlscan.io/search/#..."},
  "verification": {"status": "unverified", "verdict": null, "confidence": null,
                   "evidence": [], "verified_at": null}
}
```

A verifier (agent or analyst) reads unverified records, adds evidence such as
DNS, domain age, hosting and a urlscan.io screenshot, and fills in
`verification`. People then act on confirmed verdicts.

## Run it unattended

### Live watcher as a systemd user service

```bash
mkdir -p ~/.config/systemd/user
cp systemd/certstream-watch.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now certstream-watch
sudo loginctl enable-linger "$USER"     # keep it running after logout/reboot
journalctl --user -u certstream-watch -f
```

The unit assumes the repo is at `~/tools/crtsh_hunt` and that `./setup.sh` has
created `.venv`. After editing the unit, run `systemctl --user daemon-reload`.

### Daily crt.sh sweep (cron)

```bash
chmod +x cron/run_daily.sh
(crontab -l 2>/dev/null; grep -v '^#' cron/crtsh_hunt.cron) | crontab -
crontab -l                               # confirm
```

Runs at 06:17 daily and looks back 3 days. It writes `logs/crtsh_hits_<date>.csv`,
appends to `hits.jsonl`, and alerts every configured channel.

## Triage a hit

1. Look up its DNS records, registration date (`whois`), and hosting.
2. Screenshot it safely with urlscan.io, never from a corporate browser.
3. If it's malicious, block it at DNS, proxy, and EDR, then report it to the
   registrar and host.
4. Add the new domain to `patterns.txt` so look-alikes are caught.

## Limitations

- Sites using a wildcard certificate (`*.example.com`) don't reveal their
  subdomain tag, so keep generic keyword patterns as well.
- Sites with no public TLS certificate never appear in CT logs. Pair this with
  blocking newly registered domains.
- crt.sh is a free community service; please keep `--sleep` at 3 seconds or
  more and avoid very broad searches.

## License

MIT. See [LICENSE](LICENSE).
