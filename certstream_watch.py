#!/usr/bin/env python3
r"""
certstream_watch.py - live Certificate Transparency monitor.

Connects to a Certstream websocket, checks every hostname in every newly
issued certificate against the regexes in patterns.txt (same file as
crtsh_hunt.py; anything after "||" is ignored here), and alerts on matches.
Because matching happens locally, full regex works, including partial words
like "passkey" inside "setpasskey".

It only sees certificates issued while it is running, so run it as an
always-on service and use crtsh_hunt.py for history.

Setup:
    sudo apt install python3-websocket     # or: pip install websocket-client
    # Self-host the stream (recommended; public demo servers are unreliable):
    docker run -d --restart unless-stopped -p 8080:8080 \
        --name certstream 0rickyy0/certstream-server-go
    # Check the image's README for its current port and endpoint paths.

Examples:
    python3 certstream_watch.py -p patterns.txt -a allowlist.txt
    python3 certstream_watch.py -p patterns.txt -a allowlist.txt \
        -u ws://localhost:8080/domains-only -o live_hits.csv \
        --state live_seen.json

Every hit is written to the CSV and to hits.jsonl, and alerts go to every
channel configured in ~/.config/crtsh_hunt.env (webhook, email; see notify.py).
Hits are batched for --batch-seconds so a burst sends a single alert.
"""
import argparse
import csv
import json
import os
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crtsh_hunt import load_patterns, load_allowlist, allowed, base_domain  # noqa: E402
import notify  # noqa: E402

try:
    import websocket  # websocket-client
except ImportError:
    sys.exit("Missing module: sudo apt install python3-websocket  (or pip install websocket-client)")

FIELDS = ["seen_at_utc", "hostname", "base_domain", "matched_pattern",
          "all_names_on_cert", "issuer", "not_before", "ct_log"]


def extract(msg):
    """Return (hostnames, info) from a Certstream message (full, lite or domains-only)."""
    mtype = msg.get("message_type")
    data = msg.get("data")
    if mtype == "dns_entries" and isinstance(data, list):
        return data, {}
    if mtype == "certificate_update" and isinstance(data, dict):
        leaf = data.get("leaf_cert", {}) or {}
        issuer = (leaf.get("issuer") or {})
        info = {
            "issuer": issuer.get("aggregated") or issuer.get("O") or "",
            "not_before": leaf.get("not_before", ""),
            "ct_log": (data.get("source") or {}).get("name", ""),
        }
        return leaf.get("all_domains") or [], info
    return [], {}


class Watcher:
    def __init__(self, args):
        self.args = args
        self.patterns = load_patterns(args.patterns)
        if not self.patterns:
            sys.exit("No usable patterns.")
        self.searches = [c.search for c, _, _ in self.patterns]
        self.allow = load_allowlist(args.allowlist)
        self.seen = set()
        if args.state and os.path.exists(args.state):
            with open(args.state, encoding="utf-8") as fh:
                self.seen = set(json.load(fh))
        new_file = not os.path.exists(args.out)
        self.out = open(args.out, "a", newline="", encoding="utf-8")
        self.writer = csv.DictWriter(self.out, fieldnames=FIELDS)
        if new_file:
            self.writer.writeheader()
        self.count = 0
        self.count_at_report = 0
        self.last_report = time.time()
        self.pending = []          # hits waiting to be sent as one alert
        self.pending_since = None

    def save_state(self):
        if self.args.state:
            tmp = self.args.state + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(sorted(self.seen), fh)
            os.replace(tmp, self.args.state)

    def report(self):
        now = time.time()
        if now - self.last_report < self.args.stats_seconds:
            return
        rate = (self.count - self.count_at_report) / (now - self.last_report)
        print(f"[.] {datetime.now():%H:%M} {self.count} certs checked, {rate:,.0f}/s",
              file=sys.stderr)
        self.last_report, self.count_at_report = now, self.count

    def handle(self, raw):
        try:
            msg = json.loads(raw)
        except ValueError:
            return
        self.maybe_flush()
        names, info = extract(msg)
        if not names:
            return
        self.count += 1
        if self.count % 1000 == 0:
            self.report()
        searches = self.searches
        hits = [n for n in (x.strip().lstrip("*.") for x in names if x)
                if any(f(n) for f in searches)]
        if not hits:
            return
        clean = sorted({n.strip().lower().lstrip("*.") for n in names if n})
        for name in sorted({h.lower() for h in hits}):
            if name in self.seen or allowed(name, self.allow):
                continue
            for compiled, raw_rx, _ in self.patterns:
                if compiled.search(name):
                    self.alert(name, raw_rx, clean, info)
                    break

    def alert(self, name, rx, all_names, info):
        self.seen.add(name)
        rec = notify.make_record(
            "certstream", name, base_domain(name), rx, names=all_names,
            issuer=info.get("issuer", ""), not_before=info.get("not_before", ""),
            ct_log=info.get("ct_log", ""))
        row = {
            "seen_at_utc": rec["detected_at"],
            "hostname": name,
            "base_domain": rec["base_domain"],
            "matched_pattern": rx,
            "all_names_on_cert": " ".join(all_names[:20]),
            "issuer": rec["cert"]["issuer"],
            "not_before": rec["cert"]["not_before"],
            "ct_log": rec["cert"]["ct_log"],
        }
        self.writer.writerow(row)
        self.out.flush()
        notify.append_jsonl(self.args.jsonl, [rec])
        self.save_state()
        print(f"[HIT] {name}  (pattern {rx})  issuer={row['issuer'] or '?'}", flush=True)
        self.pending.append(rec)
        if self.pending_since is None:
            self.pending_since = time.time()

    def maybe_flush(self, force=False):
        """Send pending hits as one alert once they have waited --batch-seconds,
        so a burst of certificates produces one email, not dozens."""
        if not self.pending:
            return
        if force or time.time() - self.pending_since >= self.args.batch_seconds:
            batch, self.pending, self.pending_since = self.pending, [], None
            if self.args.no_notify:
                return
            results = notify.notify(batch)
            if results:
                print(f"[*] alert for {len(batch)} hit(s): {results}", file=sys.stderr)

    def run(self):
        backoff = 5
        while True:
            print(f"[*] connecting to {self.args.url}", file=sys.stderr)
            ws = websocket.WebSocketApp(
                self.args.url,
                on_open=lambda w: print("[+] connected", file=sys.stderr),
                on_message=lambda w, m: self.handle(m),
                on_error=lambda w, e: print(f"[!] {e}", file=sys.stderr),
            )
            started = time.time()
            # skip_utf8_validation: websocket-client's pure-Python UTF-8 check was
            # the main bottleneck; skipping it roughly doubles throughput. The feed
            # is our own local server, so the check adds nothing.
            ws.run_forever(ping_interval=30, ping_timeout=10, skip_utf8_validation=True)
            self.maybe_flush(force=True)   # don't hold alerts while reconnecting
            if time.time() - started > 60:
                backoff = 5  # it was a healthy connection; reset backoff
            print(f"[!] disconnected; reconnecting in {backoff}s", file=sys.stderr)
            time.sleep(backoff)
            backoff = min(backoff * 2, 300)

    def shutdown(self):
        self.maybe_flush(force=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-p", "--patterns", required=True)
    ap.add_argument("-a", "--allowlist")
    ap.add_argument("-u", "--url", default="ws://localhost:8080/domains-only",
                    help="Certstream websocket URL (default: local certstream-server-go)")
    ap.add_argument("-o", "--out", default="certstream_hits.csv", help="CSV to append hits to")
    ap.add_argument("--state", help="JSON file of hostnames already alerted on")
    ap.add_argument("--jsonl", default="hits.jsonl",
                    help="JSON-lines file of hit records for later verification ('' to disable)")
    ap.add_argument("--webhook", help="Slack/Teams webhook URL (overrides CT_WEBHOOK)")
    ap.add_argument("--batch-seconds", type=int, default=60,
                    help="collect hits for this long before alerting (default 60)")
    ap.add_argument("--no-notify", action="store_true", help="log hits only, send no alerts")
    ap.add_argument("--stats-seconds", type=int, default=300,
                    help="print throughput stats this often (default 300)")
    args = ap.parse_args()
    notify.load_env()
    if args.webhook:
        os.environ["CT_WEBHOOK"] = args.webhook
    print(f"[*] alert channels: {', '.join(notify.channels()) or 'none configured'}",
          file=sys.stderr)
    w = Watcher(args)
    try:
        w.run()
    except KeyboardInterrupt:
        print("\n[*] stopped", file=sys.stderr)
    finally:
        w.shutdown()


if __name__ == "__main__":
    main()
