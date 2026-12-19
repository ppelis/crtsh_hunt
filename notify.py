#!/usr/bin/env python3
"""
notify.py - alerting and hit records shared by crtsh_hunt.py and certstream_watch.py.

Two jobs:
  1. make_record() / append_jsonl(): one JSON object per hit, appended to a
     JSON-lines file (default hits.jsonl). This is the hand-off format for
     later automated verification (e.g. an agent that enriches and scores each
     hit before a human acts). Schema: "crtsh_hunt.hit/v1" (see README).
  2. notify(): send a batch of hits to every configured channel.

Channels are configured with environment variables, normally kept in
~/.config/crtsh_hunt.env (chmod 600). That file is loaded automatically;
variables already set in the environment win.

    # Slack / Teams incoming webhook
    CT_WEBHOOK=https://hooks.slack.com/services/XXX/YYY/ZZZ

    # Email (SMTP). Required: SMTP_HOST, ALERT_EMAIL_TO
    SMTP_HOST=smtp.office365.com
    SMTP_PORT=587                  # 587 = STARTTLS, 465 = SSL
    SMTP_SECURITY=starttls         # starttls | ssl | none
    SMTP_USER=alerts@example.com
    SMTP_PASS=app-password-here
    SMTP_FROM=alerts@example.com   # defaults to SMTP_USER
    ALERT_EMAIL_TO=soc@example.com,oncall@example.com

Hostnames are "defanged" in alerts (login[.]example[.]com) so nobody clicks a
live phishing link by accident.

Test every configured channel:
    .venv/bin/python notify.py --test
"""
import json
import os
import smtplib
import socket
import ssl
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage

SCHEMA = "crtsh_hunt.hit/v1"
ENV_FILE = os.path.expanduser("~/.config/crtsh_hunt.env")


# ---------------------------------------------------------------- config

def load_env(path=ENV_FILE):
    """Load KEY=VALUE lines into os.environ without overriding existing vars."""
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip().removeprefix("export ").strip()
                val = val.strip().strip('"').strip("'")
                os.environ.setdefault(key, val)
    except FileNotFoundError:
        pass


def channels():
    """Return the names of configured channels."""
    load_env()
    out = []
    if os.environ.get("CT_WEBHOOK"):
        out.append("webhook")
    if os.environ.get("SMTP_HOST") and os.environ.get("ALERT_EMAIL_TO"):
        out.append("email")
    return out


# ---------------------------------------------------------------- records

def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_record(source, hostname, base_domain, matched_pattern, names=None,
                issuer="", not_before="", not_after="", crtsh_id="", ct_log=""):
    """Build one hit record (schema crtsh_hunt.hit/v1)."""
    return {
        "schema": SCHEMA,
        "detected_at": utcnow(),
        "source": source,                     # "certstream" or "crtsh"
        "hostname": hostname,
        "base_domain": base_domain,
        "matched_pattern": matched_pattern,
        "cert": {
            "names": list(names or [hostname]),
            "issuer": issuer,
            "not_before": str(not_before or ""),
            "not_after": str(not_after or ""),
            "crtsh_id": str(crtsh_id or ""),
            "ct_log": ct_log,
        },
        "links": {
            "crtsh": f"https://crt.sh/?q={urllib.parse.quote(hostname)}",
            "urlscan_search": "https://urlscan.io/search/#"
                              + urllib.parse.quote(f'page.domain:"{hostname}"'),
        },
        # Filled in later by verification (agent or analyst):
        "verification": {"status": "unverified", "verdict": None,
                         "confidence": None, "evidence": [], "verified_at": None},
    }


def append_jsonl(path, records):
    """Append records to a JSON-lines file (one object per line)."""
    if not path or not records:
        return
    with open(path, "a", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, separators=(",", ":")) + "\n")


# ---------------------------------------------------------------- formatting

def defang(name):
    return name.replace(".", "[.]")


def summary(records):
    n = len(records)
    first = defang(records[0]["hostname"])
    subject = f"[crtsh_hunt] {n} possible phishing domain{'s' if n != 1 else ''}: {first}"
    lines = [
        f"crtsh_hunt found {n} new hostname{'s' if n != 1 else ''} matching your phishing patterns.",
        "Hostnames are defanged. Do NOT visit them from a corporate device;",
        "use urlscan.io or an isolated analysis machine.",
        "",
    ]
    for r in records[:50]:
        c = r["cert"]
        others = [defang(x) for x in c["names"] if x != r["hostname"]][:5]
        lines += [
            f"* {defang(r['hostname'])}",
            f"    pattern:   {r['matched_pattern']}",
            f"    source:    {r['source']}   issuer: {c['issuer'] or '?'}",
            f"    issued:    {c['not_before'] or '?'}",
        ]
        if others:
            lines.append(f"    also on cert: {', '.join(others)}")
        lines += [f"    crt.sh:    {r['links']['crtsh']}",
                  f"    urlscan:   {r['links']['urlscan_search']}", ""]
    if n > 50:
        lines.append(f"... and {n - 50} more (see the hits file).")
    lines.append(f"Sent by crtsh_hunt on {socket.gethostname()} at {utcnow()}")
    return subject, "\n".join(lines)


# ---------------------------------------------------------------- channels

def send_webhook(subject, body):
    url = os.environ["CT_WEBHOOK"]
    data = json.dumps({"text": f"*{subject}*\n{body[:3500]}"}).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=15).read()


def send_email(subject, body):
    host = os.environ["SMTP_HOST"]
    security = os.environ.get("SMTP_SECURITY", "starttls").lower()
    port = int(os.environ.get("SMTP_PORT", "465" if security == "ssl" else "587"))
    user = os.environ.get("SMTP_USER", "")
    password = os.environ.get("SMTP_PASS", "")
    sender = os.environ.get("SMTP_FROM") or user
    recipients = [x.strip() for x in os.environ["ALERT_EMAIL_TO"].split(",") if x.strip()]
    if not sender:
        raise ValueError("set SMTP_FROM or SMTP_USER")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)

    ctx = ssl.create_default_context()
    if security == "ssl":
        server = smtplib.SMTP_SSL(host, port, timeout=30, context=ctx)
    else:
        server = smtplib.SMTP(host, port, timeout=30)
    with server:
        if security == "starttls":
            server.starttls(context=ctx)
        if user and password:
            server.login(user, password)
        server.send_message(msg)


SENDERS = {"webhook": send_webhook, "email": send_email}
# Future channels (e.g. "sms" via Twilio) plug in here: add a sender
# function, register it in SENDERS, and detect its env vars in channels().


def notify(records):
    """Send one alert for a batch of hit records to every configured channel.
    Never raises; returns {channel: "ok" | error string}."""
    if not records:
        return {}
    subject, body = summary(records)
    results = {}
    for name in channels():
        try:
            SENDERS[name](subject, body)
            results[name] = "ok"
        except Exception as e:
            results[name] = f"{type(e).__name__}: {e}"
            print(f"[!] {name} alert failed: {results[name]}", file=sys.stderr)
    return results


def main():
    if "--test" not in sys.argv:
        print(__doc__)
        return
    configured = channels()
    if not configured:
        sys.exit(f"No channels configured. Add settings to {ENV_FILE} (see notify.py -h).")
    rec = make_record("test", "test.phish.example", "phish.example", r"^test\.",
                      names=["test.phish.example", "www.test.phish.example"],
                      issuer="Test CA")
    print(f"[*] sending a test alert via: {', '.join(configured)}")
    results = notify([rec])
    for k, v in results.items():
        print(f"    {k}: {v}")
    sys.exit(0 if all(v == "ok" for v in results.values()) else 1)


if __name__ == "__main__":
    main()
