#!/usr/bin/env python3
r"""
crtsh_hunt.py - search crt.sh (Certificate Transparency) for possible phishing
domains using a file of regex patterns.

crt.sh itself does not support regex, so for each pattern the script:
  1. sends crt.sh a wildcard (SQL LIKE) search term, either one you give
     or one derived automatically from the regex, then
  2. applies the full regex locally to every hostname returned.

Patterns file format (one per line, '#' starts a comment):
    ^acme\.                                  -> search term auto-derived ("acme.%")
    (office|entra)[-]?sso\.                  -> auto-derived ("%office%")
    (set|pass)key(kit)?\.  || %setkey%, %passkey%, %keykit%
                                             -> explicit crt.sh terms after "||"

Auto-derivation picks the longest literal in the regex (minimum 4 chars).
Use explicit terms when the regex has alternation or short literals, because
a term like "%sso%" is too broad and crt.sh will usually time out.

Backends:
    --backend db  (default) queries crt.sh's public PostgreSQL database with
                  the psql client (apt install postgresql-client). Much more
                  reliable than the website. Matching uses crt.sh's full-text
                  index, so the text between the %s must be a WHOLE label or
                  domain ("acme.%", "%loginportal%", "%.example-sso.com"). It will
                  not find "passkey" inside "setpasskey"; use certstream_watch.py
                  for that kind of partial-word hunting.
    --backend web uses https://crt.sh/?q=...&output=json (frequent 502s).

Examples:
    python3 crtsh_hunt.py -p patterns.txt -o hits.csv
    python3 crtsh_hunt.py -p patterns.txt -a allowlist.txt --days 30 \
        --state seen.json -o new_hits.csv          # cron-friendly: new hits only

Stdlib only (Python 3.8+).
"""
import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

CRTSH = "https://crt.sh/"
UA = "crtsh-hunt/1.0 (defensive phishing-domain monitoring)"


def load_patterns(path):
    """Return list of (compiled_regex, raw_regex, [search_terms])."""
    out = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = re.split(r"\s+#|^#", line, maxsplit=1)[0].strip()  # strip comments
            if not line:
                continue
            if "||" in line:
                rx, terms = line.split("||", 1)
                rx = rx.strip()
                terms = [t.strip() for t in terms.split(",") if t.strip()]
            else:
                rx, terms = line, []
            try:
                compiled = re.compile(rx, re.IGNORECASE)
            except re.error as e:
                print(f"[!] line {n}: bad regex {rx!r}: {e}", file=sys.stderr)
                continue
            if not terms:
                t = derive_term(rx)
                if not t:
                    print(f"[!] line {n}: can't derive a search term from {rx!r}; "
                          f"add one with '|| %term%'", file=sys.stderr)
                    continue
                terms = [t]
            out.append((compiled, rx, terms))
    return out


def derive_term(rx):
    """Turn a regex into a crt.sh LIKE term using its longest literal run."""
    anchored = rx.startswith("^")
    body = rx[1:] if anchored else rx
    # Literal runs: letters, digits, hyphen, escaped dot.
    runs = re.findall(r"(?:[a-z0-9-]|\\\.)+", body, re.IGNORECASE)
    runs = [r.replace("\\.", ".") for r in runs]
    # A run followed by a quantifier (?, *, {0,...}) is optional; drop it.
    runs = [r for r in runs if not re.search(re.escape(r.replace(".", "\\.")) + r"[?*{]", body)]
    if not runs:
        return None
    # Anchored pattern whose first run is at the very start -> prefix search.
    first = re.match(r"(?:[a-z0-9-]|\\\.)+", body, re.IGNORECASE)
    if anchored and first and len(first.group(0).replace("\\.", ".")) >= 4:
        return first.group(0).replace("\\.", ".") + "%"
    best = max(runs, key=len)
    if len(best.strip(".-")) < 4:
        return None
    return f"%{best}%"


def load_allowlist(path):
    if not path:
        return set()
    with open(path, encoding="utf-8") as fh:
        return {l.strip().lower().lstrip("*.") for l in fh if l.strip() and not l.startswith("#")}


def allowed(name, allow):
    return any(name == a or name.endswith("." + a) for a in allow)


def query_crtsh(term, exclude_expired, retries, timeout):
    params = {"q": term, "output": "json"}
    if exclude_expired:
        params["exclude"] = "expired"
    url = CRTSH + "?" + urllib.parse.urlencode(params)
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read().decode("utf-8", "replace").strip()
            return json.loads(body) if body else []
        except Exception as e:  # crt.sh often returns 502/503/timeouts
            wait = 5 * attempt
            print(f"    [{term}] attempt {attempt}/{retries} failed: {e}; "
                  f"retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
    print(f"    [{term}] giving up", file=sys.stderr)
    return None


def _sql_lit(s):
    return "'" + s.replace("'", "''") + "'"


def query_db(term, exclude_expired, days, retries, timeout):
    """Query crt.sh's public Postgres mirror via psql. Returns list of dicts."""
    words = re.sub(r"[%_]", " ", term).strip(" .-")
    if not words:
        print(f"    [{term}] nothing to search for", file=sys.stderr)
        return None
    where = [f"plainto_tsquery('certwatch', {_sql_lit(words)}) @@ identities(cai.certificate)",
             f"cai.name_value ILIKE {_sql_lit(term)}"]
    if exclude_expired:
        where.append("x509_notAfter(cai.certificate) > now() AT TIME ZONE 'UTC'")
    if days:
        where.append(f"x509_notBefore(cai.certificate) > now() AT TIME ZONE 'UTC' - interval '{int(days)} days'")
    sql = ("SELECT cai.certificate_id, cai.name_value, "
           "x509_notBefore(cai.certificate), x509_notAfter(cai.certificate), ca.name "
           "FROM certificate_and_identities cai LEFT JOIN ca ON ca.id = cai.issuer_ca_id "
           "WHERE " + " AND ".join(where) + " LIMIT 10000;")
    cmd = ["psql", "-h", "crt.sh", "-p", "5432", "-U", "guest", "-d", "certwatch",
           "-X", "-q", "--csv", "-t", "-c", sql]
    env = {**__import__("os").environ, "PGCONNECT_TIMEOUT": "20"}
    for attempt in range(1, retries + 1):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
            if r.returncode == 0:
                rows = []
                for f in csv.reader(r.stdout.splitlines()):
                    if len(f) >= 5:
                        rows.append({"id": f[0], "name_value": f[1], "common_name": "",
                                     "not_before": f[2].replace(" ", "T"),
                                     "not_after": f[3].replace(" ", "T"), "issuer_name": f[4]})
                return rows
            err = (r.stderr.strip().splitlines() or ["psql error"])[-1]
        except subprocess.TimeoutExpired:
            err = f"timed out after {timeout}s"
        wait = 5 * attempt
        print(f"    [{term}] attempt {attempt}/{retries} failed: {err}; retrying in {wait}s",
              file=sys.stderr)
        time.sleep(wait)
    print(f"    [{term}] giving up", file=sys.stderr)
    return None


def parse_ts(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "")).replace(tzinfo=timezone.utc)
    except Exception:
        return None


def base_domain(name):
    # Rough "registered domain" (last two labels). Good enough for triage;
    # use the tldextract package if you need correct handling of co.uk etc.
    parts = name.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-p", "--patterns", required=True, help="file of regex patterns")
    ap.add_argument("-a", "--allowlist", help="file of your legitimate domains to ignore")
    ap.add_argument("-o", "--out", default="crtsh_hits.csv", help="CSV output path")
    ap.add_argument("--days", type=int, default=0,
                    help="only keep certs issued in the last N days (0 = all)")
    ap.add_argument("--include-expired", action="store_true",
                    help="include expired certs (default: exclude)")
    ap.add_argument("--state", help="JSON file of names already seen; only new ones are reported")
    ap.add_argument("--sleep", type=float, default=3.0, help="seconds between queries")
    ap.add_argument("--retries", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=90)
    ap.add_argument("--jsonl", default="hits.jsonl",
                    help="JSON-lines file new hits are appended to ('' to disable)")
    ap.add_argument("--notify", action="store_true",
                    help="send one alert for new hits to channels in ~/.config/crtsh_hunt.env")
    ap.add_argument("--backend", choices=["db", "web"], default="db",
                    help="db = crt.sh Postgres via psql (default), web = crt.sh website JSON")
    args = ap.parse_args()
    if args.backend == "db" and not shutil.which("psql"):
        sys.exit("psql not found: sudo apt install postgresql-client  (or use --backend web)")

    patterns = load_patterns(args.patterns)
    if not patterns:
        sys.exit("No usable patterns.")
    allow = load_allowlist(args.allowlist)
    cutoff = datetime.now(timezone.utc) - timedelta(days=args.days) if args.days else None

    seen = set()
    if args.state:
        try:
            with open(args.state, encoding="utf-8") as fh:
                seen = set(json.load(fh))
        except FileNotFoundError:
            pass

    hits = {}  # name -> row
    failed = []  # search terms crt.sh never answered
    for compiled, raw, terms in patterns:
        for term in terms:
            print(f"[*] {raw!r}  ->  crt.sh q={term!r}", file=sys.stderr)
            if args.backend == "db":
                certs = query_db(term, not args.include_expired, args.days,
                                 args.retries, args.timeout)
            else:
                certs = query_crtsh(term, not args.include_expired, args.retries, args.timeout)
            time.sleep(args.sleep)
            if certs is None:
                failed.append(term)
                continue
            too_old = matched_before = 0
            matched_before = len(hits)
            for c in certs:
                nb = parse_ts(c.get("not_before", ""))
                if cutoff and nb and nb < cutoff:
                    too_old += 1
                    continue
                names = {c.get("common_name", "")} | set(c.get("name_value", "").split("\n"))
                for name in names:
                    name = name.strip().lower().lstrip("*.")
                    if not name or allowed(name, allow) or not compiled.search(name):
                        continue
                    row = hits.get(name)
                    if row is None or (nb and row["not_before"] > c.get("not_before", "")):
                        hits[name] = {
                            "hostname": name,
                            "base_domain": base_domain(name),
                            "matched_pattern": raw,
                            "first_cert_not_before": c.get("not_before", ""),
                            "not_before": c.get("not_before", ""),
                            "not_after": c.get("not_after", ""),
                            "issuer": c.get("issuer_name", ""),
                            "crtsh_url": f"https://crt.sh/?id={c.get('id')}",
                            "_id": c.get("id", ""),
                            "_names": sorted({x.strip().lower().lstrip("*.")
                                              for x in names if x.strip()}),
                            "wildcard": c.get("name_value", "").find("*.") >= 0,
                        }
            print(f"    {len(certs)} certs returned, {too_old} older than --days, "
                  f"{len(hits) - matched_before} new hostnames matched the regex", file=sys.stderr)

    new = {n: r for n, r in hits.items() if n not in seen}
    rows = sorted(new.values(), key=lambda r: r["not_before"], reverse=True)

    fields = ["hostname", "base_domain", "matched_pattern", "not_before",
              "not_after", "issuer", "wildcard", "crtsh_url"]
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    if args.state:
        with open(args.state, "w", encoding="utf-8") as fh:
            json.dump(sorted(seen | set(hits)), fh, indent=0)

    if failed:
        print(f"\n[!] crt.sh never answered {len(failed)} search(es); results are incomplete: "
              + ", ".join(failed), file=sys.stderr)
    print(f"\n[+] {len(hits)} matching hostnames, {len(rows)} new -> {args.out}", file=sys.stderr)
    for r in rows[:25]:
        print(f"  {r['not_before'][:10]}  {r['hostname']}  ({r['matched_pattern']})")
    if rows:
        import notify  # local module, alongside this script
        records = [notify.make_record("crtsh", r["hostname"], r["base_domain"],
                                      r["matched_pattern"], names=r["_names"],
                                      issuer=r["issuer"], not_before=r["not_before"],
                                      not_after=r["not_after"], crtsh_id=r["_id"])
                   for r in rows]
        notify.append_jsonl(args.jsonl, records)
        if args.notify:
            results = notify.notify(records)
            print(f"[*] alert: {results or 'no channels configured'}", file=sys.stderr)
    # Non-zero exit when there are new hits, so cron/CI can trigger an alert.
    sys.exit(2 if rows else 0)


if __name__ == "__main__":
    main()
