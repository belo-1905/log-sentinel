#!/usr/bin/env python3
"""log-sentinel: read an SSH auth log or a web access log and flag the
patterns that usually mean someone is probing or attacking the host.

For educational and defensive use only. Run it on logs from servers you own
or are authorised to review. It only reads files you point it at; it never
connects to a host, blocks an address or changes anything.

Usage:
    python3 log_sentinel.py /var/log/auth.log
    python3 log_sentinel.py access.log --json
    python3 log_sentinel.py access.log --html report.html
    python3 log_sentinel.py --serve
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

MAX_BODY = 4 * 1024 * 1024
SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}

# --- parsers --------------------------------------------------------------

SSH_FAILED = re.compile(
    r"Failed (?:password|publickey|none) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-f]+)")
SSH_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-f]+)")
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-f]+)")
WEB_LINE = re.compile(
    r'^(?P<ip>[\d.:a-f]+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)')
SYSLOG_TIME = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2})")

# --- indicators -----------------------------------------------------------

SENSITIVE_PATHS = ("/.env", "/.git/", "/wp-login.php", "/wp-admin", "/phpmyadmin",
                   "/admin", "/xmlrpc.php", "/.aws/", "/config.json", "/backup",
                   "/vendor/phpunit", "/cgi-bin/", "/shell.php", "/.ssh/")
INJECTION_MARKERS = ("union select", "<script", "../", "%00", "etc/passwd",
                     "' or ", "sleep(", "benchmark(", "waitfor delay",
                     "${jndi:", "..%2f", "%2e%2e")
ATTACK_TOOLS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "dirbuster",
                "gobuster", "wpscan", "hydra", "python-requests", "curl/", "go-http-client")
NOISY_METHODS = ("TRACE", "PUT", "DELETE", "CONNECT", "PROPFIND")
BRUTE_FORCE_THRESHOLD = 5
SCAN_THRESHOLD = 5


def _finding(rule, title, severity, client, count, evidence, note=""):
    """One per-client hit; merge_findings groups them per rule."""
    return {"rule": rule, "title": title, "severity": severity, "client": client,
            "count": count, "evidence": evidence[:3], "note": note}


def merge_findings(hits):
    """Collapse per-client hits into one finding per rule."""
    grouped = {}
    for hit in hits:
        grouped.setdefault(hit["rule"], []).append(hit)
    merged = []
    for rule, items in grouped.items():
        items.sort(key=lambda h: -h["count"])
        total = sum(h["count"] for h in items)
        worst = items[0]
        word = "hit" if total == 1 else "hits"
        if len(items) == 1:
            detail = f"{total} {word} from {worst['client']}"
        else:
            clients = ", ".join(f"{h['client']} ({h['count']})" for h in items[:4])
            if len(items) > 4:
                clients += f" and {len(items) - 4} more"
            detail = f"{total} {word} across {len(items)} clients: {clients}"
        if worst["note"]:
            detail += f". Worst client {worst['client']}: {worst['note']}"
        merged.append({"rule": rule, "title": items[0]["title"],
                       "severity": items[0]["severity"], "count": total,
                       "detail": detail, "evidence": worst["evidence"]})
    return merged


def parse_ssh(lines):
    failed, accepted, invalid = defaultdict(list), defaultdict(list), defaultdict(set)
    users = defaultdict(set)
    for line in lines:
        m = SSH_FAILED.search(line)
        if m:
            failed[m.group("ip")].append(line.strip())
            users[m.group("ip")].add(m.group("user"))
        m = SSH_ACCEPTED.search(line)
        if m:
            accepted[m.group("ip")].append(line.strip())
            users[m.group("ip")].add(m.group("user"))
        m = SSH_INVALID.search(line)
        if m:
            invalid[m.group("ip")].add(m.group("user"))
    return failed, accepted, invalid, users


def parse_web(lines):
    requests = []
    for line in lines:
        m = WEB_LINE.match(line)
        if not m:
            continue
        requests.append({
            "ip": m.group("ip"), "method": m.group("method"),
            "path": m.group("path"), "status": int(m.group("status")),
            "line": line.strip(),
        })
    return requests


def detect_ssh(failed, accepted, invalid, users):
    hits = []
    accepted_users = defaultdict(set)
    for ip, events in failed.items():
        if len(events) >= BRUTE_FORCE_THRESHOLD:
            hits.append(_finding(
                "ssh-brute-force", "Repeated failed SSH logins", "high", ip, len(events),
                events, f"{len(users[ip])} username(s) tried"))
    for ip, events in accepted.items():
        for line in events:
            m = SSH_ACCEPTED.search(line)
            if m:
                accepted_users[ip].add(m.group("user"))
        if ip in failed:
            hits.append(_finding(
                "ssh-success-after-failure", "Successful login after failures", "high", ip,
                len(accepted[ip]), events,
                f"{len(failed[ip])} failures, then logged in as "
                f"{', '.join(sorted(accepted_users[ip]))}"))
    for ip, names in invalid.items():
        if len(names) >= BRUTE_FORCE_THRESHOLD:
            hits.append(_finding(
                "ssh-user-enumeration", "Username guessing", "medium", ip, len(names),
                sorted(names), f"{len(names)} different invalid usernames"))
    by_ip = defaultdict(list)
    for ip, events in failed.items():
        for line in events:
            if "for root " in line:
                by_ip[ip].append(line)
    for ip, lines in by_ip.items():
        hits.append(_finding(
            "ssh-root-attempts", "Direct root login attempts", "medium", ip, len(lines), lines,
            "root login is usually disabled over SSH"))
    return hits


def detect_web(requests):
    hits = []
    by_ip = defaultdict(list)
    for r in requests:
        by_ip[r["ip"]].append(r)

    for ip, rows in by_ip.items():
        decoded = [(r, unquote(r["path"]).lower()) for r in rows]
        sensitive = [r for r, path in decoded if any(p in path for p in SENSITIVE_PATHS)]
        if sensitive:
            hits.append(_finding("web-sensitive-paths", "Requests for sensitive files", "high",
                                 ip, len(sensitive), [r["line"] for r in sensitive],
                                 "probing for configuration, backups or admin panels"))
        injection = [r for r, path in decoded
                     if any(m in path for m in INJECTION_MARKERS)]
        if injection:
            hits.append(_finding("web-injection-attempt", "Injection patterns in the URL", "high",
                                 ip, len(injection), [r["line"] for r in injection],
                                 "SQL injection, script or path traversal markers"))
        tools = [r for r in rows if any(t in r["line"].lower() for t in ATTACK_TOOLS)]
        if tools:
            hits.append(_finding("web-attack-tool", "Scanner or scripted-client user agent",
                                 "medium", ip, len(tools), [r["line"] for r in tools],
                                 "user agent names a known scanner"))
        missing = [r for r in rows if r["status"] == 404]
        if len(missing) >= SCAN_THRESHOLD and len(missing) / max(len(rows), 1) > 0.5:
            hits.append(_finding("web-scanning", "High rate of 404 responses", "medium", ip,
                                 len(missing), [r["line"] for r in missing],
                                 f"{len(missing)} of {len(rows)} requests were 404"))
        odd = [r for r in rows if r["method"] in NOISY_METHODS]
        if odd:
            hits.append(_finding("web-unusual-method", "Unusual HTTP method", "low", ip,
                                 len(odd), [r["line"] for r in odd],
                                 ", ".join(sorted({r["method"] for r in odd}))))
        errors = [r for r in rows if 500 <= r["status"] < 600]
        if len(errors) >= 10:
            hits.append(_finding("web-server-errors", "Server errors clustered on one client",
                                 "low", ip, len(errors), [r["line"] for r in errors],
                                 "many 5xx responses"))
    return hits


def summarise(lines):
    kind = "unknown"
    if any(SSH_FAILED.search(l) or SSH_ACCEPTED.search(l) for l in lines):
        kind = "ssh"
    elif any(WEB_LINE.match(l) for l in lines):
        kind = "web"

    stats = {"lines": len(lines), "format": kind, "clients": 0}
    if kind == "ssh":
        failed, accepted, invalid, users = parse_ssh(lines)
        findings = merge_findings(detect_ssh(failed, accepted, invalid, users))
        stats.update({"failed_logins": sum(len(v) for v in failed.values()),
                      "successful_logins": sum(len(v) for v in accepted.values()),
                      "clients": len(set(failed) | set(accepted))})
    elif kind == "web":
        requests = parse_web(lines)
        findings = merge_findings(detect_web(requests))
        stats.update({"requests": len(requests),
                      "clients": len({r["ip"] for r in requests}),
                      "status_mix": dict(Counter(r["status"] for r in requests).most_common(5))})
    else:
        findings = []

    for f in findings:
        f["severity_score"] = SEVERITY_ORDER[f["severity"]]
    findings.sort(key=lambda f: (-f["severity_score"], -f["count"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    if high:
        verdict = "suspicious activity found"
    elif medium:
        verdict = "worth a look"
    elif findings:
        verdict = "minor noise only"
    else:
        verdict = "nothing flagged"
    return {"stats": stats, "findings": findings, "verdict": verdict,
            "high": high, "medium": medium}


def analyse(text):
    lines = [l for l in text.splitlines() if l.strip()]
    return summarise(lines)


# --- report rendering -----------------------------------------------------

def render_text(result):
    out = [f"  verdict    {result['verdict'].upper()}",
           f"  lines      {result['stats']['lines']}",
           f"  format     {result['stats']['format']}"]
    for key in ("failed_logins", "successful_logins", "requests", "clients"):
        if key in result["stats"]:
            out.append(f"  {key:<10} {result['stats'][key]}")
    if not result["findings"]:
        out.append("\n  no indicators matched")
    for f in result["findings"]:
        out.append(f"\n  [{f['severity'].upper()}] {f['title']}  (x{f['count']})")
        out.append(f"    {f['detail']}")
        for line in f["evidence"]:
            out.append(f"    | {line[:160]}")
    return "\n".join(out)


def render_html(result):
    rows = []
    for f in result["findings"]:
        evidence = "".join(f"<li>{_escape(l)}</li>" for l in f["evidence"])
        rows.append(
            f'<article class="finding {f["severity"]}"><header>'
            f'<span class="chip {f["severity"]}">{f["severity"]}</span>'
            f'<h3>{_escape(f["title"])}</h3><span class="count">x{f["count"]}</span></header>'
            f'<p>{_escape(f["detail"])}</p><ul>{evidence}</ul></article>')
    body = "".join(rows) or '<p class="empty">No indicators matched.</p>'
    stats = "".join(f'<div class="stat"><dt>{k.replace("_", " ")}</dt><dd>{v}</dd></div>'
                    for k, v in result["stats"].items() if k != "status_mix")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>log-sentinel report</title><style>{REPORT_CSS}</style></head><body><div class="wrap">
<h1>log-sentinel <span>report</span></h1>
<p class="verdict">{_escape(result['verdict'])}</p>
<div class="grid">{stats}</div>
<h2>Findings</h2>{body}
<footer><strong>For educational and defensive use only.</strong> Review logs from systems you own or are authorised to assess.</footer>
</div></body></html>"""


def _escape(text):
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


REPORT_CSS = """
:root{--bg:#0a0e13;--panel:#111823;--panel2:#16202d;--line:#22303f;--text:#e7eef6;
--muted:#93a4b8;--accent:#3ddc97;--warn:#f5b642;--bad:#f2545b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
padding:clamp(16px,4vw,40px) clamp(14px,4vw,40px) 56px}
.wrap{max-width:900px;margin:0 auto}
h1{font-size:clamp(22px,5vw,28px);letter-spacing:-.02em;margin:0 0 4px}h1 span{color:var(--accent)}
.verdict{color:var(--muted);margin:0 0 20px;text-transform:capitalize}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:8px}
.stat{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.stat dt{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px}
.stat dd{margin:0;font:600 17px/1.3 ui-monospace,Menlo,monospace}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:26px 0 12px}
.finding{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--line);
border-radius:12px;padding:14px 16px;margin-bottom:10px}
.finding.high{border-left-color:var(--bad)}.finding.medium{border-left-color:var(--warn)}
.finding.low{border-left-color:var(--accent)}
.finding header{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.finding h3{font-size:16px;margin:0;font-weight:600}
.count{color:var(--muted);font:600 13px ui-monospace,Menlo,monospace;margin-left:auto}
.chip{font-size:11px;text-transform:uppercase;letter-spacing:.06em;padding:2px 8px;border-radius:99px;border:1px solid}
.chip.high{color:var(--bad);border-color:rgba(242,84,91,.5)}
.chip.medium{color:var(--warn);border-color:rgba(245,182,66,.5)}
.chip.low{color:var(--accent);border-color:rgba(61,220,151,.5)}
.finding p{margin:8px 0 6px;color:var(--muted);font-size:15px}
.finding ul{margin:0;padding-left:0;list-style:none}
.finding li{font:12.5px/1.5 ui-monospace,Menlo,monospace;color:#b9c7d6;background:var(--bg);
border:1px solid var(--line);border-radius:8px;padding:8px 10px;margin-bottom:6px;overflow-wrap:anywhere}
footer{margin-top:30px;border-top:1px solid var(--line);padding-top:16px;color:var(--muted);font-size:13px}
footer strong{color:var(--text)}
.empty{color:var(--muted)}
"""


SAMPLE_LOG = """10.20.0.31 - - [04/Jan/2026:08:00:12 +0000] "GET / HTTP/1.1" 200 5124 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
10.20.0.31 - - [04/Jan/2026:08:00:14 +0000] "GET /assets/app.css HTTP/1.1" 200 3310 "https://shop.example.com/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
66.249.66.1 - - [04/Jan/2026:08:02:41 +0000] "GET /products/12 HTTP/1.1" 200 8123 "-" "Mozilla/5.0 (compatible; Googlebot/2.1)"
81.214.17.45 - - [04/Jan/2026:08:05:02 +0000] "GET /login HTTP/1.1" 200 4210 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2)"
81.214.17.45 - - [04/Jan/2026:08:05:19 +0000] "POST /login HTTP/1.1" 302 0 "https://shop.example.com/login" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2)"
45.155.205.233 - - [04/Jan/2026:09:14:01 +0000] "GET /.env HTTP/1.1" 404 162 "-" "Mozilla/5.0 zgrab/0.x"
45.155.205.233 - - [04/Jan/2026:09:14:02 +0000] "GET /.git/config HTTP/1.1" 404 162 "-" "Mozilla/5.0 zgrab/0.x"
45.155.205.233 - - [04/Jan/2026:09:14:04 +0000] "GET /wp-login.php HTTP/1.1" 404 162 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"
45.155.205.233 - - [04/Jan/2026:09:14:06 +0000] "GET /phpmyadmin/ HTTP/1.1" 404 162 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"
45.155.205.233 - - [04/Jan/2026:09:14:09 +0000] "GET /admin HTTP/1.1" 301 178 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"
45.155.205.233 - - [04/Jan/2026:09:14:12 +0000] "GET /products?id=1%20union%20select%20password%20from%20users HTTP/1.1" 500 240 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"
45.155.205.233 - - [04/Jan/2026:09:14:15 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 3120 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"
45.155.205.233 - - [04/Jan/2026:09:14:18 +0000] "GET /../../etc/passwd HTTP/1.1" 400 0 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"
45.155.205.233 - - [04/Jan/2026:09:14:21 +0000] "GET /backup.sql HTTP/1.1" 404 162 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"
45.155.205.233 - - [04/Jan/2026:09:14:24 +0000] "GET /shell.php HTTP/1.1" 404 162 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"
45.155.205.233 - - [04/Jan/2026:09:14:27 +0000] "PUT /uploads/x.php HTTP/1.1" 405 0 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"
10.20.0.31 - - [04/Jan/2026:09:20:02 +0000] "GET /products/12 HTTP/1.1" 200 8123 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
88.12.44.7 - - [04/Jan/2026:10:02:33 +0000] "GET /contact HTTP/1.1" 200 5011 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
88.12.44.7 - - [04/Jan/2026:10:03:01 +0000] "POST /contact HTTP/1.1" 200 4902 "https://shop.example.com/contact" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
193.32.162.89 - - [04/Jan/2026:11:41:00 +0000] "GET / HTTP/1.1" 404 162 "-" "Nikto/2.5.0"
193.32.162.89 - - [04/Jan/2026:11:41:03 +0000] "GET /a1b2c3 HTTP/1.1" 404 162 "-" "Nikto/2.5.0"
193.32.162.89 - - [04/Jan/2026:11:41:06 +0000] "GET /admin/config.php HTTP/1.1" 404 162 "-" "Nikto/2.5.0"
193.32.162.89 - - [04/Jan/2026:11:41:09 +0000] "GET /cgi-bin/test.cgi HTTP/1.1" 404 162 "-" "Nikto/2.5.0"
193.32.162.89 - - [04/Jan/2026:11:41:12 +0000] "GET /.ssh/id_rsa HTTP/1.1" 404 162 "-" "Nikto/2.5.0"
193.32.162.89 - - [04/Jan/2026:11:41:15 +0000] "TRACE / HTTP/1.1" 405 0 "-" "Nikto/2.5.0"
193.32.162.89 - - [04/Jan/2026:11:41:18 +0000] "GET /server-status HTTP/1.1" 404 162 "-" "Nikto/2.5.0"
66.249.66.1 - - [04/Jan/2026:12:10:44 +0000] "GET /products/15 HTTP/1.1" 200 7990 "-" "Mozilla/5.0 (compatible; Googlebot/2.1)"
81.214.17.45 - - [04/Jan/2026:13:22:10 +0000] "GET /cart HTTP/1.1" 200 6021 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2)"
81.214.17.45 - - [04/Jan/2026:13:22:52 +0000] "POST /checkout HTTP/1.1" 302 0 "https://shop.example.com/cart" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2)"
"""


# --- web interface --------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "log-sentinel"

    def _send(self, status, body, content_type="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        import ui
        if self.path in ("/", "/index.html"):
            self._send(200, ui.PAGE)
        elif self.path == "/api/sample":
            self._send(200, SAMPLE_LOG, "text/plain; charset=utf-8")
        else:
            self._send(404, "not found", "text/plain; charset=utf-8")

    def do_POST(self):
        if self.path != "/api/analyse":
            self._send(404, "not found", "text/plain; charset=utf-8")
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            self._send(413, json.dumps({"error": "log too large"}), "application/json")
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            text = payload.get("log", "")
            if not isinstance(text, str):
                raise ValueError
        except (ValueError, UnicodeDecodeError):
            self._send(400, json.dumps({"error": "bad request"}), "application/json")
            return
        self._send(200, json.dumps(analyse(text)), "application/json")

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


def serve(host, port):
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"log-sentinel web interface: http://{host}:{port}  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Flag suspicious patterns in SSH auth and web access logs. "
                    "Educational and defensive use only.")
    parser.add_argument("logfile", nargs="?", help="log file to analyse ('-' for stdin)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--html", metavar="PATH", help="write a standalone HTML report")
    parser.add_argument("--serve", action="store_true", help="start the local web interface")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args(argv)

    if args.serve:
        serve(args.host, args.port)
        return 0
    if not args.logfile:
        parser.error("give a log file, '-' for stdin, or --serve")

    if args.logfile == "-":
        text = sys.stdin.read()
    else:
        with open(args.logfile, encoding="utf-8", errors="replace") as handle:
            text = handle.read()

    result = analyse(text)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as handle:
            handle.write(render_html(result))
        print(f"report written to {args.html}")
    if args.json:
        print(json.dumps(result, indent=2))
    elif not args.html:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
