# log-sentinel

**For educational and defensive use only.** Review logs from servers you own or are authorised to assess. This tool only reads the text you give it: it never connects to a host, blocks an address or changes a system.

Read an SSH auth log or a web access log and see the patterns that usually mean someone is probing or attacking the host.

![log-sentinel running](screenshot.png)

## What it flags

| Rule | Severity | What it means |
| --- | --- | --- |
| Repeated failed SSH logins | high | One address tried five or more times: password guessing |
| Successful login after failures | high | The guessing worked, or the account was compromised another way. Check this first |
| Username guessing | medium | Many different invalid usernames from one address |
| Direct root login attempts | medium | Attempts against `root`, which should not accept passwords |
| Requests for sensitive files | high | Probes for `/.env`, `/.git/`, `/wp-login.php`, backups, `.ssh` keys |
| Injection patterns in the URL | high | SQL injection, script tags and path traversal in request paths, decoded before matching |
| Scanner or scripted client | medium | A user agent naming sqlmap, nikto, nmap, zgrab and friends |
| High rate of 404 responses | medium | Path scanning: most requests from one address do not exist |
| Unusual HTTP method | low | `TRACE`, `PUT`, `DELETE`, `CONNECT`, `PROPFIND` |
| Server errors clustered on one client | low | Ten or more 5xx responses for one address |

Supported formats: OpenSSH `auth.log` / `secure` lines, and Apache or nginx combined access logs. Everything else is reported as `unknown` rather than guessed at.

## Quick start

Python 3.8 or newer, standard library only.

```bash
git clone https://github.com/belo-1905/log-sentinel.git
cd log-sentinel

python3 log_sentinel.py sample-auth.log
python3 log_sentinel.py sample-access.log --json
python3 log_sentinel.py sample-access.log --html report.html
cat /var/log/nginx/access.log | python3 log_sentinel.py -

# local web interface on http://127.0.0.1:8766
python3 log_sentinel.py --serve
```

Example output:

```
  verdict    SUSPICIOUS ACTIVITY FOUND
  lines      22
  format     ssh
  failed_logins 16
  successful_logins 4
  clients    4

  [HIGH] Successful login after failures  (x1)
    1 hit from 45.155.205.233. Worst client 45.155.205.233: 7 failures, then logged in as deploy
    | Jan  4 02:12:03 web01 sshd[2219]: Accepted password for deploy from 45.155.205.233 port 51301 ssh2
```

## How it works

1. **Detect the format** from the lines themselves, then parse with one of two regex parsers.
2. **Group by client address** and apply the rules above. Thresholds are constants at the top of the file (`BRUTE_FORCE_THRESHOLD`, `SCAN_THRESHOLD`) if your traffic is noisier.
3. **Merge per rule** so a report has one entry per pattern with the client breakdown, not one entry per address.
4. **Sort by severity, then volume**, and render text, JSON or a standalone HTML report.

The rules are heuristics. They produce leads for a human, not proof of compromise, and a quiet report is not proof of safety.

## Privacy

- Reads only the file or text you hand it. No network calls, no telemetry.
- The web interface binds to `127.0.0.1` by default and keeps nothing on disk.
- Evidence lines are truncated to keep reports readable; they stay in memory.

## Tests

```bash
python3 -m unittest -v
```

15 tests over both parsers, every rule, the merge logic and HTML escaping.

## Limits

- Two formats only. Cloud load balancer logs (ALB, Cloudflare) need a parser of their own.
- Thresholds are fixed, not learned: a busy NAT gateway can produce false positives on the 404 rule.
- No time-window analysis, so a slow brute force spread over days reads as normal noise.

## Licence

MIT. See [LICENSE](LICENSE).
