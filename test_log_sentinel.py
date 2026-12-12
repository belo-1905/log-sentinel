"""Tests for log-sentinel. Run: python3 -m unittest -v"""

import unittest

import log_sentinel as ls

SSH_ATTACK = "\n".join([
    "Jan  4 02:11:04 web01 sshd[2210]: Failed password for invalid user admin from 45.155.205.233 port 51244 ssh2",
    "Jan  4 02:11:09 web01 sshd[2211]: Failed password for invalid user oracle from 45.155.205.233 port 51250 ssh2",
    "Jan  4 02:11:14 web01 sshd[2212]: Failed password for root from 45.155.205.233 port 51256 ssh2",
    "Jan  4 02:11:19 web01 sshd[2213]: Failed password for test from 45.155.205.233 port 51262 ssh2",
    "Jan  4 02:11:24 web01 sshd[2214]: Failed password for ubuntu from 45.155.205.233 port 51268 ssh2",
    "Jan  4 02:11:30 web01 sshd[2215]: Accepted password for deploy from 45.155.205.233 port 51274 ssh2",
])

SSH_CLEAN = "\n".join([
    "Jan  4 07:02:15 web01 sshd[2401]: Accepted publickey for deploy from 10.20.0.14 port 44122 ssh2",
    "Jan  4 12:44:51 web01 sshd[2602]: Accepted publickey for deploy from 10.20.0.14 port 51220 ssh2",
])

WEB_ATTACK = "\n".join([
    '45.1.2.3 - - [04/Jan/2026:09:14:01 +0000] "GET /.env HTTP/1.1" 404 162 "-" "zgrab/0.x"',
    '45.1.2.3 - - [04/Jan/2026:09:14:02 +0000] "GET /.git/config HTTP/1.1" 404 162 "-" "zgrab/0.x"',
    '45.1.2.3 - - [04/Jan/2026:09:14:03 +0000] "GET /a HTTP/1.1" 404 162 "-" "zgrab/0.x"',
    '45.1.2.3 - - [04/Jan/2026:09:14:04 +0000] "GET /b HTTP/1.1" 404 162 "-" "zgrab/0.x"',
    '45.1.2.3 - - [04/Jan/2026:09:14:05 +0000] "GET /c HTTP/1.1" 404 162 "-" "zgrab/0.x"',
    '45.1.2.3 - - [04/Jan/2026:09:14:06 +0000] "GET /d HTTP/1.1" 404 162 "-" "zgrab/0.x"',
    '45.1.2.3 - - [04/Jan/2026:09:14:07 +0000] "GET /p?id=1%20union%20select%201 HTTP/1.1" 500 0 "-" "sqlmap/1.7"',
])

WEB_CLEAN = "\n".join([
    '10.0.0.5 - - [04/Jan/2026:08:00:12 +0000] "GET / HTTP/1.1" 200 5124 "-" "Mozilla/5.0"',
    '10.0.0.5 - - [04/Jan/2026:08:00:14 +0000] "GET /assets/app.css HTTP/1.1" 200 3310 "-" "Mozilla/5.0"',
])


class FormatTests(unittest.TestCase):
    def test_detects_ssh(self):
        self.assertEqual(ls.analyse(SSH_ATTACK)["stats"]["format"], "ssh")

    def test_detects_web(self):
        self.assertEqual(ls.analyse(WEB_ATTACK)["stats"]["format"], "web")

    def test_unknown_format_is_not_guessed(self):
        result = ls.analyse("hello world\nthis is not a log")
        self.assertEqual(result["stats"]["format"], "unknown")
        self.assertEqual(result["findings"], [])


class SshTests(unittest.TestCase):
    def test_brute_force_flagged(self):
        rules = {f["rule"] for f in ls.analyse(SSH_ATTACK)["findings"]}
        self.assertIn("ssh-brute-force", rules)

    def test_success_after_failure_flagged(self):
        result = ls.analyse(SSH_ATTACK)
        finding = next(f for f in result["findings"] if f["rule"] == "ssh-success-after-failure")
        self.assertIn("deploy", finding["detail"])
        self.assertNotIn("oracle", finding["detail"])

    def test_root_attempts_flagged(self):
        rules = {f["rule"] for f in ls.analyse(SSH_ATTACK)["findings"]}
        self.assertIn("ssh-root-attempts", rules)

    def test_clean_log_is_quiet(self):
        result = ls.analyse(SSH_CLEAN)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["verdict"], "nothing flagged")


class WebTests(unittest.TestCase):
    def test_sensitive_paths_flagged(self):
        rules = {f["rule"] for f in ls.analyse(WEB_ATTACK)["findings"]}
        self.assertIn("web-sensitive-paths", rules)

    def test_url_encoded_injection_is_decoded(self):
        rules = {f["rule"] for f in ls.analyse(WEB_ATTACK)["findings"]}
        self.assertIn("web-injection-attempt", rules)

    def test_scanner_user_agent_flagged(self):
        rules = {f["rule"] for f in ls.analyse(WEB_ATTACK)["findings"]}
        self.assertIn("web-attack-tool", rules)

    def test_clean_log_is_quiet(self):
        self.assertEqual(ls.analyse(WEB_CLEAN)["findings"], [])

    def test_findings_merge_per_rule(self):
        rules = [f["rule"] for f in ls.analyse(WEB_ATTACK)["findings"]]
        self.assertEqual(len(rules), len(set(rules)))


class ReportTests(unittest.TestCase):
    def test_text_report_renders(self):
        text = ls.render_text(ls.analyse(SSH_ATTACK))
        self.assertIn("SUSPICIOUS ACTIVITY FOUND", text)
        self.assertIn("Repeated failed SSH logins", text)

    def test_html_report_escapes_content(self):
        evil = '1.2.3.4 - - [04/Jan/2026:09:14:01 +0000] "GET /<script>alert(1)</script> HTTP/1.1" 404 1 "-" "x"'
        html = ls.render_html(ls.analyse(evil))
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_sample_log_is_bundled_and_flagged(self):
        self.assertGreater(len(ls.SAMPLE_LOG), 500)
        self.assertEqual(ls.analyse(ls.SAMPLE_LOG)["verdict"], "suspicious activity found")


if __name__ == "__main__":
    unittest.main()
