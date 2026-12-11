import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import header_check
import report
import waf_ip_blocklist
from header_check import evaluate
from waf_ip_blocklist import diff, parse_blocklist

GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def run_main(func, argv):
    """Run a module main() with a patched argv, capturing stdout."""
    out = io.StringIO()
    with patch.object(sys, "argv", argv), contextlib.redirect_stdout(out):
        rc = func()
    return rc, out.getvalue()


class FakeResponse:
    def __init__(self, headers):
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeWaf:
    """Minimal wafv2 client stand-in."""

    def __init__(self, sets, ip_set, lock_token="lock-token"):
        self.sets = sets
        self.ip_set = ip_set
        self.lock_token = lock_token
        self.updated = None

    def list_ip_sets(self, Scope):
        self.scope_used = Scope
        return {"IPSets": self.sets}

    def get_ip_set(self, Name, Scope, Id):
        return {"IPSet": self.ip_set, "LockToken": self.lock_token}

    def update_ip_set(self, **kwargs):
        self.updated = kwargs
        return {"NextLockToken": "new-token"}


class Tests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_blocklist(["1.2.3.4 # bad", "", "10.0.0.0/8", "1.2.3.4"]),
                         ["1.2.3.4/32", "10.0.0.0/8"])
        with self.assertRaises(ValueError):
            parse_blocklist(["not-an-ip"])

    def test_diff(self):
        self.assertEqual(diff(["a", "b"], ["b", "c"]), (["c"], ["a"]))

    def test_headers(self):
        self.assertIn("HSTS missing", evaluate({}))
        good = {"Strict-Transport-Security": "x", "Content-Security-Policy": "x",
                "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}
        self.assertEqual(evaluate(good), [])


class ParseBlocklistTests(unittest.TestCase):
    def test_bare_ipv4_becomes_slash_32(self):
        self.assertEqual(parse_blocklist(["203.0.113.9"]), ["203.0.113.9/32"])

    def test_bare_ipv6_becomes_slash_128(self):
        self.assertEqual(parse_blocklist(["2001:db8::1"]), ["2001:db8::1/128"])

    def test_cidr_is_normalised(self):
        self.assertEqual(parse_blocklist(["192.168.1.77/24"]), ["192.168.1.0/24"])

    def test_comments_and_blanks_ignored(self):
        self.assertEqual(parse_blocklist(["# header", "   ", "10.1.0.0/16 # note"]), ["10.1.0.0/16"])

    def test_duplicates_removed_and_sorted(self):
        got = parse_blocklist(["10.0.0.0/8", "10.0.0.0/8", "9.0.0.0/8"])
        self.assertEqual(got, ["10.0.0.0/8", "9.0.0.0/8"])

    def test_empty_list(self):
        self.assertEqual(parse_blocklist([]), [])


class DiffTests(unittest.TestCase):
    def test_only_additions(self):
        self.assertEqual(diff([], ["a"]), (["a"], []))

    def test_only_removals(self):
        self.assertEqual(diff(["a"], []), ([], ["a"]))

    def test_identical(self):
        self.assertEqual(diff(["a"], ["a"]), ([], []))


class EvaluateHeaderTests(unittest.TestCase):
    def test_all_missing(self):
        issues = evaluate({})
        self.assertIn("HSTS missing", issues)
        self.assertIn("CSP missing", issues)
        self.assertEqual(len(issues), 5)

    def test_clean_site_has_no_issues(self):
        self.assertEqual(evaluate(GOOD_HEADERS), [])

    def test_header_names_are_case_insensitive(self):
        self.assertEqual(evaluate({k.lower(): v for k, v in GOOD_HEADERS.items()}), [])

    def test_wrong_nosniff_value_flagged(self):
        headers = {**GOOD_HEADERS, "X-Content-Type-Options": "sniff"}
        self.assertEqual(evaluate(headers), ["X-Content-Type-Options should be nosniff"])

    def test_leaky_headers_flagged(self):
        headers = {**GOOD_HEADERS, "Server": "nginx/1.18", "X-Powered-By": "PHP/8"}
        issues = evaluate(headers)
        self.assertEqual(len(issues), 2)
        self.assertTrue(all("discloses technology" in i for i in issues))


class HeaderCheckMainTests(unittest.TestCase):
    def test_usage_exit_without_url(self):
        with self.assertRaises(SystemExit):
            run_main(header_check.main, ["header_check.py"])

    def test_issues_return_exit_1(self):
        with patch.object(header_check.urllib.request, "urlopen",
                          return_value=FakeResponse({"Server": "nginx"})):
            rc, out = run_main(header_check.main, ["header_check.py", "https://example.com"])
        self.assertEqual(rc, 1)
        self.assertIn("issue(s)", out)
        self.assertIn("HSTS missing", out)

    def test_clean_site_returns_exit_0(self):
        with patch.object(header_check.urllib.request, "urlopen",
                          return_value=FakeResponse(GOOD_HEADERS)):
            rc, out = run_main(header_check.main, ["header_check.py", "https://example.com"])
        self.assertEqual(rc, 0)
        self.assertIn("0 issue(s)", out)

    def test_request_uses_given_url_and_user_agent(self):
        fake = MagicMock(return_value=FakeResponse(GOOD_HEADERS))
        with patch.object(header_check.urllib.request, "urlopen", fake):
            run_main(header_check.main, ["header_check.py", "https://example.org"])
        req = fake.call_args[0][0]
        self.assertEqual(req.full_url, "https://example.org")
        self.assertEqual(req.get_header("User-agent"), "header-check/1.0")


class WafMainTests(unittest.TestCase):
    def write_blocklist(self, tmp, lines):
        path = os.path.join(tmp, "blocklist.txt")
        with open(path, "w") as f:
            f.write("\n".join(lines) + "\n")
        return path

    def run_waf(self, waf_client, argv):
        session = MagicMock()
        session.client.return_value = waf_client
        with patch.object(waf_ip_blocklist.boto3, "Session", return_value=session) as sess:
            rc, out = run_main(waf_ip_blocklist.main, argv)
        return rc, out, sess

    def test_missing_ip_set_exits(self):
        waf = FakeWaf([{"Name": "other", "Id": "id-2"}], {"Addresses": [], "IPAddressVersion": "IPV4"})
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_blocklist(tmp, ["1.2.3.4"])
            with self.assertRaises(SystemExit):
                self.run_waf(waf, ["waf_ip_blocklist.py", "--name", "mine", "--file", path])
        self.assertIsNone(waf.updated)

    def test_ipv4_set_applies_additions_and_removals(self):
        waf = FakeWaf([{"Name": "mine", "Id": "id-1"}],
                      {"Addresses": ["1.2.3.4/32", "5.6.7.8/32"], "IPAddressVersion": "IPV4",
                       "Description": "prod blocklist"})
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_blocklist(tmp, ["1.2.3.4", "10.0.0.0/8", "2001:db8::/32"])
            rc, out, _ = self.run_waf(waf, ["waf_ip_blocklist.py", "--name", "mine", "--file", path])
        self.assertIsNone(rc)
        self.assertIn("+1 -1", out)
        self.assertIn("add    10.0.0.0/8", out)
        self.assertIn("remove 5.6.7.8/32", out)
        self.assertIn("1 entry/entries of the other IP version ignored", out)
        self.assertEqual(waf.updated["Addresses"], ["1.2.3.4/32", "10.0.0.0/8"])
        self.assertEqual(waf.updated["LockToken"], "lock-token")
        self.assertEqual(waf.updated["Description"], "prod blocklist")
        self.assertIn("updated", out)

    def test_dry_run_does_not_update(self):
        waf = FakeWaf([{"Name": "mine", "Id": "id-1"}],
                      {"Addresses": [], "IPAddressVersion": "IPV4"})
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_blocklist(tmp, ["1.2.3.4"])
            _rc, out, _ = self.run_waf(
                waf, ["waf_ip_blocklist.py", "--name", "mine", "--file", path, "--dry-run"])
        self.assertIsNone(waf.updated)
        self.assertIn("add    1.2.3.4/32", out)
        self.assertNotIn("updated", out)

    def test_no_changes_skips_update(self):
        waf = FakeWaf([{"Name": "mine", "Id": "id-1"}],
                      {"Addresses": ["1.2.3.4/32"], "IPAddressVersion": "IPV4"})
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_blocklist(tmp, ["1.2.3.4"])
            _rc, out, _ = self.run_waf(waf, ["waf_ip_blocklist.py", "--name", "mine", "--file", path])
        self.assertIsNone(waf.updated)
        self.assertIn("+0 -0", out)

    def test_ipv6_set_uses_v6_entries(self):
        waf = FakeWaf([{"Name": "mine", "Id": "id-9"}],
                      {"Addresses": ["2001:db8::1/128"], "IPAddressVersion": "IPV6"})
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_blocklist(tmp, ["1.2.3.4", "2001:db8::/32"])
            _rc, out, _ = self.run_waf(
                waf, ["waf_ip_blocklist.py", "--name", "mine", "--file", path, "--scope", "CLOUDFRONT"])
        self.assertEqual(waf.scope_used, "CLOUDFRONT")
        self.assertEqual(waf.updated["Addresses"], ["2001:db8::/32"])
        self.assertIn("IPV6", out)

    def test_profile_and_region_passed_to_session(self):
        waf = FakeWaf([{"Name": "mine", "Id": "id-1"}],
                      {"Addresses": [], "IPAddressVersion": "IPV4"})
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_blocklist(tmp, ["1.2.3.4"])
            _, _, sess = self.run_waf(
                waf, ["waf_ip_blocklist.py", "--name", "mine", "--file", path,
                      "--profile", "work", "--region", "eu-west-1"])
        sess.assert_called_once_with(profile_name="work", region_name="eu-west-1")


class ReportTests(unittest.TestCase):
    def test_fail_report_shape(self):
        r = report.build_report("https://example.com", ["HSTS missing", "CSP missing"])
        self.assertEqual(r, {"url": "https://example.com", "status": "fail",
                             "issue_count": 2, "issues": ["HSTS missing", "CSP missing"]})

    def test_pass_report(self):
        r = report.build_report("https://example.com", [])
        self.assertEqual(r["status"], "pass")
        self.assertEqual(r["issue_count"], 0)
        self.assertEqual(r["issues"], [])

    def test_to_json_round_trips(self):
        parsed = json.loads(report.to_json("https://example.com", ["HSTS missing"]))
        self.assertEqual(parsed["url"], "https://example.com")
        self.assertEqual(parsed["status"], "fail")
        self.assertEqual(parsed["issues"], ["HSTS missing"])

    def test_to_json_indent_none_is_single_line(self):
        text = report.to_json("https://example.com", [], indent=None)
        self.assertNotIn("\n", text)
        self.assertEqual(json.loads(text)["issue_count"], 0)


class HeaderCheckJsonOutputTests(unittest.TestCase):
    def test_json_with_issues_returns_exit_1(self):
        with patch.object(header_check.urllib.request, "urlopen",
                          return_value=FakeResponse({"Server": "nginx"})):
            rc, out = run_main(header_check.main,
                               ["header_check.py", "https://example.com", "--json"])
        self.assertEqual(rc, 1)
        parsed = json.loads(out)
        self.assertEqual(parsed["url"], "https://example.com")
        self.assertEqual(parsed["status"], "fail")
        self.assertIn("HSTS missing", parsed["issues"])

    def test_json_clean_site_returns_exit_0(self):
        with patch.object(header_check.urllib.request, "urlopen",
                          return_value=FakeResponse(GOOD_HEADERS)):
            rc, out = run_main(header_check.main,
                               ["header_check.py", "https://example.com", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["status"], "pass")
        self.assertEqual(parsed["issue_count"], 0)

    def test_json_flag_position_does_not_matter(self):
        with patch.object(header_check.urllib.request, "urlopen",
                          return_value=FakeResponse(GOOD_HEADERS)):
            rc, out = run_main(header_check.main,
                               ["header_check.py", "--json", "https://example.org"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["url"], "https://example.org")

    def test_json_without_url_exits(self):
        with self.assertRaises(SystemExit):
            run_main(header_check.main, ["header_check.py", "--json"])


if __name__ == "__main__":
    unittest.main()
