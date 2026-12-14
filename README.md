# waf-security-automation

[![CI](https://github.com/SiddeshwarGoudPalle/waf-security-automation/actions/workflows/ci.yml/badge.svg)](https://github.com/SiddeshwarGoudPalle/waf-security-automation/actions/workflows/ci.yml)

Two small Python tools for web security work: keep an AWS WAFv2 IP blocklist in sync with a file, and check a site's HTTP security headers.

## waf_ip_blocklist.py

Syncs an existing AWS WAFv2 IP set with a local blocklist file (one IP or CIDR per line, `#` comments allowed). A bare address becomes `/32` (IPv4) or `/128` (IPv6). It prints the additions and removals, supports `--dry-run`, and passes WAF's lock token so concurrent edits are not overwritten.

```bash
pip install -r requirements.txt
python waf_ip_blocklist.py --name my-blocklist --scope REGIONAL --region us-east-1 \
    --file blocklist.example.txt --dry-run
```

```
my-blocklist (IPV4): +2 -1, 1 entry/entries of the other IP version ignored
  add    203.0.113.0/24
  add    198.51.100.7/32
  remove 192.0.2.99/32
updated
```

Drop `--dry-run` to apply. Create the IP set and a WAF rule that blocks on it first. IPv4 and IPv6 need separate IP sets, and entries for the other version are ignored. Needs `wafv2:ListIPSets`, `wafv2:GetIPSet`, `wafv2:UpdateIPSet`.

## header_check.py

Checks a URL for HSTS, CSP, X-Content-Type-Options, X-Frame-Options and Referrer-Policy, and flags `Server` / `X-Powered-By` disclosure. Standard library only.

```bash
python header_check.py https://example.com
```

```
- HSTS missing
- CSP missing
- server header discloses technology: nginx
3 issue(s)
```

Exit code is 1 when any issue is found, 0 when the site is clean. Add `--json` to get the same result as JSON for a pipeline or a ticket:

```bash
python header_check.py https://example.com --json
```

```json
{
  "url": "https://example.com",
  "status": "fail",
  "issue_count": 1,
  "issues": ["HSTS missing"]
}
```

Only test sites you own or have permission to test.

## Development

```bash
pip install -r requirements.txt pytest pytest-cov ruff bandit
pytest --cov=header_check --cov=waf_ip_blocklist --cov=report --cov-fail-under=80
ruff check .
bandit -q -r header_check.py waf_ip_blocklist.py report.py
```

Every push runs the same steps in GitHub Actions on Python 3.10 and 3.12: ruff, bandit, and pytest with an 80% coverage gate (currently 98%). The AWS client and the HTTP request are both mocked in the tests, so no account is touched and no real site is scanned.

## License

MIT, see `LICENSE`.
