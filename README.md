# waf-security-automation

Two small Python tools for web security work.

## waf_ip_blocklist.py

Syncs an existing AWS WAFv2 IP set with a local blocklist file (one IP or CIDR per line). It prints the additions and removals, supports `--dry-run`, and uses WAF's lock token so concurrent edits are not overwritten.

```bash
pip install -r requirements.txt
python waf_ip_blocklist.py --name my-blocklist --scope REGIONAL --region us-east-1 \
    --file blocklist.example.txt --dry-run
```

Create the IP set and a WAF rule that blocks on it first. IPv4 and IPv6 need separate IP sets, and entries for the other version are ignored. Needs `wafv2:ListIPSets`, `wafv2:GetIPSet`, `wafv2:UpdateIPSet`.

## header_check.py

Checks a URL for HSTS, CSP, X-Content-Type-Options, X-Frame-Options and Referrer-Policy, and flags `Server` / `X-Powered-By` disclosure. Standard library only.

```bash
python header_check.py https://example.com
```

Only test sites you own or have permission to test.

## Tests

```bash
python test_waf.py
```
