"""Check a URL for common security response headers (standard library only).

  python header_check.py https://example.com
  python header_check.py https://example.com --json

The --json flag prints the result as JSON instead of a bullet list, for use in
pipelines. Exit code is 1 when any issue is found, 0 when the site is clean.
Only scan sites you own or have permission to test.
"""
import sys
import urllib.request

import report

EXPECTED = {
    "strict-transport-security": "HSTS missing",
    "content-security-policy": "CSP missing",
    "x-content-type-options": "X-Content-Type-Options missing (use nosniff)",
    "x-frame-options": "X-Frame-Options missing (or use CSP frame-ancestors)",
    "referrer-policy": "Referrer-Policy missing",
}
LEAKY = ("server", "x-powered-by")


def evaluate(headers):
    h = {k.lower(): v for k, v in headers.items()}
    issues = [msg for key, msg in EXPECTED.items() if key not in h]
    if h.get("x-content-type-options", "nosniff").lower() != "nosniff":
        issues.append("X-Content-Type-Options should be nosniff")
    issues += [f"{k} header discloses technology: {h[k]}" for k in LEAKY if k in h]
    return issues


def main():
    as_json = "--json" in sys.argv[1:]
    args = [a for a in sys.argv[1:] if a != "--json"]
    if len(args) != 1:
        sys.exit(__doc__)
    req = urllib.request.Request(args[0], headers={"User-Agent": "header-check/1.0"})
    # urlopen is safe here: fetching the target URL is the tool's purpose
    with urllib.request.urlopen(req, timeout=10) as r:  # nosec B310
        issues = evaluate(dict(r.headers))
    if as_json:
        print(report.to_json(args[0], issues))
    else:
        for i in issues:
            print("-", i)
        print(f"{len(issues)} issue(s)")
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main())
