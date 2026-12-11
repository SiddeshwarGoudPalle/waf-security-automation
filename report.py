"""Structured report helpers for the header checker (standard library only)."""
import json


def build_report(url, issues):
    """Return a plain dict describing one scan of a URL."""
    issues = list(issues)
    return {
        "url": url,
        "status": "fail" if issues else "pass",
        "issue_count": len(issues),
        "issues": issues,
    }


def to_json(url, issues, indent=2):
    """Return the scan result as a JSON string, ready for a file or a pipe."""
    return json.dumps(build_report(url, issues), indent=indent)
