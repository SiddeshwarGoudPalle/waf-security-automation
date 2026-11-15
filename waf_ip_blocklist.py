#!/usr/bin/env python3
"""Sync an AWS WAFv2 IP set with a local blocklist file.

The file holds one IPv4/IPv6 address or CIDR per line ('#' comments allowed).
A bare address becomes /32 (IPv4) or /128 (IPv6).

  python waf_ip_blocklist.py --name my-blocklist --scope REGIONAL --region us-east-1 \
      --file blocklist.txt --dry-run
Drop --dry-run to apply. The IP set must already exist and be referenced by a WAF rule.
"""
import argparse
import ipaddress
import sys

import boto3


def parse_blocklist(lines):
    """Return sorted, de-duplicated CIDR strings; raises ValueError on a bad entry."""
    out = set()
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        out.add(str(ipaddress.ip_network(line, strict=False)))
    return sorted(out)


def diff(current, wanted):
    current, wanted = set(current), set(wanted)
    return sorted(wanted - current), sorted(current - wanted)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--name", required=True, help="IP set name")
    p.add_argument("--scope", choices=["REGIONAL", "CLOUDFRONT"], default="REGIONAL")
    p.add_argument("--region", default="us-east-1", help="CLOUDFRONT scope must use us-east-1")
    p.add_argument("--file", required=True)
    p.add_argument("--profile")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()

    with open(args.file) as f:
        wanted = parse_blocklist(f)
    v4 = [c for c in wanted if ":" not in c]
    v6 = [c for c in wanted if ":" in c]

    waf = boto3.Session(profile_name=args.profile, region_name=args.region).client("wafv2")
    match = next((s for s in waf.list_ip_sets(Scope=args.scope)["IPSets"] if s["Name"] == args.name), None)
    if not match:
        sys.exit(f"IP set {args.name!r} not found in scope {args.scope}")
    got = waf.get_ip_set(Name=args.name, Scope=args.scope, Id=match["Id"])
    version = got["IPSet"]["IPAddressVersion"]
    target = v4 if version == "IPV4" else v6
    skipped = len(wanted) - len(target)
    add, remove = diff(got["IPSet"]["Addresses"], target)
    print(f"{args.name} ({version}): +{len(add)} -{len(remove)}, {skipped} entry/entries of the other IP version ignored")
    for a in add:
        print("  add   ", a)
    for r in remove:
        print("  remove", r)
    if args.dry_run or not (add or remove):
        return
    waf.update_ip_set(Name=args.name, Scope=args.scope, Id=match["Id"], Addresses=target,
                      LockToken=got["LockToken"], Description=got["IPSet"].get("Description", ""))
    print("updated")


if __name__ == "__main__":
    main()
