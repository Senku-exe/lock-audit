"""CLI entry point for lock-audit."""

from __future__ import annotations

import argparse
import json
from typing import Sequence

from . import __version__
from .scanner import diff_manifests, scan_path, to_sarif


def _cmd_scan(args: argparse.Namespace) -> int:
    report = scan_path(args.path, require_hashes=args.require_hashes)
    if args.format == "sarif":
        print(json.dumps(to_sarif(report), indent=2))
    elif args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(f"Manifests: {len(report['manifests_scanned'])}")
        print(f"Findings:  {report['errors']} errors, {report['warnings']} warnings")
        for f in report["findings"]:
            print(f"  [{f['severity'].upper()}] {f['rule_id']} {f['path']}:{f['line']} ({f['package']}) - {f['message']}")
    if report["errors"] > 0:
        return 1
    if args.strict and report["warnings"] > 0:
        return 1
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    delta = diff_manifests(args.old, args.new)
    if args.format == "json":
        print(json.dumps(delta, indent=2))
    elif args.format == "markdown":
        print("## Lockfile Diff")
        print(f"- Added: **{len(delta['added'])}** | Removed: **{len(delta['removed'])}** | Changed: **{len(delta['changed'])}**")
        for k, v in delta["added"].items():
            print(f"- `+ {k}` `{v}`")
        for k, v in delta["removed"].items():
            print(f"- `- {k}` `{v}`")
        for k, v in delta["changed"].items():
            print(f"- `~ {k}` `{v['from']}` -> `{v['to']}`")
    else:
        for k, v in delta["added"].items():
            print(f"+ {k} {v}")
        for k, v in delta["removed"].items():
            print(f"- {k} {v}")
        for k, v in delta["changed"].items():
            print(f"~ {k}: {v['from']} -> {v['to']}")
        if not (delta["added"] or delta["removed"] or delta["changed"]):
            print("No dependency changes detected.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lock-audit", description="Offline supply-chain & lockfile security auditor.")
    parser.add_argument("--version", action="version", version=f"lock-audit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan manifests for pinning, hash, protocol, and typosquat risks")
    p_scan.add_argument("path", nargs="?", default=".")
    p_scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_scan.add_argument("--require-hashes", action="store_true")
    p_scan.add_argument("--strict", action="store_true")
    p_scan.set_defaults(func=_cmd_scan)

    p_diff = sub.add_parser("diff", help="Diff two requirements.txt or package.json manifests")
    p_diff.add_argument("old")
    p_diff.add_argument("new")
    p_diff.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    p_diff.set_defaults(func=_cmd_diff)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
