#!/usr/bin/env python3
"""esp-sec-lint command line interface.

  python cli.py scan  PATH [--format text|json|html|sarif] [--out FILE]
                           [--fail-under N] [--fail-on SEVERITY] [--ignore R1,R4]
  python cli.py fix   PATH [--apply] [--out-dir DIR]
  python cli.py rules
"""
from __future__ import annotations

import argparse
import difflib
import os
import sys

from linter import __version__, report
from linter.fixer import fix_text
from linter.model import SEVERITY_ORDER
from linter.rules import META
from linter.scanner import collect_files, read_file, scan, scan_sources


def _write(text: str, out: str | None):
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Report written to {out}", file=sys.stderr)
    else:
        print(text)


def cmd_scan(a) -> int:
    ignore = [x.strip() for x in a.ignore.split(",") if x.strip()] if a.ignore else []
    res = scan(a.path, ignore)
    if a.format == "json":
        _write(report.to_json(res), a.out)
    elif a.format == "html":
        _write(report.to_html(res), a.out or "report.html")
    elif a.format == "sarif":
        _write(report.to_sarif(res), a.out)
    else:
        text = report.to_text(res, color=sys.stdout.isatty() and not a.out)
        _write(text, a.out)
        if a.out is None:
            pass
    if a.format != "text":
        print(f"Score {res.score}/100 (grade {res.grade}), {len(res.findings)} finding(s)", file=sys.stderr)
    rc = 0
    if a.fail_under is not None and res.score < a.fail_under:
        print(f"FAIL: score {res.score} is below --fail-under {a.fail_under}", file=sys.stderr)
        rc = 1
    if a.fail_on:
        limit = SEVERITY_ORDER[a.fail_on.upper()]
        bad = [f for f in res.findings if SEVERITY_ORDER[f.severity] <= limit]
        if bad:
            print(f"FAIL: {len(bad)} finding(s) at or above {a.fail_on.upper()}", file=sys.stderr)
            rc = 1
    return rc


def cmd_fix(a) -> int:
    files = collect_files(a.path)
    before = scan(a.path)
    new_items, total = [], 0
    for p in files:
        old = read_file(p).replace("\r\n", "\n")
        new, applied = fix_text(old, [f for f in before.findings if f.file == p])
        new_items.append((p, new))
        if new != old:
            total += len(applied)
            sys.stdout.writelines(
                difflib.unified_diff(
                    old.splitlines(True), new.splitlines(True), fromfile=f"a/{p}", tofile=f"b/{p}"
                )
            )
            print()
    after = scan_sources(new_items)
    print(f"Auto-fixed {total} finding(s).")
    print(f"Score before: {before.score}/100 (grade {before.grade}, {len(before.findings)} findings)")
    print(f"Score after : {after.score}/100 (grade {after.grade}, {len(after.findings)} findings)")
    if after.findings:
        print(f"{len(after.findings)} finding(s) need a manual fix (see `scan` on the fixed output).")
    if a.apply:
        for p, new in new_items:
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(new)
        print("Changes written in place.")
    elif a.out_dir:
        os.makedirs(a.out_dir, exist_ok=True)
        for p, new in new_items:
            with open(os.path.join(a.out_dir, os.path.basename(p)), "w", encoding="utf-8") as fh:
                fh.write(new)
        print(f"Fixed copies written to {a.out_dir}/")
    else:
        print("Dry run. Use --apply to edit in place or --out-dir DIR to write copies.")
    return 0


def cmd_rules(_a) -> int:
    for rid, m in META.items():
        print(f"{rid:<4} {m['severity']:<8} {m['challenge']:<20} {m['title']}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="esp-sec-lint", description="Security linter for Arduino/ESP32 wireless sketches")
    ap.add_argument("--version", action="version", version=f"esp-sec-lint {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a file or directory")
    s.add_argument("path")
    s.add_argument("--format", choices=["text", "json", "html", "sarif"], default="text")
    s.add_argument("--out", help="write the report to this file")
    s.add_argument("--fail-under", type=int, metavar="N", help="exit 1 if score < N")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit 1 if any finding at/above this severity")
    s.add_argument("--ignore", help="comma-separated rule ids to skip, e.g. R3,R6")
    s.set_defaults(func=cmd_scan)

    f = sub.add_parser("fix", help="show / apply safe automatic fixes")
    f.add_argument("path")
    f.add_argument("--apply", action="store_true", help="edit files in place")
    f.add_argument("--out-dir", help="write fixed copies here instead")
    f.set_defaults(func=cmd_fix)

    r = sub.add_parser("rules", help="list all rules")
    r.set_defaults(func=cmd_rules)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
