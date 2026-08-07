"""Command-line interface for secretscan.

    secretscan PATH [PATH...] [--json out.json] [--html out.html]
                  [--sarif out.sarif] [--ignore GLOB] [--max-size BYTES]
                  [--exit-zero] [--severity LEVEL] [--reveal] [--quiet]
                  [--no-color]

Exit codes: 0 = clean (or --exit-zero), 1 = findings, 2 = usage error.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from ._version import __version__
from .report import (
    format_console,
    render_html,
    to_json,
    to_sarif,
    write_atomic,
)
from .rules import SecretMatch
from .scanner import ScanOptions, scan, scanned_file_count

_SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


def _filter_severity(
    matches: List[SecretMatch], level: Optional[str]
) -> List[SecretMatch]:
    if level is None:
        return matches
    threshold = _SEVERITY_ORDER.get(level, 0)
    return [m for m in matches if _SEVERITY_ORDER.get(m.severity, 0) >= threshold]


def _cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretscan",
        description="Scan files and directories for leaked secrets and credentials.",
    )
    parser.add_argument("paths", nargs="+", help="files or directories to scan")
    parser.add_argument("--json", default=None, metavar="OUT",
                        help="write a JSON report to OUT")
    parser.add_argument("--html", default=None, metavar="OUT",
                        help="write an HTML report to OUT")
    parser.add_argument("--sarif", default=None, metavar="OUT",
                        help="write a SARIF 2.1.0 report to OUT (GitHub code scanning)")
    parser.add_argument("--ignore", action="append", default=None, metavar="GLOB",
                        help="additional ignore glob (repeatable)")
    parser.add_argument("--no-default-ignores", action="store_true",
                        help="do not apply the built-in ignore list")
    parser.add_argument("--max-size", type=int, default=None, metavar="BYTES",
                        help="skip files larger than BYTES (default 5 MiB)")
    parser.add_argument("--severity", default=None,
                        choices=("low", "medium", "high"),
                        help="only report findings at or above this severity")
    parser.add_argument("--exit-zero", action="store_true",
                        help="exit 0 even when findings are present")
    parser.add_argument("--reveal", action="store_true",
                        help="include full secrets in output (default: masked)")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="only print the summary line")
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colors in console output")
    parser.add_argument("--version", action="version",
                        version="secretscan %s" % __version__)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = _cli().parse_args(argv)

    for p in args.paths:
        if not os.path.exists(p):
            print("secretscan: path not found: %s" % p, file=sys.stderr)
            return 2

    if args.max_size is not None and args.max_size < 1:
        print("secretscan: --max-size must be a positive integer", file=sys.stderr)
        return 2

    opts = ScanOptions(
        ignore=args.ignore,
        no_default_ignores=args.no_default_ignores,
        max_size=args.max_size if args.max_size is not None else ScanOptions().max_size,
    )

    matches: List[SecretMatch] = []
    scanned = 0
    for p in args.paths:
        scanned += scanned_file_count(p, opts)
        matches.extend(scan(p, opts))

    matches = _filter_severity(matches, args.severity)

    scanned_path = ", ".join(args.paths)
    if args.json:
        try:
            write_atomic(
                to_json(matches, reveal=args.reveal, scanned_files=scanned,
                        scanned_path=scanned_path),
                args.json,
            )
        except OSError as exc:
            print("secretscan: cannot write JSON report: %s" % exc,
                  file=sys.stderr)
            return 2
    if args.html:
        try:
            write_atomic(render_html(matches, reveal=args.reveal), args.html)
        except OSError as exc:
            print("secretscan: cannot write HTML report: %s" % exc,
                  file=sys.stderr)
            return 2
    if args.sarif:
        try:
            write_atomic(to_sarif(matches), args.sarif)
        except OSError as exc:
            print("secretscan: cannot write SARIF report: %s" % exc,
                  file=sys.stderr)
            return 2

    try:
        print(format_console(matches, reveal=args.reveal, quiet=args.quiet,
                             color=not args.no_color))
        if args.json:
            print("secretscan: JSON report written to %s" % args.json)
        if args.html:
            print("secretscan: HTML report written to %s" % args.html)
        if args.sarif:
            print("secretscan: SARIF report written to %s" % args.sarif)
    except BrokenPipeError:
        return 0

    if matches and not args.exit_zero:
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
