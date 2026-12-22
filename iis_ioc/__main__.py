"""No arguments opens the window. Give it log paths to use it from a terminal."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .extract import analyse
from .parser import find_logs
from .report import write_report


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python -m iis_ioc", description="Turn IIS logs into an Excel report of IOCs.")
    parser.add_argument("logs", nargs="*", type=Path,
                        help="log files or folders (leave out to open the window)")
    parser.add_argument("-o", "--output", type=Path, default=Path("iis-ioc-report.xlsx"))
    parser.add_argument("--show-secrets", action="store_true",
                        help="keep passwords, tokens and session ids in the report")
    args = parser.parse_args()

    if not args.logs:
        from .window import run
        run()
        return 0

    files = find_logs(args.logs)
    if not files:
        print("No .log, .txt or .gz files found.", file=sys.stderr)
        return 1
    if args.output.resolve() in files:
        print("The output file is one of the logs. Pick another name.", file=sys.stderr)
        return 1
    result = analyse(files, hide_secrets=not args.show_secrets)
    for warning in result.warnings():
        print(f"Note: {warning}", file=sys.stderr)
    if result.records == 0:
        print("No IIS requests found, so no report was made.", file=sys.stderr)
        return 1
    write_report(result, args.output)
    counts = ", ".join(f"{result.findings_total[s]:,} {s.lower()}" for s in result.findings)
    print(f"{result.records:,} requests read. Flagged: {counts}.")
    print(f"Report: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
