"""Command-line interface.

Usage:
    python -m logsentry.cli sample_logs/auth_sample.log
    python -m logsentry.cli /var/log/auth.log --threshold 5 --window 10 --csv out.csv --html report.html
"""
import argparse
import sys
from datetime import datetime

from .detector import analyze
from .parser import parse_file
from .report import to_csv, to_html, to_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="logsentry", description="Detect suspicious SSH login activity")
    p.add_argument("logfile", help="path to an SSH auth log")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year of the log (syslog lines have none)")
    p.add_argument("--threshold", type=int, default=5, help="failed logins that count as an attack")
    p.add_argument("--window", type=int, default=10, help="time window in minutes")
    p.add_argument("--slow-threshold", type=int, default=8, help="total failures that count as a slow attack")
    p.add_argument("--day-start", type=int, default=6, help="first normal login hour")
    p.add_argument("--day-end", type=int, default=22, help="first off-hours login hour")
    p.add_argument("--csv", help="also write findings to this CSV file")
    p.add_argument("--html", help="also write an HTML report to this file")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        events = parse_file(args.logfile, args.year)
    except FileNotFoundError:
        print(f"File not found: {args.logfile}", file=sys.stderr)
        return 1
    findings = analyze(events, args.threshold, args.window, args.day_start, args.day_end, args.slow_threshold)
    print(to_text(events, findings))
    if args.csv:
        to_csv(findings, args.csv)
        print(f"\nCSV written to {args.csv}")
    if args.html:
        to_html(events, findings, args.html)
        print(f"HTML report written to {args.html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
