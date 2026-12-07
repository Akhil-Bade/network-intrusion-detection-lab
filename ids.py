#!/usr/bin/env python3
"""Network Intrusion Detection Lab — CLI entry point.

Usage:
    python ids.py <traffic_file> [options]

    --db PATH       SQLite database path (default: data/ids.db)
    --json PATH     Write a JSON report to PATH
    --md PATH       Write a Markdown report to PATH
    --src IP        Only report flows/alerts for this source IP
    --severity SEV  Only report alerts of this severity
    --rule RULE     Only report alerts of this rule

Exit codes: 0 = no Critical/High alerts, 1 = Critical/High alerts
exist, 2 = missing file or bad input. All traffic is synthetic.
"""

import argparse
import sys

from src.database import connect, save_alerts, save_flows
from src.detection import detect_all
from src.loader import load_file
from src.report import console_report, write_reports
from src.stats import build_summary


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Network Intrusion Detection Lab (synthetic traffic only)"
    )
    parser.add_argument("traffic_file", help="JSON or CSV flow file")
    parser.add_argument("--db", default="data/ids.db")
    parser.add_argument("--json", default=None)
    parser.add_argument("--md", default=None)
    parser.add_argument("--src", default=None)
    parser.add_argument("--severity", default=None)
    parser.add_argument("--rule", default=None)
    args = parser.parse_args(argv)

    try:
        flows, skipped = load_file(args.traffic_file)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.src:
        flows = [f for f in flows if f.src_ip == args.src]
    alerts = detect_all(flows)
    if args.severity:
        alerts = [a for a in alerts if a.severity == args.severity]
    if args.rule:
        alerts = [a for a in alerts if a.rule == args.rule]

    summary = build_summary(flows, alerts, skipped=skipped)
    print(console_report(summary))
    if skipped:
        print(f"Note: {skipped} record(s) were skipped as bad data.")
    write_reports(summary, json_path=args.json, md_path=args.md)

    conn = connect(args.db)
    try:
        save_flows(conn, flows)
        save_alerts(conn, alerts)
    finally:
        conn.close()

    has_serious = any(a.severity in ("Critical", "High") for a in alerts)
    return 1 if has_serious else 0


if __name__ == "__main__":
    sys.exit(main())
