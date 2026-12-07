"""Report rendering: console, JSON and Markdown, all from one
summary dict (see src/stats.py build_summary), so they cannot disagree.
"""

import json
import os


def console_report(summary):
    lines = []
    lines.append("=" * 68)
    lines.append("Network Intrusion Detection Report — synthetic lab traffic")
    lines.append("=" * 68)
    lines.append(
        f"Flows analysed: {summary['total_flows']} "
        f"({summary['total_bytes']:,} bytes total)"
    )
    if summary["skipped_records"]:
        lines.append(f"Records skipped (bad data): {summary['skipped_records']}")
    lines.append(f"Alerts: {summary['total_alerts']}")
    sev = summary["by_severity"]
    lines.append(
        "By severity: "
        + ", ".join(f"{s} {sev[s]}" for s in ("Critical", "High", "Medium", "Low"))
    )
    if summary["by_rule"]:
        lines.append(
            "By rule: "
            + ", ".join(f"{r} {c}" for r, c in summary["by_rule"].items())
        )
    lines.append("")
    lines.append("Top source IPs by alerts:")
    if summary["top_alert_sources"]:
        for entry in summary["top_alert_sources"]:
            lines.append(f"  {entry['src_ip']}: {entry['alerts']} alert(s)")
    else:
        lines.append("  (none)")
    lines.append("")
    lines.append("Top talkers (by bytes sent):")
    for entry in summary["top_talkers"]:
        lines.append(
            f"  {entry['src_ip']}: {entry['bytes']:,} bytes, "
            f"{entry['flows']} flows, {entry['distinct_dst_ports']} distinct ports"
        )
    lines.append("")
    lines.append("Top sources (by flow count):")
    for entry in summary["top_sources_by_flows"]:
        lines.append(f"  {entry['src_ip']}: {entry['flows']} flows")
    lines.append("")
    lines.append("Alerts:")
    if not summary["alerts"]:
        lines.append("  No alerts — no detection rule fired on this traffic.")
    for alert in summary["alerts"]:
        lines.append(
            f"  [{alert['alert_id']}] {alert['severity']} — {alert['rule']}: "
            f"{alert['title']}"
        )
        lines.append(f"      Source {alert['src_ip']} -> {alert['dst_ip']} "
                     f"({alert['flow_count']} flow(s), "
                     f"{alert['first_seen']} to {alert['last_seen']})")
        lines.append(f"      Evidence: {alert['evidence']}")
        lines.append(f"      Summary: {alert['summary']}")
    return "\n".join(lines)


def markdown_report(summary):
    lines = []
    lines.append("# Network Intrusion Detection Report — synthetic lab traffic")
    lines.append("")
    lines.append(f"- Flows analysed: **{summary['total_flows']}** "
                 f"({summary['total_bytes']:,} bytes total)")
    lines.append(f"- Alerts: **{summary['total_alerts']}**")
    lines.append(f"- Records skipped (bad data): {summary['skipped_records']}")
    lines.append("")
    lines.append("## Alerts by severity")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in ("Critical", "High", "Medium", "Low"):
        lines.append(f"| {sev} | {summary['by_severity'][sev]} |")
    lines.append("")
    lines.append("## Alerts by rule")
    lines.append("")
    lines.append("| Rule | Count |")
    lines.append("|---|---|")
    if summary["by_rule"]:
        for rule, count in summary["by_rule"].items():
            lines.append(f"| {rule} | {count} |")
    else:
        lines.append("| (none) | 0 |")
    lines.append("")
    lines.append("## Top source IPs by alerts")
    lines.append("")
    lines.append("| Source IP | Alerts |")
    lines.append("|---|---|")
    for entry in summary["top_alert_sources"]:
        lines.append(f"| {entry['src_ip']} | {entry['alerts']} |")
    lines.append("")
    lines.append("## Top talkers (by bytes sent)")
    lines.append("")
    lines.append("| Source IP | Bytes | Flows | Distinct ports |")
    lines.append("|---|---|---|---|")
    for entry in summary["top_talkers"]:
        lines.append(
            f"| {entry['src_ip']} | {entry['bytes']:,} | {entry['flows']} "
            f"| {entry['distinct_dst_ports']} |"
        )
    lines.append("")
    lines.append("## Alert list")
    lines.append("")
    if not summary["alerts"]:
        lines.append("No alerts — no detection rule fired on this traffic.")
    for alert in summary["alerts"]:
        lines.append(f"### {alert['alert_id']} — {alert['severity']} — {alert['rule']}")
        lines.append("")
        lines.append(f"**{alert['title']}**")
        lines.append("")
        lines.append(f"- Source: {alert['src_ip']} -> {alert['dst_ip']}")
        lines.append(f"- Flows: {alert['flow_count']}, "
                     f"{alert['first_seen']} to {alert['last_seen']}")
        lines.append(f"- Evidence: {alert['evidence']}")
        lines.append(f"- Summary: {alert['summary']}")
        lines.append("")
    return "\n".join(lines)


def write_reports(summary, json_path=None, md_path=None):
    if json_path:
        os.makedirs(os.path.dirname(os.path.abspath(json_path)), exist_ok=True)
        with open(json_path, "w", encoding="utf-8") as handle:
            json.dump(summary, handle, indent=2)
    if md_path:
        os.makedirs(os.path.dirname(os.path.abspath(md_path)), exist_ok=True)
        with open(md_path, "w", encoding="utf-8") as handle:
            handle.write(markdown_report(summary) + "\n")
