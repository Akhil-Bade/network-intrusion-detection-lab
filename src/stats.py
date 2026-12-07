"""Per-IP / per-flow statistics and the summary dict.

``build_summary`` produces one dict; the console, JSON and Markdown
reports all render from it, so the three reports can never disagree.
"""

from collections import Counter


def per_source_stats(flows):
    """Per source IP: flows, bytes, distinct dst IPs and dst ports."""
    stats = {}
    for flow in flows:
        entry = stats.setdefault(
            flow.src_ip,
            {"src_ip": flow.src_ip, "flows": 0, "bytes": 0,
             "dst_ips": set(), "dst_ports": set(), "syn_only": 0},
        )
        entry["flows"] += 1
        entry["bytes"] += flow.bytes
        entry["dst_ips"].add(flow.dst_ip)
        entry["dst_ports"].add(flow.dst_port)
        if flow.is_syn_only:
            entry["syn_only"] += 1
    for entry in stats.values():
        entry["distinct_dst_ips"] = len(entry["dst_ips"])
        entry["distinct_dst_ports"] = len(entry["dst_ports"])
        del entry["dst_ips"]
        del entry["dst_ports"]
    return stats


def top_talkers(flows, limit=5):
    """Top source IPs by total bytes sent."""
    stats = per_source_stats(flows)
    ranked = sorted(stats.values(), key=lambda e: (-e["bytes"], e["src_ip"]))
    return ranked[:limit]


def top_sources_by_flows(flows, limit=5):
    """Top source IPs by flow count."""
    stats = per_source_stats(flows)
    ranked = sorted(stats.values(), key=lambda e: (-e["flows"], e["src_ip"]))
    return ranked[:limit]


def build_summary(flows, alerts, skipped=0):
    """One summary dict for all three report renderings."""
    by_severity = Counter(a.severity for a in alerts)
    by_rule = Counter(a.rule for a in alerts)
    by_src = Counter(a.src_ip for a in alerts)
    total_bytes = sum(f.bytes for f in flows)
    return {
        "total_flows": len(flows),
        "total_bytes": total_bytes,
        "skipped_records": skipped,
        "total_alerts": len(alerts),
        "by_severity": {
            sev: by_severity.get(sev, 0)
            for sev in ("Critical", "High", "Medium", "Low")
        },
        "by_rule": dict(sorted(by_rule.items())),
        "top_alert_sources": [
            {"src_ip": ip, "alerts": count}
            for ip, count in by_src.most_common(5)
        ],
        "top_talkers": top_talkers(flows),
        "top_sources_by_flows": top_sources_by_flows(flows),
        "alerts": [a.to_dict() for a in alerts],
    }
