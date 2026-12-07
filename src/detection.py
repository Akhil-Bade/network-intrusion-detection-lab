"""Detection rules for the Network Intrusion Detection Lab.

Five rules, each with documented thresholds (see docs/TECHNICAL.md):

- port_scan:        >= 20 distinct dst ports from one src to one dst
                    in the dataset -> High; 10-19 -> Medium.
- syn_flood:        >= 50 SYN-only flows from one src to one dst
                    *port* -> Critical; 20-49 -> High; 10-19 -> Medium.
                    Grouping by port keeps a port scan (one SYN per
                    port) from also firing as a flood.
- dns_tunnelling:   >= 20 suspicious DNS queries from one src
                    -> Critical; 5-19 -> High; 3-4 -> Medium.
                    A query is suspicious when its first label is
                    >= 40 chars or its Shannon entropy is >= 4.0.
- exfiltration:     one flow >= 100 MB -> Critical; >= 50 MB -> High;
                    >= 10 MB -> Medium.
- known_bad:        dst IP on the known-bad list -> Critical;
                    dst port on the known-bad list -> High
                    (a flow matching both raises only the IP alert).

Every rule returns at most one alert per (src, dst) pair — except
exfiltration, which raises one alert per oversized flow — so the
alert list stays readable. ``detect_all`` numbers alerts ALT-001...
in severity order.
"""

from collections import defaultdict

from .models import Alert, KNOWN_BAD_IPS, KNOWN_BAD_PORTS, is_suspicious_dns_query, sort_alerts

PORT_SCAN_HIGH = 20
PORT_SCAN_MEDIUM = 10
SYN_FLOOD_CRITICAL = 50
SYN_FLOOD_HIGH = 20
SYN_FLOOD_MEDIUM = 10
DNS_CRITICAL = 20
DNS_HIGH = 5
DNS_MEDIUM = 3
EXFIL_CRITICAL_BYTES = 100_000_000
EXFIL_HIGH_BYTES = 50_000_000
EXFIL_MEDIUM_BYTES = 10_000_000


def _time_range(flows):
    stamps = sorted(f.timestamp for f in flows)
    return stamps[0], stamps[-1]


def detect_port_scans(flows):
    """One src contacting many distinct ports on one dst."""
    grouped = defaultdict(list)
    for flow in flows:
        grouped[(flow.src_ip, flow.dst_ip)].append(flow)
    alerts = []
    for (src, dst), group in sorted(grouped.items()):
        ports = sorted({f.dst_port for f in group})
        if len(ports) >= PORT_SCAN_HIGH:
            severity = "High"
        elif len(ports) >= PORT_SCAN_MEDIUM:
            severity = "Medium"
        else:
            continue
        first, last = _time_range(group)
        alerts.append(
            Alert(
                alert_id="",
                rule="port_scan",
                severity=severity,
                src_ip=src,
                dst_ip=dst,
                title=f"Port scan: {len(ports)} distinct ports on {dst}",
                evidence=(
                    f"{src} contacted {len(ports)} distinct destination "
                    f"ports on {dst} in {len(group)} flow(s); "
                    f"ports include {ports[:10]}"
                    + ("..." if len(ports) > 10 else "")
                ),
                flow_count=len(group),
                first_seen=first,
                last_seen=last,
            )
        )
    return alerts


def detect_syn_floods(flows):
    """Many SYN-only (half-open) flows from one src to one dst *port*.

    Grouping by destination port matters: a flood concentrates on
    one service (for example 60 SYNs to port 80), while a port scan
    spreads one SYN across many ports. Grouping only by (src, dst)
    would mislabel the scanner as a flooder as well.
    """
    grouped = defaultdict(list)
    for flow in flows:
        if flow.is_syn_only:
            grouped[(flow.src_ip, flow.dst_ip, flow.dst_port)].append(flow)
    alerts = []
    for (src, dst, dport), group in sorted(grouped.items()):
        count = len(group)
        if count >= SYN_FLOOD_CRITICAL:
            severity = "Critical"
        elif count >= SYN_FLOOD_HIGH:
            severity = "High"
        elif count >= SYN_FLOOD_MEDIUM:
            severity = "Medium"
        else:
            continue
        first, last = _time_range(group)
        alerts.append(
            Alert(
                alert_id="",
                rule="syn_flood",
                severity=severity,
                src_ip=src,
                dst_ip=dst,
                title=f"SYN flood: {count} half-open connections to {dst}:{dport}",
                evidence=(
                    f"{count} SYN-only flows from {src} to {dst}:{dport} "
                    f"(no ACK, so the connections never completed); "
                    f"normal traffic in this lab completes the handshake"
                ),
                flow_count=count,
                first_seen=first,
                last_seen=last,
            )
        )
    return alerts


def detect_dns_tunnelling(flows):
    """Many long / high-entropy DNS queries from one src."""
    grouped = defaultdict(list)
    for flow in flows:
        if flow.dns_query and is_suspicious_dns_query(flow):
            grouped[flow.src_ip].append(flow)
    alerts = []
    for src, group in sorted(grouped.items()):
        count = len(group)
        if count >= DNS_CRITICAL:
            severity = "Critical"
        elif count >= DNS_HIGH:
            severity = "High"
        elif count >= DNS_MEDIUM:
            severity = "Medium"
        else:
            continue
        first, last = _time_range(group)
        sample = group[0].dns_query
        max_len = max(len(f.dns_subdomain()) for f in group)
        alerts.append(
            Alert(
                alert_id="",
                rule="dns_tunnelling",
                severity=severity,
                src_ip=src,
                dst_ip=group[0].dst_ip,
                title=f"Possible DNS tunnelling: {count} suspicious queries from {src}",
                evidence=(
                    f"{count} DNS queries with long/high-entropy labels "
                    f"(longest first label {max_len} chars); "
                    f"example query: {sample}"
                ),
                flow_count=count,
                first_seen=first,
                last_seen=last,
            )
        )
    return alerts


def detect_exfiltration(flows):
    """One flow carrying an unusually large outbound transfer."""
    alerts = []
    for flow in sorted(flows, key=lambda f: (f.src_ip, -f.bytes)):
        if flow.bytes >= EXFIL_CRITICAL_BYTES:
            severity = "Critical"
        elif flow.bytes >= EXFIL_HIGH_BYTES:
            severity = "High"
        elif flow.bytes >= EXFIL_MEDIUM_BYTES:
            severity = "Medium"
        else:
            continue
        alerts.append(
            Alert(
                alert_id="",
                rule="exfiltration",
                severity=severity,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                title=(
                    f"Large outbound transfer: {flow.bytes:,} bytes "
                    f"({flow.bytes / 1_000_000:.0f} MB) to {flow.dst_ip}"
                ),
                evidence=(
                    f"Single {flow.protocol} flow of {flow.bytes:,} bytes "
                    f"({flow.packets:,} packets) from {flow.src_ip} to "
                    f"{flow.dst_ip}:{flow.dst_port} at {flow.timestamp}; "
                    f"normal flows in this lab are under 60,000 bytes"
                ),
                flow_count=1,
                first_seen=flow.timestamp,
                last_seen=flow.timestamp,
            )
        )
    return alerts


def detect_known_bad(flows):
    """Connections to a known-bad IP, or to a known-bad port."""
    grouped = defaultdict(list)
    for flow in flows:
        if flow.dst_ip in KNOWN_BAD_IPS:
            grouped[(flow.src_ip, flow.dst_ip, "known_bad_ip")].append(flow)
        elif flow.dst_port in KNOWN_BAD_PORTS:
            grouped[(flow.src_ip, flow.dst_ip, "known_bad_port")].append(flow)
    alerts = []
    for (src, dst, kind), group in sorted(grouped.items()):
        first, last = _time_range(group)
        if kind == "known_bad_ip":
            alerts.append(
                Alert(
                    alert_id="",
                    rule="known_bad_ip",
                    severity="Critical",
                    src_ip=src,
                    dst_ip=dst,
                    title=f"Connection to known-bad IP {dst}",
                    evidence=(
                        f"{len(group)} flow(s) from {src} to {dst}, "
                        f"an address on the lab's known-bad list"
                    ),
                    flow_count=len(group),
                    first_seen=first,
                    last_seen=last,
                )
            )
        else:
            alerts.append(
                Alert(
                    alert_id="",
                    rule="known_bad_port",
                    severity="High",
                    src_ip=src,
                    dst_ip=dst,
                    title=f"Connection to known-bad port {group[0].dst_port} on {dst}",
                    evidence=(
                        f"{len(group)} flow(s) from {src} to "
                        f"{dst}:{group[0].dst_port}, a port on the lab's "
                        f"known-bad list (commonly used by remote-access "
                        f"tools / malware)"
                    ),
                    flow_count=len(group),
                    first_seen=first,
                    last_seen=last,
                )
            )
    return alerts


def detect_all(flows):
    """Run every rule and return alerts numbered ALT-001... in
    severity order (Critical first)."""
    alerts = []
    alerts += detect_port_scans(flows)
    alerts += detect_syn_floods(flows)
    alerts += detect_dns_tunnelling(flows)
    alerts += detect_exfiltration(flows)
    alerts += detect_known_bad(flows)
    ordered = sort_alerts(alerts)
    for i, alert in enumerate(ordered, start=1):
        alert.alert_id = f"ALT-{i:03d}"
    return ordered
