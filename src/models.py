"""Flow and Alert models for the Network Intrusion Detection Lab.

All traffic is synthetic. A Flow is one summarised network flow
(packet-summary record): source/destination, ports, protocol,
bytes, packets, duration, TCP flags and an optional DNS query.
An Alert is one detection-rule hit, with evidence and an incident
summary a junior analyst could act on.
"""

import ipaddress
import math
from collections import Counter
from dataclasses import dataclass, field

PROTOCOLS = ("TCP", "UDP", "ICMP")
VALID_FLAGS = {"SYN", "ACK", "FIN", "RST", "PSH", "URG"}

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# Known-bad indicators. These are invented / well-known example
# addresses and ports used only as lab indicators — they are not
# the result of any real threat-intelligence feed in this project.
KNOWN_BAD_IPS = {"45.67.89.10", "185.220.101.47", "91.121.99.88"}
KNOWN_BAD_PORTS = {4444, 1337, 6667, 31337}


def _validate_ip(value, name):
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        raise ValueError(f"{name} is not a valid IP address: {value!r}")


def _validate_port(value, name):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} is not a valid port: {value!r}")
    if not 1 <= port <= 65535:
        raise ValueError(f"{name} out of range 1-65535: {port}")
    return port


@dataclass
class Flow:
    """One synthetic flow / packet-summary record."""

    timestamp: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    bytes: int
    packets: int
    duration_s: float
    flags: str = ""
    dns_query: str = ""

    def __post_init__(self):
        if not self.timestamp:
            raise ValueError("timestamp is required")
        self.src_ip = _validate_ip(self.src_ip, "src_ip")
        self.dst_ip = _validate_ip(self.dst_ip, "dst_ip")
        self.src_port = _validate_port(self.src_port, "src_port")
        self.dst_port = _validate_port(self.dst_port, "dst_port")
        self.protocol = str(self.protocol).upper()
        if self.protocol not in PROTOCOLS:
            raise ValueError(f"unknown protocol: {self.protocol!r}")
        self.bytes = int(self.bytes)
        self.packets = int(self.packets)
        if self.bytes < 0:
            raise ValueError("bytes must be >= 0")
        if self.packets < 1:
            raise ValueError("packets must be >= 1")
        self.duration_s = float(self.duration_s)
        if self.duration_s < 0:
            raise ValueError("duration_s must be >= 0")
        flag_list = [f.strip().upper() for f in str(self.flags).split(",") if f.strip()]
        unknown = set(flag_list) - VALID_FLAGS
        if unknown:
            raise ValueError(f"unknown TCP flags: {sorted(unknown)}")
        self.flags = ",".join(flag_list)
        self.dns_query = str(self.dns_query or "").strip().lower()

    @property
    def flag_set(self):
        return set(self.flags.split(",")) if self.flags else set()

    @property
    def is_syn_only(self):
        """SYN set without ACK — a half-open connection attempt."""
        return "SYN" in self.flag_set and "ACK" not in self.flag_set

    @property
    def is_external_dst(self):
        """True when the destination is not RFC1918 / loopback."""
        return not ipaddress.ip_address(self.dst_ip).is_private

    def dns_subdomain(self):
        """First label of the DNS query, or '' when there is none."""
        if not self.dns_query:
            return ""
        return self.dns_query.split(".")[0]

    def to_dict(self):
        return {
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "bytes": self.bytes,
            "packets": self.packets,
            "duration_s": self.duration_s,
            "flags": self.flags,
            "dns_query": self.dns_query,
        }


def dns_entropy(label):
    """Shannon entropy (bits per character) of a DNS label.

    Random-looking base64-style labels score ~4.5-5.0; ordinary
    words such as 'www' or 'mail' score ~1.0-2.5.
    """
    if not label:
        return 0.0
    counts = Counter(label)
    length = len(label)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_suspicious_dns_query(flow):
    """A DNS query is suspicious when its first label is long
    (>= 40 chars) or high-entropy (>= 4.0 bits/char)."""
    label = flow.dns_subdomain()
    if not label:
        return False
    return len(label) >= 40 or dns_entropy(label) >= 4.0


@dataclass
class Alert:
    """One detection-rule hit, with evidence and an incident summary."""

    alert_id: str
    rule: str
    severity: str
    src_ip: str
    dst_ip: str
    title: str
    evidence: str
    flow_count: int
    first_seen: str
    last_seen: str
    summary: str = ""

    def __post_init__(self):
        if self.severity not in SEVERITY_ORDER:
            raise ValueError(f"unknown severity: {self.severity!r}")
        if self.flow_count < 1:
            raise ValueError("flow_count must be >= 1")
        if not self.summary:
            self.summary = (
                f"{self.title}. Source {self.src_ip} -> {self.dst_ip}. "
                f"Evidence: {self.evidence}. "
                f"Seen in {self.flow_count} flow(s) between "
                f"{self.first_seen} and {self.last_seen}. "
                f"Recommended first step: isolate / block the source "
                f"address, then check the affected host's logs."
            )

    def to_dict(self):
        return {
            "alert_id": self.alert_id,
            "rule": self.rule,
            "severity": self.severity,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "title": self.title,
            "evidence": self.evidence,
            "flow_count": self.flow_count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "summary": self.summary,
        }


def sort_alerts(alerts):
    """Sort alerts: severity (Critical first), then rule, then source IP."""
    return sorted(
        alerts,
        key=lambda a: (SEVERITY_ORDER[a.severity], a.rule, a.src_ip, a.dst_ip),
    )
