"""Tests for each detection rule, thresholds and the mixed dataset."""

import os

import pytest

from src.detection import (
    detect_all, detect_dns_tunnelling, detect_exfiltration,
    detect_known_bad, detect_port_scans, detect_syn_floods,
)
from src.loader import load_file
from tests.test_models import make_flow

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def scan_flows(src="203.0.113.77", dst="10.0.1.10", n_ports=30):
    return [
        make_flow(src_ip=src, dst_ip=dst, src_port=50000 + i,
                  dst_port=1000 + i, flags="SYN",
                  timestamp=f"2026-12-07T09:{i // 60:02d}:{i % 60:02d}")
        for i in range(n_ports)
    ]


def syn_flows(src="198.51.100.23", dst="10.0.1.10", n=60):
    return [
        make_flow(src_ip=src, dst_ip=dst, src_port=51000 + i, dst_port=80,
                  flags="SYN", bytes=60, packets=1, duration_s=0.0,
                  timestamp=f"2026-12-07T09:{i // 60:02d}:{i % 60:02d}")
        for i in range(n)
    ]


def dns_flows(src="10.0.0.15", n=25):
    import random
    rng = random.Random(7)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    flows = []
    for i in range(n):
        label = "".join(rng.choice(alphabet) for _ in range(50))
        flows.append(make_flow(src_ip=src, dst_ip="8.8.8.8", src_port=53000 + i,
                              dst_port=53, protocol="UDP", flags="",
                              dns_query=f"{label}.tunnel.example.com"))
    return flows


def test_port_scan_30_ports_is_high():
    alerts = detect_port_scans(scan_flows(n_ports=30))
    assert len(alerts) == 1
    assert alerts[0].severity == "High"
    assert alerts[0].rule == "port_scan"
    assert "30 distinct ports" in alerts[0].title


def test_port_scan_15_ports_is_medium():
    alerts = detect_port_scans(scan_flows(n_ports=15))
    assert len(alerts) == 1
    assert alerts[0].severity == "Medium"


def test_port_scan_9_ports_is_no_alert():
    assert detect_port_scans(scan_flows(n_ports=9)) == []


def test_port_scan_counts_distinct_ports_not_flows():
    # 25 flows to the same 5 ports is not a scan.
    flows = [make_flow(src_ip="10.0.0.10", dst_ip="10.0.1.10",
                       src_port=40000 + i, dst_port=80 + (i % 5), flags="SYN")
             for i in range(25)]
    assert detect_port_scans(flows) == []


def test_syn_flood_60_is_critical():
    alerts = detect_syn_floods(syn_flows(n=60))
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"
    assert alerts[0].flow_count == 60


def test_syn_flood_25_is_high():
    assert detect_syn_floods(syn_flows(n=25))[0].severity == "High"


def test_syn_flood_12_is_medium():
    assert detect_syn_floods(syn_flows(n=12))[0].severity == "Medium"


def test_syn_flood_9_is_no_alert():
    assert detect_syn_floods(syn_flows(n=9)) == []


def test_completed_handshakes_are_not_syn_flood():
    flows = [make_flow(src_ip="10.0.0.10", dst_ip="10.0.1.10",
                       src_port=40000 + i, dst_port=80, flags="SYN,ACK")
             for i in range(60)]
    assert detect_syn_floods(flows) == []


def test_port_scan_does_not_also_fire_syn_flood():
    # A scan sends one SYN per port; a flood concentrates on one port.
    assert detect_syn_floods(scan_flows(n_ports=30)) == []
    assert len(detect_all(scan_flows(n_ports=30))) == 1


def test_dns_tunnelling_25_is_critical():
    alerts = detect_dns_tunnelling(dns_flows(n=25))
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"


def test_dns_tunnelling_6_is_high():
    assert detect_dns_tunnelling(dns_flows(n=6))[0].severity == "High"


def test_dns_tunnelling_3_is_medium():
    assert detect_dns_tunnelling(dns_flows(n=3))[0].severity == "Medium"


def test_dns_tunnelling_2_is_no_alert():
    assert detect_dns_tunnelling(dns_flows(n=2)) == []


def test_normal_dns_queries_are_not_tunnelling():
    flows = [make_flow(src_ip="10.0.0.10", dst_ip="8.8.8.8", dst_port=53,
                       protocol="UDP", flags="", dns_query="www.example.com")
             for _ in range(25)]
    assert detect_dns_tunnelling(flows) == []


def test_exfiltration_120mb_is_critical():
    alerts = detect_exfiltration([make_flow(bytes=120_000_000)])
    assert len(alerts) == 1 and alerts[0].severity == "Critical"


def test_exfiltration_60mb_is_high():
    assert detect_exfiltration([make_flow(bytes=60_000_000)])[0].severity == "High"


def test_exfiltration_20mb_is_medium():
    assert detect_exfiltration([make_flow(bytes=20_000_000)])[0].severity == "Medium"


def test_exfiltration_small_flow_is_no_alert():
    assert detect_exfiltration([make_flow(bytes=50000)]) == []


def test_known_bad_ip_is_critical():
    flows = [make_flow(src_ip="10.0.0.18", dst_ip="45.67.89.10", dst_port=443)]
    alerts = detect_known_bad(flows)
    assert len(alerts) == 1
    assert alerts[0].rule == "known_bad_ip"
    assert alerts[0].severity == "Critical"


def test_known_bad_port_is_high():
    flows = [make_flow(src_ip="10.0.0.19", dst_ip="203.0.113.50", dst_port=4444)]
    alerts = detect_known_bad(flows)
    assert len(alerts) == 1
    assert alerts[0].rule == "known_bad_port"
    assert alerts[0].severity == "High"


def test_known_bad_ip_and_port_raises_only_ip_alert():
    flows = [make_flow(src_ip="10.0.0.18", dst_ip="45.67.89.10", dst_port=4444)]
    alerts = detect_known_bad(flows)
    assert len(alerts) == 1 and alerts[0].rule == "known_bad_ip"


def test_normal_https_is_no_known_bad_alert():
    assert detect_known_bad([make_flow(dst_ip="10.0.1.10", dst_port=443)]) == []


def test_detect_all_sorted_critical_first():
    flows = scan_flows() + syn_flows()
    alerts = detect_all(flows)
    assert alerts[0].severity == "Critical"
    assert alerts[0].rule == "syn_flood"
    assert alerts[1].severity == "High"


def test_detect_all_numbers_alerts_sequentially():
    alerts = detect_all(scan_flows() + syn_flows())
    assert [a.alert_id for a in alerts] == ["ALT-001", "ALT-002"]


def test_normal_dataset_has_no_alerts():
    flows, skipped = load_file(os.path.join(DATA, "normal.json"))
    assert len(flows) == 120 and skipped == 0
    assert detect_all(flows) == []


def test_mixed_dataset_alert_counts():
    flows, skipped = load_file(os.path.join(DATA, "traffic.json"))
    assert len(flows) == 242 and skipped == 0
    alerts = detect_all(flows)
    assert len(alerts) == 7
    by_sev = {s: sum(1 for a in alerts if a.severity == s) for s in ("Critical", "High")}
    assert by_sev == {"Critical": 4, "High": 3}
    rules = sorted(a.rule for a in alerts)
    assert rules == ["dns_tunnelling", "exfiltration", "exfiltration",
                     "known_bad_ip", "known_bad_port", "port_scan", "syn_flood"]


def test_attack_dataset_alert_counts():
    flows, _ = load_file(os.path.join(DATA, "attack.json"))
    assert len(flows) == 122
    assert len(detect_all(flows)) == 7
