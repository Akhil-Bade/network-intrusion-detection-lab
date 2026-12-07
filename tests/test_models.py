"""Tests for Flow / Alert models and DNS entropy."""

import pytest

from src.models import Alert, Flow, dns_entropy, is_suspicious_dns_query


def make_flow(**overrides):
    base = {
        "timestamp": "2026-12-07T09:00:00",
        "src_ip": "10.0.0.10",
        "dst_ip": "10.0.1.10",
        "src_port": 40001,
        "dst_port": 443,
        "protocol": "TCP",
        "bytes": 1000,
        "packets": 5,
        "duration_s": 1.0,
        "flags": "SYN,ACK",
        "dns_query": "",
    }
    base.update(overrides)
    return Flow(**base)


def test_valid_flow_parses():
    f = make_flow()
    assert f.src_ip == "10.0.0.10"
    assert f.dst_port == 443
    assert f.flag_set == {"SYN", "ACK"}


def test_flow_rejects_bad_src_ip():
    with pytest.raises(ValueError):
        make_flow(src_ip="not-an-ip")


def test_flow_rejects_bad_dst_ip():
    with pytest.raises(ValueError):
        make_flow(dst_ip="999.1.1.1")


def test_flow_rejects_port_zero():
    with pytest.raises(ValueError):
        make_flow(dst_port=0)


def test_flow_rejects_port_too_large():
    with pytest.raises(ValueError):
        make_flow(dst_port=70000)


def test_flow_rejects_unknown_protocol():
    with pytest.raises(ValueError):
        make_flow(protocol="SCTP")


def test_flow_rejects_unknown_flag():
    with pytest.raises(ValueError):
        make_flow(flags="SYN,XYZ")


def test_flow_rejects_negative_bytes():
    with pytest.raises(ValueError):
        make_flow(bytes=-1)


def test_flow_rejects_zero_packets():
    with pytest.raises(ValueError):
        make_flow(packets=0)


def test_syn_only_true_without_ack():
    assert make_flow(flags="SYN").is_syn_only is True


def test_syn_only_false_with_ack():
    assert make_flow(flags="SYN,ACK").is_syn_only is False


def test_syn_only_false_no_syn():
    assert make_flow(flags="ACK").is_syn_only is False


def test_external_dst():
    # 93.184.216.34 is a globally routable address; the 203.0.113.x
    # documentation range used in the synthetic data is not global,
    # so it is not used here.
    assert make_flow(dst_ip="93.184.216.34").is_external_dst is True


def test_internal_dst_is_not_external():
    assert make_flow(dst_ip="10.0.1.10").is_external_dst is False


def test_dns_entropy_low_for_ordinary_word():
    assert dns_entropy("www") < 2.0


def test_dns_entropy_high_for_random_label():
    assert dns_entropy("x7f9k2m4q8z1a5b6c3d0e9f2g7h4j1k6") >= 4.0


def test_dns_entropy_empty_is_zero():
    assert dns_entropy("") == 0.0


def test_suspicious_dns_long_label():
    f = make_flow(dns_query="a" * 50 + ".example.com")
    assert is_suspicious_dns_query(f) is True


def test_suspicious_dns_high_entropy_label():
    f = make_flow(dns_query="x7f9k2m4q8z1a5b6c3d0e9f2g7h4j1k6.example.com")
    assert is_suspicious_dns_query(f) is True


def test_normal_dns_query_not_suspicious():
    f = make_flow(dns_query="www.example.com")
    assert is_suspicious_dns_query(f) is False


def test_no_dns_query_not_suspicious():
    assert is_suspicious_dns_query(make_flow()) is False


def test_alert_defaults_summary_mentions_title():
    a = Alert(alert_id="ALT-001", rule="port_scan", severity="High",
              src_ip="1.2.3.4", dst_ip="10.0.1.10", title="Port scan",
              evidence="30 ports", flow_count=30,
              first_seen="2026-12-07T09:00:00", last_seen="2026-12-07T09:01:00")
    assert "Port scan" in a.summary
    assert "1.2.3.4" in a.summary


def test_alert_rejects_unknown_severity():
    with pytest.raises(ValueError):
        Alert(alert_id="ALT-001", rule="port_scan", severity="Urgent",
              src_ip="1.2.3.4", dst_ip="10.0.1.10", title="x",
              evidence="x", flow_count=1,
              first_seen="2026-12-07T09:00:00", last_seen="2026-12-07T09:00:00")


def test_alert_to_dict_round_trip():
    a = Alert(alert_id="ALT-001", rule="syn_flood", severity="Critical",
              src_ip="1.2.3.4", dst_ip="10.0.1.10", title="SYN flood",
              evidence="60 SYN", flow_count=60,
              first_seen="2026-12-07T09:00:00", last_seen="2026-12-07T09:01:00")
    d = a.to_dict()
    assert d["severity"] == "Critical" and d["rule"] == "syn_flood"
