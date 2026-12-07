"""Tests for stats, reports and the database."""

import os

import pytest

from src.database import connect, count_alerts, count_flows, get_alert, save_alerts, save_flows
from src.detection import detect_all
from src.loader import load_file
from src.report import console_report, markdown_report, write_reports
from src.stats import build_summary, per_source_stats, top_talkers
from tests.test_models import make_flow

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


@pytest.fixture
def mixed():
    flows, _ = load_file(os.path.join(DATA, "traffic.json"))
    alerts = detect_all(flows)
    return flows, alerts


def test_summary_totals(mixed):
    flows, alerts = mixed
    summary = build_summary(flows, alerts)
    assert summary["total_flows"] == 242
    assert summary["total_alerts"] == 7
    assert summary["by_severity"] == {"Critical": 4, "High": 3, "Medium": 0, "Low": 0}


def test_summary_total_bytes(mixed):
    flows, alerts = mixed
    summary = build_summary(flows, alerts)
    # 180 MB of exfiltration dominates; total must exceed it.
    assert summary["total_bytes"] > 180_000_000


def test_summary_by_rule(mixed):
    flows, alerts = mixed
    summary = build_summary(flows, alerts)
    assert summary["by_rule"]["exfiltration"] == 2
    assert summary["by_rule"]["port_scan"] == 1
    assert summary["by_rule"]["syn_flood"] == 1


def test_top_talker_is_exfil_source(mixed):
    flows, alerts = mixed
    talkers = top_talkers(flows)
    assert talkers[0]["src_ip"] == "10.0.0.12"
    assert talkers[0]["bytes"] >= 180_000_000


def test_top_source_by_flows_is_syn_flooder(mixed):
    flows, alerts = mixed
    summary = build_summary(flows, alerts)
    assert summary["top_sources_by_flows"][0]["src_ip"] == "198.51.100.23"
    assert summary["top_sources_by_flows"][0]["flows"] == 60


def test_per_source_stats_counts_syn_only():
    flows = [make_flow(src_ip="198.51.100.23", flags="SYN") for _ in range(5)]
    stats = per_source_stats(flows)
    assert stats["198.51.100.23"]["syn_only"] == 5
    assert stats["198.51.100.23"]["flows"] == 5


def test_summary_empty_traffic():
    summary = build_summary([], [])
    assert summary["total_flows"] == 0
    assert summary["total_alerts"] == 0
    assert summary["top_talkers"] == []


def test_console_report_contains_counts(mixed):
    flows, alerts = mixed
    text = console_report(build_summary(flows, alerts))
    assert "Flows analysed: 242" in text
    assert "Critical 4, High 3" in text
    assert "ALT-001" in text
    assert "10.0.0.12" in text


def test_console_report_no_alerts():
    text = console_report(build_summary([], []))
    assert "No alerts" in text


def test_markdown_report_has_tables(mixed):
    flows, alerts = mixed
    text = markdown_report(build_summary(flows, alerts))
    assert "| Critical | 4 |" in text
    assert "| exfiltration | 2 |" in text
    assert "## Top talkers" in text


def test_write_reports_creates_files(mixed, tmp_path):
    flows, alerts = mixed
    summary = build_summary(flows, alerts)
    json_path = str(tmp_path / "report.json")
    md_path = str(tmp_path / "report.md")
    write_reports(summary, json_path=json_path, md_path=md_path)
    assert os.path.exists(json_path) and os.path.exists(md_path)
    with open(md_path, encoding="utf-8") as handle:
        assert "ALT-001" in handle.read()


def test_database_save_and_count(mixed, tmp_path):
    flows, alerts = mixed
    conn = connect(str(tmp_path / "ids.db"))
    save_flows(conn, flows)
    save_alerts(conn, alerts)
    assert count_flows(conn) == 242
    assert count_alerts(conn) == 7
    conn.close()


def test_database_reload_does_not_duplicate(mixed, tmp_path):
    flows, alerts = mixed
    conn = connect(str(tmp_path / "ids.db"))
    save_flows(conn, flows)
    save_alerts(conn, alerts)
    save_flows(conn, flows)
    save_alerts(conn, alerts)
    assert count_flows(conn) == 242
    assert count_alerts(conn) == 7
    conn.close()


def test_database_get_alert(mixed, tmp_path):
    flows, alerts = mixed
    conn = connect(str(tmp_path / "ids.db"))
    save_alerts(conn, alerts)
    row = get_alert(conn, "ALT-001")
    assert row is not None
    assert row[2] == "Critical"  # severity column
    assert get_alert(conn, "ALT-999") is None
    conn.close()
