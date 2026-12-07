"""Tests for the CLI (ids.py): exit codes and filters."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ids import main  # noqa: E402

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def test_cli_mixed_exit_code_1(tmp_path):
    code = main([os.path.join(DATA, "traffic.json"), "--db", str(tmp_path / "ids.db")])
    assert code == 1


def test_cli_normal_exit_code_0(tmp_path):
    code = main([os.path.join(DATA, "normal.json"), "--db", str(tmp_path / "ids.db")])
    assert code == 0


def test_cli_missing_file_exit_code_2(tmp_path):
    code = main([os.path.join(DATA, "no-such.json"), "--db", str(tmp_path / "ids.db")])
    assert code == 2


def test_cli_severity_filter_critical(tmp_path, capsys):
    code = main([os.path.join(DATA, "traffic.json"), "--db", str(tmp_path / "ids.db"),
                 "--severity", "Critical"])
    assert code == 1
    assert "Alerts: 4" in capsys.readouterr().out


def test_cli_rule_filter_port_scan(tmp_path, capsys):
    code = main([os.path.join(DATA, "traffic.json"), "--db", str(tmp_path / "ids.db"),
                 "--rule", "port_scan"])
    assert code == 1
    assert "Alerts: 1" in capsys.readouterr().out


def test_cli_src_filter_normal_host_has_no_alerts(tmp_path, capsys):
    code = main([os.path.join(DATA, "traffic.json"), "--db", str(tmp_path / "ids.db"),
                 "--src", "10.0.0.10"])
    assert code == 0
    assert "Alerts: 0" in capsys.readouterr().out


def test_cli_writes_json_and_md_reports(tmp_path):
    json_path = str(tmp_path / "out.json")
    md_path = str(tmp_path / "out.md")
    code = main([os.path.join(DATA, "traffic.json"), "--db", str(tmp_path / "ids.db"),
                 "--json", json_path, "--md", md_path])
    assert code == 1
    assert os.path.exists(json_path) and os.path.exists(md_path)
