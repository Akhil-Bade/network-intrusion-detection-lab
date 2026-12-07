"""Tests for the loader (JSON / CSV, bad records)."""

import json
import os

import pytest

from src.loader import load_file

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def test_load_json_counts():
    flows, skipped = load_file(os.path.join(DATA, "traffic.json"))
    assert len(flows) == 242
    assert skipped == 0


def test_load_csv_counts_match_json():
    flows, skipped = load_file(os.path.join(DATA, "traffic.csv"))
    assert len(flows) == 242
    assert skipped == 0


def test_load_normal_json_counts():
    flows, skipped = load_file(os.path.join(DATA, "normal.json"))
    assert len(flows) == 120 and skipped == 0


def test_load_attack_json_counts():
    flows, skipped = load_file(os.path.join(DATA, "attack.json"))
    assert len(flows) == 122 and skipped == 0


def test_load_file_missing_raises():
    with pytest.raises(FileNotFoundError):
        load_file(os.path.join(DATA, "no-such.json"))


def test_load_file_unsupported_extension_raises(tmp_path):
    path = tmp_path / "traffic.txt"
    path.write_text("hello")
    with pytest.raises(ValueError):
        load_file(str(path))


def test_record_missing_required_field_is_skipped(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps([
        {"timestamp": "2026-12-07T09:00:00", "src_ip": "10.0.0.10",
         "dst_ip": "10.0.1.10", "src_port": 40001, "dst_port": 443,
         "protocol": "TCP", "bytes": 100, "packets": 1, "duration_s": 1.0},
        {"timestamp": "2026-12-07T09:00:00", "src_ip": "10.0.0.10"},
    ]))
    flows, skipped = load_file(str(path))
    assert len(flows) == 1 and skipped == 1


def test_record_with_bad_ip_is_skipped(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps([
        {"timestamp": "2026-12-07T09:00:00", "src_ip": "bad-ip",
         "dst_ip": "10.0.1.10", "src_port": 40001, "dst_port": 443,
         "protocol": "TCP", "bytes": 100, "packets": 1, "duration_s": 1.0},
    ]))
    flows, skipped = load_file(str(path))
    assert flows == [] and skipped == 1


def test_record_with_bad_port_is_skipped(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps([
        {"timestamp": "2026-12-07T09:00:00", "src_ip": "10.0.0.10",
         "dst_ip": "10.0.1.10", "src_port": 40001, "dst_port": 99999,
         "protocol": "TCP", "bytes": 100, "packets": 1, "duration_s": 1.0},
    ]))
    flows, skipped = load_file(str(path))
    assert flows == [] and skipped == 1


def test_json_file_must_contain_a_list(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"not": "a list"}))
    with pytest.raises(ValueError):
        load_file(str(path))


def test_csv_bad_record_is_skipped(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_text(
        "timestamp,src_ip,dst_ip,src_port,dst_port,protocol,bytes,packets,duration_s,flags,dns_query\n"
        "2026-12-07T09:00:00,10.0.0.10,10.0.1.10,40001,443,TCP,100,1,1.0,SYN,ACK,\n"
        "2026-12-07T09:00:00,not-an-ip,10.0.1.10,40001,443,TCP,100,1,1.0,SYN,ACK,\n"
    )
    flows, skipped = load_file(str(path))
    assert len(flows) == 1 and skipped == 1
