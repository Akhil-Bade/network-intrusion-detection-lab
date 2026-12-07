# Test results

All results below are real, from running the commands on this machine. Nothing here is estimated or copied from another project.

## Environment

- Python 3.12.3
- pytest 8.3.4, matplotlib 3.9.2
- Command: `python -m pytest -v` from the project root
- Date run: 7 December 2026

## Test run

```
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.3.4, pluggy-1.7.0 -- /home/hatch/workspace/network-intrusion-detection-lab/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/hatch/workspace/network-intrusion-detection-lab
collecting ... collected 84 items

tests/test_cli.py::test_cli_mixed_exit_code_1 PASSED                     [  1%]
tests/test_cli.py::test_cli_normal_exit_code_0 PASSED                    [  2%]
tests/test_cli.py::test_cli_missing_file_exit_code_2 PASSED              [  3%]
tests/test_cli.py::test_cli_severity_filter_critical PASSED              [  4%]
tests/test_cli.py::test_cli_rule_filter_port_scan PASSED                 [  5%]
tests/test_cli.py::test_cli_src_filter_normal_host_has_no_alerts PASSED  [  7%]
tests/test_cli.py::test_cli_writes_json_and_md_reports PASSED            [  8%]
tests/test_detection.py::test_port_scan_30_ports_is_high PASSED          [  9%]
tests/test_detection.py::test_port_scan_15_ports_is_medium PASSED        [ 10%]
tests/test_detection.py::test_port_scan_9_ports_is_no_alert PASSED       [ 11%]
tests/test_detection.py::test_port_scan_counts_distinct_ports_not_flows PASSED [ 13%]
tests/test_detection.py::test_syn_flood_60_is_critical PASSED            [ 14%]
tests/test_detection.py::test_syn_flood_25_is_high PASSED                [ 15%]
tests/test_detection.py::test_syn_flood_12_is_medium PASSED              [ 16%]
tests/test_detection.py::test_syn_flood_9_is_no_alert PASSED             [ 17%]
tests/test_detection.py::test_completed_handshakes_are_not_syn_flood PASSED [ 19%]
tests/test_detection.py::test_port_scan_does_not_also_fire_syn_flood PASSED [ 20%]
tests/test_detection.py::test_dns_tunnelling_25_is_critical PASSED       [ 21%]
tests/test_detection.py::test_dns_tunnelling_6_is_high PASSED            [ 22%]
tests/test_detection.py::test_dns_tunnelling_3_is_medium PASSED          [ 23%]
tests/test_detection.py::test_dns_tunnelling_2_is_no_alert PASSED        [ 25%]
tests/test_detection.py::test_normal_dns_queries_are_not_tunnelling PASSED [ 26%]
tests/test_detection.py::test_exfiltration_120mb_is_critical PASSED      [ 27%]
tests/test_detection.py::test_exfiltration_60mb_is_high PASSED           [ 28%]
tests/test_detection.py::test_exfiltration_20mb_is_medium PASSED         [ 29%]
tests/test_detection.py::test_exfiltration_small_flow_is_no_alert PASSED [ 30%]
tests/test_detection.py::test_known_bad_ip_is_critical PASSED            [ 32%]
tests/test_detection.py::test_known_bad_port_is_high PASSED              [ 33%]
tests/test_detection.py::test_known_bad_ip_and_port_raises_only_ip_alert PASSED [ 34%]
tests/test_detection.py::test_normal_https_is_no_known_bad_alert PASSED  [ 35%]
tests/test_detection.py::test_detect_all_sorted_critical_first PASSED    [ 36%]
tests/test_detection.py::test_detect_all_numbers_alerts_sequentially PASSED [ 38%]
tests/test_detection.py::test_normal_dataset_has_no_alerts PASSED        [ 39%]
tests/test_detection.py::test_mixed_dataset_alert_counts PASSED          [ 40%]
tests/test_detection.py::test_attack_dataset_alert_counts PASSED         [ 41%]
tests/test_loader.py::test_load_json_counts PASSED                       [ 42%]
tests/test_loader.py::test_load_csv_counts_match_json PASSED             [ 44%]
tests/test_loader.py::test_load_normal_json_counts PASSED                [ 45%]
tests/test_loader.py::test_load_attack_json_counts PASSED                [ 46%]
tests/test_loader.py::test_load_file_missing_raises PASSED               [ 47%]
tests/test_loader.py::test_load_file_unsupported_extension_raises PASSED [ 48%]
tests/test_loader.py::test_record_missing_required_field_is_skipped PASSED [ 50%]
tests/test_loader.py::test_record_with_bad_ip_is_skipped PASSED          [ 51%]
tests/test_loader.py::test_record_with_bad_port_is_skipped PASSED        [ 52%]
tests/test_loader.py::test_json_file_must_contain_a_list PASSED          [ 53%]
tests/test_loader.py::test_csv_bad_record_is_skipped PASSED              [ 54%]
tests/test_models.py::test_valid_flow_parses PASSED                      [ 55%]
tests/test_models.py::test_flow_rejects_bad_src_ip PASSED                [ 57%]
tests/test_models.py::test_flow_rejects_bad_dst_ip PASSED                [ 58%]
tests/test_models.py::test_flow_rejects_port_zero PASSED                 [ 59%]
tests/test_models.py::test_flow_rejects_port_too_large PASSED            [ 60%]
tests/test_models.py::test_flow_rejects_unknown_protocol PASSED          [ 61%]
tests/test_models.py::test_flow_rejects_unknown_flag PASSED              [ 63%]
tests/test_models.py::test_flow_rejects_negative_bytes PASSED            [ 64%]
tests/test_models.py::test_flow_rejects_zero_packets PASSED              [ 65%]
tests/test_models.py::test_syn_only_true_without_ack PASSED              [ 66%]
tests/test_models.py::test_syn_only_false_with_ack PASSED                [ 67%]
tests/test_models.py::test_syn_only_false_no_syn PASSED                  [ 69%]
tests/test_models.py::test_external_dst PASSED                           [ 70%]
tests/test_models.py::test_internal_dst_is_not_external PASSED           [ 71%]
tests/test_models.py::test_dns_entropy_low_for_ordinary_word PASSED      [ 72%]
tests/test_models.py::test_dns_entropy_high_for_random_label PASSED      [ 73%]
tests/test_models.py::test_dns_entropy_empty_is_zero PASSED              [ 75%]
tests/test_models.py::test_suspicious_dns_long_label PASSED              [ 76%]
tests/test_models.py::test_suspicious_dns_high_entropy_label PASSED      [ 77%]
tests/test_models.py::test_normal_dns_query_not_suspicious PASSED        [ 78%]
tests/test_models.py::test_no_dns_query_not_suspicious PASSED            [ 79%]
tests/test_models.py::test_alert_defaults_summary_mentions_title PASSED  [ 80%]
tests/test_models.py::test_alert_rejects_unknown_severity PASSED         [ 82%]
tests/test_models.py::test_alert_to_dict_round_trip PASSED               [ 83%]
tests/test_stats_report.py::test_summary_totals PASSED                   [ 84%]
tests/test_stats_report.py::test_summary_total_bytes PASSED              [ 85%]
tests/test_stats_report.py::test_summary_by_rule PASSED                  [ 86%]
tests/test_stats_report.py::test_top_talker_is_exfil_source PASSED       [ 88%]
tests/test_stats_report.py::test_top_source_by_flows_is_syn_flooder PASSED [ 89%]
tests/test_stats_report.py::test_per_source_stats_counts_syn_only PASSED [ 90%]
tests/test_stats_report.py::test_summary_empty_traffic PASSED            [ 91%]
tests/test_stats_report.py::test_console_report_contains_counts PASSED   [ 92%]
tests/test_stats_report.py::test_console_report_no_alerts PASSED         [ 94%]
tests/test_stats_report.py::test_markdown_report_has_tables PASSED       [ 95%]
tests/test_stats_report.py::test_write_reports_creates_files PASSED      [ 96%]
tests/test_stats_report.py::test_database_save_and_count PASSED          [ 97%]
tests/test_stats_report.py::test_database_reload_does_not_duplicate PASSED [ 98%]
tests/test_stats_report.py::test_database_get_alert PASSED               [100%]

============================== 84 passed in 0.27s ==============================
```

**Result: 84 passed, 0 failed.**

## Real analysis results (from the actual CLI, not from the tests)

Commands:

```bash
python scripts/generate_sample_data.py
python ids.py data/traffic.json --json reports/traffic.json --md reports/traffic.md
python ids.py data/normal.json
python ids.py data/attack.json
python ids.py data/traffic.csv
```

Output (mixed dataset):

```
Flows analysed: 242 (182,775,693 bytes total)
Alerts: 7
By severity: Critical 4, High 3, Medium 0, Low 0
By rule: dns_tunnelling 1, exfiltration 2, known_bad_ip 1,
known_bad_port 1, port_scan 1, syn_flood 1
```

| Sample | Flows | Total bytes | Alerts | Critical | High | Medium | Low | Exit code |
|---|---|---|---|---|---|---|---|---|
| traffic.json (mixed) | 242 | 182,775,693 | 7 | 4 | 3 | 0 | 0 | 1 |
| traffic.csv (mixed) | 242 | 182,775,693 | 7 | 4 | 3 | 0 | 0 | 1 |
| normal.json | 120 | 2,753,526 | 0 | 0 | 0 | 0 | 0 | 0 |
| attack.json | 122 | 180,022,167 | 7 | 4 | 3 | 0 | 0 | 1 |

The JSON and CSV mixed datasets give identical counts. A missing
file exits with code 2 (tested).

The 7 alerts in the mixed dataset:

| ID | Severity | Rule | Source -> Destination | Evidence |
|---|---|---|---|---|
| ALT-001 | Critical | dns_tunnelling | 10.0.0.15 -> 8.8.8.8 | 25 suspicious queries, longest first label 58 chars |
| ALT-002 | Critical | exfiltration | 10.0.0.12 -> 203.0.113.99 | Single flow, 120,000,000 bytes (120 MB) |
| ALT-003 | Critical | known_bad_ip | 10.0.0.18 -> 45.67.89.10 | 3 flows to an address on the lab list |
| ALT-004 | Critical | syn_flood | 198.51.100.23 -> 10.0.1.10:80 | 60 SYN-only flows, no ACK |
| ALT-005 | High | exfiltration | 10.0.0.12 -> 203.0.113.99 | Single flow, 60,000,000 bytes (60 MB) |
| ALT-006 | High | known_bad_port | 10.0.0.19 -> 203.0.113.50:4444 | 2 flows to port 4444 |
| ALT-007 | High | port_scan | 203.0.113.77 -> 10.0.1.10 | 30 distinct destination ports |

Top talkers by bytes (mixed): 10.0.0.12: 180,370,763 bytes, 14
flows; 10.0.0.16: 438,340 bytes, 12 flows; 10.0.0.19: 387,855
bytes, 14 flows; 10.0.0.17: 371,710 bytes, 12 flows; 10.0.0.13:
347,007 bytes, 12 flows. Top sources by flow count: 198.51.100.23:
60 flows; 10.0.0.15: 37 flows; 203.0.113.77: 30 flows; 10.0.0.18:
15 flows; 10.0.0.12: 14 flows.

## Failures found during testing

1. **The first mixed run raised 8 alerts, not 7.** The port
   scanner's 30 SYN-only flows also fired the SYN-flood rule,
   because that rule grouped by (source, destination) only. The
   code was wrong, not the test: a scan and a flood are different
   behaviours. I changed the SYN-flood rule to group by (source,
   destination, destination port) and added a regression test
   (`test_port_scan_does_not_also_fire_syn_flood`). Re-ran: 7
   alerts, 84 tests passed.
2. **One test failed on the first full run** — my test assumed
   203.0.113.99 was an external address, but Python's `ipaddress`
   treats the 203.0.113.0/24 documentation range as private, so
   `is_external_dst` returned False. The code was correct; the
   test was wrong. I changed the test to use the globally routable
   93.184.216.34 and re-ran: 84 passed. This is recorded here
   rather than hidden, because it shows the tests are checking
   real behaviour, not the assumptions I started with.

## What was NOT verified — do not claim it

- **No live traffic was captured and no real network was
  analysed.** The flows are invented. The counts are a
  self-consistency check of the loader, detector and reports, not
  an evaluation of a real NIDS.
- **No accuracy, precision, recall, or false-positive rate was
  measured**, and none is claimed anywhere in this project.
- **No performance, latency, or throughput measurement was made.**
- **No GitHub push was tested in this VM run**; the repo is pushed
  separately afterwards — see the repo commit history, not this
  document, for that.
