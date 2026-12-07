# Test cases

84 pytest tests, in five files. Run with `python -m pytest -v`
from the project root.

## tests/test_models.py (24 tests)

Flow validation: a valid flow parses; bad source / destination IP,
port 0, port 70000, unknown protocol (SCTP), unknown flag, negative
bytes and zero packets all raise `ValueError`. `is_syn_only` is
True for SYN-only, False for SYN,ACK and for ACK-only.
`is_external_dst` is True for a globally routable address and False
for an internal one. DNS entropy: `www` scores under 2.0, a random
32-character label scores ≥ 4.0, an empty label scores 0.0. A long
label (50 chars) and a high-entropy label are both suspicious; an
ordinary `www.example.com` query and a flow with no DNS query are
not. Alert: the auto-generated summary mentions the title and the
source IP; an unknown severity raises `ValueError`; `to_dict()`
round-trips rule and severity.

## tests/test_detection.py (28 tests)

Port scan: 30 ports → High, 15 ports → Medium, 9 ports → no alert,
25 flows to the same 5 ports → no alert (distinct ports, not
flows). SYN flood: 60 → Critical, 25 → High, 12 → Medium, 9 → no
alert; completed handshakes never count; a 30-port scan does not
also fire the SYN-flood rule. DNS tunnelling: 25 suspicious queries
→ Critical, 6 → High, 3 → Medium, 2 → no alert; 25 ordinary DNS
queries → no alert. Exfiltration: 120 MB → Critical, 60 MB →
High, 20 MB → Medium, 50,000 bytes → no alert. Known-bad: bad IP →
Critical, bad port 4444 → High, a flow matching both raises only
the IP alert, normal HTTPS to an internal host → no alert.
`detect_all` sorts Critical first and numbers alerts ALT-001,
ALT-002… in order. Dataset tests: normal 120 flows → 0 alerts;
mixed 242 flows → 7 alerts (Critical 4, High 3) with the exact
rule list; attack 122 flows → 7 alerts.

## tests/test_loader.py (11 tests)

Loading the mixed JSON and CSV datasets gives 242 flows, 0
skipped, and the counts match; normal gives 120, attack gives 122.
Missing file raises `FileNotFoundError`; an unsupported extension
raises `ValueError`. Bad records are skipped and counted: missing
required field, bad IP, bad port, and a bad CSV row. A JSON file
that is not a list raises `ValueError`.

## tests/test_stats_report.py (14 tests)

Summary totals: 242 flows, 7 alerts, severity Critical 4 / High 3 /
Medium 0 / Low 0; total bytes above 180,000,000; by rule,
exfiltration 2, port scan 1, syn_flood 1. Top talker is 10.0.0.12
(≥ 180,000,000 bytes); top source by flows is 198.51.100.23
(60 flows). Per-source stats count SYN-only flows correctly. An
empty traffic list gives an empty summary. Console report contains
"Flows analysed: 242", "Critical 4, High 3", ALT-001 and
10.0.0.12; with no alerts it says "No alerts". Markdown report
contains the severity and rule tables and the top-talkers section.
`write_reports` creates both files with the right content.
Database: saving 242 flows and 7 alerts and counting them back;
re-saving does not duplicate; `get_alert` returns ALT-001 with
severity Critical and None for an unknown ID.

## tests/test_cli.py (7 tests)

CLI exit codes: mixed → 1, normal → 0, missing file → 2.
`--severity Critical` reports 4 alerts; `--rule port_scan`
reports 1 alert; `--src 10.0.0.10` (a normal host) reports 0
alerts and exits 0; `--json` / `--md` create both report files.
