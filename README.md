# Network Intrusion Detection Lab

A Python system that analyses **synthetic network traffic** (flow /
packet-summary records in JSON or CSV, clearly labelled synthetic)
and raises alerts for the attack patterns a network intrusion
detection system (NIDS) looks for: port scans, SYN floods,
DNS tunnelling, large outbound data transfers (exfiltration), and
connections to known-bad IPs / ports.

No live traffic is ever captured. No real PCAP is used, no real
network is touched, and no real credentials appear anywhere. The
dataset is invented for this lab, so it is safe to run, demo, and
hand to a recruiter.

## Why I built this

I am transitioning into cybersecurity. In my December 2026 job
search, network intrusion detection kept coming up — how a SOC
analyst spots a scan, a flood, or data leaving the network — and I
wanted hands-on practice with the workflow, not just the theory.

So I built a small NIDS myself, the way tools like Snort, Suricata
and Zeek work at a basic level: take flow records, normalise them,
compute per-IP statistics, run detection rules over them, and turn
the hits into a prioritised alert list with evidence and an incident
summary for each alert. I used AI as a tutor / pair-programmer to
help me write and debug the code, and I ran it, tested it, and can
walk through every file live. I am still a beginner, and this
project is how I am learning the workflow: capture (synthetic) →
parse → normalise → detect → alert → triage → report.

I do not claim any prior security job, degree, or experience I do
not have. This project is the evidence of what I *can* do now.

## What it does

- Loads synthetic flow records from JSON or CSV — 242 flows in the
  mixed dataset (120 normal + 122 attack), each with timestamp,
  source / destination IP and port, protocol, bytes, packets,
  duration, TCP flags and an optional DNS query
- Parses and normalises every record into a `Flow` object, validating
  IPs, ports, protocols and flags; bad records are skipped and
  counted, never allowed to crash the load
- Computes per-IP / per-flow statistics: flows, bytes, distinct
  destination IPs and ports, and SYN-only counts per source
- Runs five detection rules with documented thresholds
  (`src/detection.py`):
  - **Port scan** — one source contacting ≥ 20 distinct ports on
    one destination → High (10–19 → Medium)
  - **SYN flood** — ≥ 50 SYN-only flows to one destination port →
    Critical (20–49 → High, 10–19 → Medium)
  - **DNS tunnelling** — ≥ 20 suspicious DNS queries from one
    source → Critical (5–19 → High, 3–4 → Medium); a query is
    suspicious when its first label is ≥ 40 characters or its
    Shannon entropy is ≥ 4.0 bits per character
  - **Exfiltration** — one flow ≥ 100 MB → Critical (≥ 50 MB →
    High, ≥ 10 MB → Medium)
  - **Known-bad IP / port** — destination IP on the lab list →
    Critical; destination port on the lab list → High
- Produces an alert list sorted Critical first, each alert with
  evidence and a short incident summary (what happened, the source
  and destination, and the recommended first step)
- Stores flows and alerts in SQLite and produces console, JSON and
  Markdown reports — counts by severity, top source IPs, top alert
  types, and top talkers by bytes
- Exits with code `0` when there are no Critical / High alerts,
  `1` when there are, and `2` for a missing file or bad input — so
  it can be used in a script or CI step

## The synthetic datasets (verified run, 7 December 2026)

| Dataset | Flows | Alerts | Critical | High | Medium | Low | Exit |
|---|---|---|---|---|---|---|---|
| `data/traffic.json` (mixed) | 242 | 7 | 4 | 3 | 0 | 0 | 1 |
| `data/traffic.csv` (mixed) | 242 | 7 | 4 | 3 | 0 | 0 | 1 |
| `data/normal.json` | 120 | 0 | 0 | 0 | 0 | 0 | 0 |
| `data/attack.json` | 122 | 7 | 4 | 3 | 0 | 0 | 1 |

The 7 alerts in the mixed dataset:

| ID | Severity | Rule | Source → Destination |
|---|---|---|---|
| ALT-001 | Critical | dns_tunnelling | 10.0.0.15 → 8.8.8.8 (25 suspicious queries, longest label 58 chars) |
| ALT-002 | Critical | exfiltration | 10.0.0.12 → 203.0.113.99 (120,000,000 bytes, 120 MB) |
| ALT-003 | Critical | known_bad_ip | 10.0.0.18 → 45.67.89.10 (3 flows) |
| ALT-004 | Critical | syn_flood | 198.51.100.23 → 10.0.1.10:80 (60 half-open connections) |
| ALT-005 | High | exfiltration | 10.0.0.12 → 203.0.113.99 (60,000,000 bytes, 60 MB) |
| ALT-006 | High | known_bad_port | 10.0.0.19 → 203.0.113.50:4444 (2 flows) |
| ALT-007 | High | port_scan | 203.0.113.77 → 10.0.1.10 (30 distinct ports) |

Top talker by bytes: **10.0.0.12 — 180,370,763 bytes in 14 flows**
(the two exfiltration flows plus 12 normal flows). Top source by
flow count: **198.51.100.23 — 60 flows** (the SYN flooder).

## Architecture

```
Synthetic flows (data/traffic.json / .csv)
      |
      v
  CLI (ids.py) — argparse, exit codes 0 / 1 / 2
      |
      v
  Loader (src/loader.py) — normalise JSON / CSV, skip bad records
      |
      v
  SQLite (src/database.py) — flows + alerts; reload replaces
      |
      v
  Detection (src/detection.py) — 5 rules, documented thresholds
      |
      v
  Model (src/models.py) — Flow / Alert, validation, DNS entropy
      |
      v
  Stats (src/stats.py) — per-IP stats, top talkers, summary dict
      |
      v
  Reports (src/report.py) — console / JSON / Markdown
```

See `docs/ARCHITECTURE.md` and `docs/architecture.png` for the full diagram.

## Quick start

```bash
git clone <your-repo-url>
cd network-intrusion-detection-lab

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python scripts/generate_sample_data.py
# Wrote data/normal.json (120 flows)
# Wrote data/attack.json (122 flows)
# Wrote data/traffic.json (242 flows)

python ids.py data/traffic.json --json reports/traffic.json --md reports/traffic.md
# Flows analysed: 242 (182,775,693 bytes total)
# Alerts: 7
# By severity: Critical 4, High 3, Medium 0, Low 0
```

Full steps: see `docs/INSTALLATION.md`.

## Example output

```
====================================================================
Network Intrusion Detection Report — synthetic lab traffic
====================================================================
Flows analysed: 242 (182,775,693 bytes total)
Alerts: 7
By severity: Critical 4, High 3, Medium 0, Low 0
By rule: dns_tunnelling 1, exfiltration 2, known_bad_ip 1,
known_bad_port 1, port_scan 1, syn_flood 1

Top talkers (by bytes sent):
  10.0.0.12: 180,370,763 bytes, 14 flows, 2 distinct ports
  10.0.0.16: 438,340 bytes, 12 flows, 1 distinct ports

Alerts:
  [ALT-004] Critical — syn_flood: SYN flood: 60 half-open
  connections to 10.0.1.10:80
      Source 198.51.100.23 -> 10.0.1.10 (60 flow(s))
      Evidence: 60 SYN-only flows from 198.51.100.23 to
      10.0.1.10:80 (no ACK, so the connections never completed)
```

JSON and Markdown reports:

```bash
python ids.py data/traffic.json --json reports/traffic.json --md reports/traffic.md
python ids.py data/normal.json    # 0 alerts, exit code 0
python ids.py data/attack.json    # 7 alerts, exit code 1
```

## Testing

```bash
python -m pytest -v
# 84 passed
```

84 pytest tests cover flow validation, DNS entropy, each detection
rule and its thresholds (including the boundaries between no alert /
Medium / High / Critical), severity ordering, JSON and CSV loading
(including bad records), SQLite save/load, per-IP statistics, report
generation and CLI exit codes. See `docs/TEST_CASES.md` and
`docs/TEST_RESULTS.md`.

## Files

| File | What it is |
|---|---|
| `ids.py` | CLI entry point |
| `src/models.py` | Flow / Alert models, validation, DNS entropy |
| `src/loader.py` | Load and normalise JSON / CSV flows |
| `src/detection.py` | The five detection rules and thresholds |
| `src/stats.py` | Per-IP statistics, top talkers, summary dict |
| `src/database.py` | SQLite storage for flows and alerts |
| `src/report.py` | Console / JSON / Markdown reports |
| `scripts/generate_sample_data.py` | Deterministic synthetic dataset generator |
| `scripts/make_diagrams.py` | Architecture diagram and charts |
| `data/traffic.json`, `data/traffic.csv` | Mixed synthetic dataset (242 flows) |
| `data/normal.json` | Normal-only dataset (120 flows, 0 alerts) |
| `data/attack.json` | Attack-only dataset (122 flows, 7 alerts) |
| `tests/` | 84 pytest tests |

## Limitations (honest)

- Synthetic data only — the flows were invented, so the alert
  counts are a self-consistency check, not an evaluation of a real
  NIDS.
- Thresholds are lab values I chose, not tuned on real traffic —
  a real network would need baselining first.
- The known-bad list is a short hard-coded lab list, not a live
  threat-intelligence feed.
- No packet payloads are inspected, no live capture, no PCAP
  parsing, no alerting, no dashboard — this is a batch analyser
  for flow summaries.
- No accuracy, precision, recall, or false-positive rate is claimed
  anywhere, because none was measured.

See `docs/LIMITATIONS.md` for the full list, `docs/RESUME.md` for the
resume version, `docs/LINKEDIN.md` for the LinkedIn version, and
`docs/INTERVIEW_PREP.md` for 25 interview questions and answers.
