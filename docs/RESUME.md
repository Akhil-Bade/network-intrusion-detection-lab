# Resume — Network Intrusion Detection Lab

> **Scope label — read this first:** this is a **simulated laboratory
> project, built with synthetic data only**. It did not capture live
> traffic, it did not analyse a real network, and no real attack was
> detected. Every number below comes from the verified lab run
> documented in `docs/TEST_RESULTS.md` (7 December 2026). No
> accuracy, precision, recall, percentage improvement, or business
> impact is claimed, because none was measured.

## Project summary

Built a network intrusion detection lab in Python and SQLite that
analyses synthetic flow records, runs five detection rules (port
scan, SYN flood, DNS tunnelling, exfiltration, known-bad IP/port),
and produces a severity-ranked alert list with evidence and an
incident summary per alert — the NIDS workflow in miniature:
flows → normalise → statistics → detect → alert → triage → report,
validated on deterministic synthetic datasets (242 mixed flows, 120
normal, 122 attack-only), with 84 passing pytest tests.

## Resume bullets (7)

- Built a Python network intrusion detector (`ids.py`, `src/`) that
  ingests synthetic flow records from JSON and CSV (`src/loader.py`),
  normalises each record to a validated `Flow` object (IP, port,
  protocol and flag validation; bad records skipped and counted),
  and stores flows and alerts in SQLite (`src/database.py`); the
  verified lab run loaded **242 flows, 0 skipped**
  (`docs/TEST_RESULTS.md`).
- Implemented a port-scan rule (`src/detection.py`,
  `detect_port_scans`): counts distinct destination ports per
  source — ≥ 20 is High, 10–19 Medium — and on the synthetic mixed
  dataset flagged **203.0.113.77 contacting 30 distinct ports on
  10.0.1.10** (ALT-007, High).
- Implemented a SYN-flood rule (`detect_syn_floods`): counts
  SYN-only (half-open) flows to one destination port — ≥ 50 is
  Critical, 20–49 High — and on the synthetic dataset flagged
  **198.51.100.23 sending 60 SYN-only flows to 10.0.1.10:80**
  (ALT-004, Critical); grouping by destination port keeps a port
  scan from also firing as a flood (a bug found and fixed during
  testing, with a regression test).
- Implemented a DNS-tunnelling rule (`detect_dns_tunnelling`):
  a query is suspicious when its first label is ≥ 40 characters or
  its Shannon entropy is ≥ 4.0 bits/char, and ≥ 20 suspicious
  queries from one source is Critical — on the synthetic dataset
  flagged **10.0.0.15 sending 25 suspicious queries, longest label
  58 chars** (ALT-001, Critical).
- Implemented exfiltration and known-bad rules
  (`detect_exfiltration`, `detect_known_bad`): a single flow ≥ 100
  MB is Critical — flagged **10.0.0.12 sending 120 MB to
  203.0.113.99** (ALT-002) and a second 60 MB flow (ALT-005, High);
  a connection to a known-bad IP is Critical (**10.0.0.18 →
  45.67.89.10**, ALT-003) and to a known-bad port is High
  (**10.0.0.19 → 203.0.113.50:4444**, ALT-006).
- Built per-IP statistics and reporting (`src/stats.py`,
  `src/report.py`): the mixed dataset raised **7 alerts — Critical
  4, High 3, Medium 0, Low 0** — with top talker **10.0.0.12
  (180,370,763 bytes, 14 flows)** and top source by flow count
  **198.51.100.23 (60 flows)**, rendered as console, JSON and
  Markdown reports from a single summary dict; the normal-only
  dataset (120 flows) raised **0 alerts**, the control showing the
  rules do not fire on ordinary traffic.
- Wrote **84 pytest tests** (`tests/test_models.py`,
  `test_detection.py`, `test_loader.py`, `test_stats_report.py`,
  `test_cli.py`) covering flow validation, DNS entropy, each rule's
  thresholds and boundaries, severity ordering, bad-record handling,
  SQLite save/load, per-IP statistics, report generation and CLI
  exit codes — **84 passed** (7 December 2026).

## Technologies and tools

Python 3.12.3, SQLite, pytest 8.3.4, matplotlib 3.9.2, argparse, git.
No packet capture, no PCAP library, no cloud account, no credentials.

## Security concepts demonstrated

- **Network intrusion detection:** flow-based detection, the way
  Snort / Suricata / Zeek work at a basic level — measure a
  behaviour, compare it to a threshold, attach the evidence.
- **Reconnaissance:** port scanning — many distinct ports from one
  source — and why distinct ports, not flow count, is the signal.
- **Denial of service:** SYN flooding and half-open connections
  (SYN without ACK), and why a flood concentrates on one service
  while a scan spreads across ports.
- **DNS tunnelling / covert channels:** data encoded into DNS
  labels, detected by label length and Shannon entropy, plus a
  per-source query count.
- **Data exfiltration:** unusually large outbound transfers, and
  why a single-flow threshold and a top-talker ranking catch
  different cases.
- **Threat intelligence (lab scale):** a known-bad IP / port list,
  and why a hard-coded list is not a live feed.
- **Alert triage:** severity ordering, evidence, and a per-alert
  incident summary with a recommended first step.
- **Safe lab practice:** synthetic data only, invented addresses,
  no live capture, no real network touched.

## Architecture and implementation

```
Synthetic flows (data/traffic.json / .csv)
      |
      v
  CLI (ids.py) — argparse, exit codes 0 / 1 / 2
      |
      v
  Loader (src/loader.py) — normalise JSON / CSV
      |
      v
  SQLite (src/database.py) — flows + alerts
      |
      v
  Detection (src/detection.py) — 5 rules, thresholds
      |
      v
  Model (src/models.py) — Flow / Alert, entropy
      |
      v
  Stats (src/stats.py) — per-IP stats, top talkers
      |
      v
  Reports (src/report.py) — console / JSON / Markdown
```

Full diagram: `docs/architecture.png` and `docs/ARCHITECTURE.md`.

Key implementation choices, and why:

- **SYN flood groups by destination port:** a flood concentrates
  on one service, a scan spreads across ports — grouping by
  (source, destination, port) keeps the two rules distinct.
- **One summary dict, three renderings:** the console, JSON and
  Markdown reports all render from `build_summary()`, so they
  cannot disagree.
- **Reload replaces, never appends:** `save_flows()` /
  `save_alerts()` delete their tables first, guarding against the
  duplicate-rows bug found in an earlier project in this series.
- **Severity is a function of the evidence:** each rule maps its
  measured quantity to a severity at detection time, so the
  severity always matches the numbers in the evidence.
- **One alert per (source, destination) per rule** — except
  exfiltration, one alert per oversized flow, because two large
  transfers are two incidents to triage.

## Actual testing and validation performed

All results are from the verified run in `docs/TEST_RESULTS.md`
(7 December 2026) and the test files in `tests/`. Nothing below is
a production measurement.

| Step | Command | Verified result |
|---|---|---|
| Generate data | `python scripts/generate_sample_data.py` | normal 120, attack 122, mixed 242 flows |
| Run detector (mixed) | `python ids.py data/traffic.json` | 242 flows, 182,775,693 bytes; 7 alerts, Critical 4, High 3; exit code 1 |
| Run detector (normal) | `python ids.py data/normal.json` | 120 flows; 0 alerts; exit code 0 |
| Run detector (attack) | `python ids.py data/attack.json` | 122 flows; 7 alerts, Critical 4, High 3; exit code 1 |
| CSV run | `python ids.py data/traffic.csv` | Identical counts to JSON, exit code 1 |
| pytest | `python -m pytest -v` | **84 passed, 0 failed** |
| Missing file | `python ids.py data/no-such.json` | Exit code 2 |

### What was NOT verified — do not claim it

- **No live traffic was captured and no real network was
  analysed.** The flows are invented; the counts are a
  self-consistency check, not an evaluation of a real NIDS.
- **No precision, recall, F1, accuracy, or false-positive rate was
  measured.** There is no labelled real-world dataset, so none of
  those numbers exist.
- **No performance, latency, or throughput measurement was made.**
- **No real attack was detected.** Every alert is against invented
  traffic I generated myself.
- **No GitHub push was tested in the original VM run** (noted in
  `docs/TEST_RESULTS.md`); the repo is pushed separately afterwards.

## Technical challenges and solutions

| Challenge | What happened | Solution / outcome |
|---|---|---|
| Scan also fired as a flood | First mixed run raised 8 alerts: the scanner's 30 SYN-only flows also fired the SYN-flood rule. | Changed the SYN-flood rule to group by (source, destination, port); added a regression test. Re-ran: 7 alerts, 84 passed. |
| A test failed on the first full run | My test assumed 203.0.113.99 was external; Python treats that documentation range as private. | The code was correct; the test was wrong. Changed the test to use 93.184.216.34 and re-ran: 84 passed. |
| Threshold choice | Every threshold is a judgement call that could fire on normal traffic or miss attacks. | Chose values the attack traffic clears and normal traffic does not, verified by the 0-alert normal dataset, and documented them as lab values. |
| Entropy as a signal | A long or high-entropy DNS label is not automatically tunnelling. | The rule needs both a per-query test (length or entropy) and a per-source count (≥ 3) before it fires. |
| Keeping reports honest | Three report formats could disagree. | All three render from one summary dict built by `build_summary()`. |

## Evidence checklist (for a recruiter who asks "prove it")

| Evidence | Location |
|---|---|
| Source code | `ids.py`, `src/*.py`, `scripts/*.py` |
| Tests | `tests/` — 84 tests, 84 passed |
| Test report | `docs/TEST_RESULTS.md`, `docs/TEST_CASES.md` |
| Architecture diagram | `docs/architecture.png`, `docs/ARCHITECTURE.md` |
| Charts from real run | `docs/screenshots/alerts-by-type.png`, `docs/screenshots/alerts-by-severity.png`, `docs/screenshots/top-talkers.png` |
| Sample traffic | `data/traffic.json`, `data/traffic.csv` (242 flows), `data/normal.json`, `data/attack.json` |
| Sample reports | `reports/traffic.json`, `reports/traffic.md` |
| Configuration | `requirements.txt` (pinned versions), `.gitignore`, `LICENSE` (MIT) |
| Technical documentation | `docs/TECHNICAL.md`, `docs/INSTALLATION.md` |
| Limitations / future work | `docs/LIMITATIONS.md`, `docs/FUTURE.md` |
| Interview preparation | `docs/INTERVIEW_PREP.md` (25 Q&A) |
| Live demo | `python scripts/generate_sample_data.py && python ids.py data/traffic.json` |

## What NOT to say in an interview

- Do not say "the detector caught 7 attacks" without adding "in a
  synthetic dataset I invented" — no real network was analysed.
- Do not say "the detector has 100% accuracy" or quote any
  precision / recall number — none was measured.
- Do not say the thresholds are tuned or production values — they
  are lab values I chose for this dataset.
- Do not say the known-bad list is a threat-intelligence feed — it
  is three IPs and four ports I wrote into the code.
- If asked about a line you cannot explain, say so — "I used AI as a
  tutor and pair-programmer to draft that part, I tested it, and here
  is what I understand it does" — then explain what you do understand.
  See `docs/OWNERSHIP.md`.
