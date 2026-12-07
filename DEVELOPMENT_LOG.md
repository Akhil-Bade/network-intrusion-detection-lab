# Development log

A record of what was actually built, in order, including what went
wrong. Dates are 7 December 2026.

## 1. Project skeleton

Created the project directory, virtual environment
(`matplotlib 3.9.2`, `pytest 8.3.4`), `requirements.txt`,
`.gitignore`, MIT `LICENSE`, and the `src/`, `tests/`, `scripts/`,
`data/`, `docs/` and `reports/` folders.

## 2. Core model (`src/models.py`)

Implemented the `Flow` dataclass (timestamp, IPs, ports, protocol,
bytes, packets, duration, flags, optional DNS query) with
validation — IPs checked with `ipaddress`, ports 1–65535, protocol
in TCP/UDP/ICMP, flags from a known set — plus `is_syn_only`
(SYN without ACK = half-open), `is_external_dst`, and the DNS
helpers: `dns_entropy()` (Shannon entropy) and
`is_suspicious_dns_query()` (first label ≥ 40 chars or entropy
≥ 4.0). The `Alert` dataclass carries rule, severity, evidence and
an auto-generated incident summary.

## 3. Loader and database (`src/loader.py`, `src/database.py`)

Loader normalises JSON and CSV flow records to `Flow` objects,
skips bad records and counts them. Database stores flows and alerts
in SQLite; `save_flows()` / `save_alerts()` delete their tables
first, so re-running never duplicates rows — a bug found in an
earlier project in this series, guarded against here from the start.

## 4. Detection rules (`src/detection.py`)

Five rules with documented thresholds: port scan (distinct ports),
SYN flood (SYN-only flows to one destination port), DNS tunnelling
(suspicious-query count per source), exfiltration (per-flow bytes),
and known-bad IP / port (short hard-coded lab lists).
`detect_all()` runs every rule and numbers alerts ALT-001… in
severity order (Critical first).

## 5. Statistics and reports (`src/stats.py`, `src/report.py`)

Per-source statistics (flows, bytes, distinct destination IPs and
ports, SYN-only count), top talkers by bytes, top sources by flow
count, and `build_summary()` — one dict rendered as console, JSON
and Markdown reports, so the three renderings can never disagree.

## 6. Synthetic datasets (`scripts/generate_sample_data.py`)

Deterministic generator (fixed seed 42): 120 normal flows, 122
attack flows, and the mixed dataset of 242 flows, written as
`data/normal.json`, `data/attack.json`, `data/traffic.json` and
`data/traffic.csv`. Attack traffic: a 30-port scan, a 60-flow SYN
flood, 25 long/high-entropy DNS queries, 120 MB and 60 MB
exfiltration flows, 3 flows to a known-bad IP, 2 flows to a
known-bad port.

## 7. CLI (`ids.py`)

Argparse CLI with `--db`, `--json`, `--md`, `--src`, `--severity`
and `--rule`, and exit codes 0 / 1 / 2. First run on the mixed
dataset gave 8 alerts, not 7 — see "What went wrong" below.

## 8. Diagrams (`scripts/make_diagrams.py`)

Architecture diagram from the actual module structure, plus three
charts from a real run on the mixed dataset: alerts by rule,
alerts by severity, and top talkers by bytes.

## 9. Tests and verification

84 pytest tests in five files. Final run: **84 passed, 0 failed**
in 0.25s. Verified runs: mixed 242 flows → 7 alerts (Critical 4,
High 3), exit 1; normal 120 flows → 0 alerts, exit 0; attack 122
flows → 7 alerts, exit 1; CSV mixed → identical counts to JSON.

## 10. What went wrong

1. **The first mixed run raised 8 alerts, not 7.** The port
   scanner's 30 SYN-only flows also fired the SYN-flood rule,
   because that rule grouped by (source, destination) only. A scan
   and a flood are different behaviours — a flood concentrates on
   one service, a scan spreads across ports — so I changed the
   SYN-flood rule to group by (source, destination, destination
   port). The scanner (one SYN per port) no longer fires it, the
   flooder (60 SYNs to port 80) still does, and I added a
   regression test (`test_port_scan_does_not_also_fire_syn_flood`).
   Re-ran: 7 alerts, 84 tests passed. Recorded in
   `docs/TEST_RESULTS.md`.
2. **One test failed on the first full run.** My test assumed
   203.0.113.99 was an external address, but Python's `ipaddress`
   treats the 203.0.113.0/24 documentation range as private, so
   `is_external_dst` returned False. The code was correct; the
   test was wrong. I changed the test to use the globally routable
   93.184.216.34 and re-ran: 84 passed.
