# Technical documentation

## Detection rules and thresholds

All thresholds live in `src/detection.py` and are pinned by tests.
They are lab values I chose for this synthetic dataset — see
`docs/LIMITATIONS.md` — not values tuned on real traffic.

### Port scan

One source contacting many distinct destination ports on one
destination. Distinct ports are counted, not flows: 25 flows to
the same 5 ports is not a scan.

| Distinct ports | Severity |
|---|---|
| ≥ 20 | High |
| 10–19 | Medium |
| < 10 | No alert |

Example: 203.0.113.77 contacted 30 distinct ports on 10.0.1.10
(ports 21, 22, 23, 25, 53, 80, …) → High, ALT-007.

### SYN flood / half-open connections

SYN-only flows (SYN set, ACK not set) from one source to one
destination *port*. Grouping by port matters: a flood concentrates
on one service, while a scan spreads one SYN across many ports.

| SYN-only flows to one port | Severity |
|---|---|
| ≥ 50 | Critical |
| 20–49 | High |
| 10–19 | Medium |
| < 10 | No alert |

Example: 198.51.100.23 sent 60 SYN-only flows to 10.0.1.10:80 →
Critical, ALT-004. Completed handshakes (SYN,ACK) never count.

### DNS tunnelling

A DNS query is suspicious when its first label is ≥ 40 characters
or its Shannon entropy is ≥ 4.0 bits per character. Ordinary labels
such as `www` score ~1.0–2.5; the random-looking labels in the
attack traffic score ~4.5–5.0. Alerts are per source IP, counting
suspicious queries.

| Suspicious queries from one source | Severity |
|---|---|
| ≥ 20 | Critical |
| 5–19 | High |
| 3–4 | Medium |
| < 3 | No alert |

Example: 10.0.0.15 sent 25 suspicious queries (longest first label
58 chars) → Critical, ALT-001.

### Exfiltration / large outbound transfer

One flow carrying an unusually large transfer. One alert per
oversized flow.

| Flow size | Severity |
|---|---|
| ≥ 100,000,000 bytes (100 MB) | Critical |
| ≥ 50,000,000 bytes (50 MB) | High |
| ≥ 10,000,000 bytes (10 MB) | Medium |
| < 10 MB | No alert |

Example: 10.0.0.12 → 203.0.113.99, 120,000,000 bytes → Critical,
ALT-002; a second 60,000,000-byte flow from the same host → High,
ALT-005. Normal flows in this lab are under 60,000 bytes.

### Known-bad IP / port

| Match | Severity |
|---|---|
| Destination IP on the lab list (45.67.89.10, 185.220.101.47, 91.121.99.88) | Critical |
| Destination port on the lab list (4444, 1337, 6667, 31337) | High |

A flow matching both raises only the IP alert, not two alerts.
Examples: 10.0.0.18 → 45.67.89.10 → Critical, ALT-003;
10.0.0.19 → 203.0.113.50:4444 → High, ALT-006. The list is a
short hard-coded lab list, not a live threat-intelligence feed.

## Alert ordering

`detect_all()` sorts alerts by severity (Critical first), then
rule name, then source IP, and numbers them ALT-001… in that order.
So ALT-001 is always the first Critical alert alphabetically by
rule (dns_tunnelling), not the first attack chronologically.

## Input format

Flows are loaded from JSON (a list of records) or CSV (a header
row). Each record needs: `timestamp`, `src_ip`, `dst_ip`,
`src_port`, `dst_port`, `protocol`, `bytes`, `packets`,
`duration_s`. Optional: `flags` (comma-separated, for example
`SYN,ACK`), `dns_query` (empty when the flow is not DNS).

Validation: IPs must parse with `ipaddress`, ports must be
1–65535, protocol must be TCP / UDP / ICMP, flags must come from
SYN, ACK, FIN, RST, PSH, URG, `bytes` ≥ 0, `packets` ≥ 1,
`duration_s` ≥ 0. Records that fail any check are skipped and
counted — the CLI prints how many were skipped.

## CLI

```
python ids.py <traffic_file> [options]

  --db PATH        SQLite database path (default: data/ids.db)
  --json PATH      Write a JSON report to PATH
  --md PATH        Write a Markdown report to PATH
  --src IP         Only report flows/alerts for this source IP
  --severity SEV   Only report alerts of this severity
  --rule RULE      Only report alerts of this rule
```

Exit codes: 0 = no Critical/High alerts, 1 = Critical/High alerts
exist, 2 = missing file or bad input.

## Per-IP statistics

`per_source_stats()` in `src/stats.py` computes, per source IP:
flow count, total bytes, distinct destination IPs, distinct
destination ports, and SYN-only flow count. `top_talkers()` ranks
sources by bytes, `top_sources_by_flows()` by flow count.
`build_summary()` combines the counts by severity and rule, the
top alert sources, the top talkers, and the full alert list into
one dict that all three report renderings use.

## The synthetic datasets

`scripts/generate_sample_data.py` (fixed seed 42) writes three
scenarios. Normal traffic: 10 internal hosts (10.0.0.10–19) talking
to 3 internal servers (10.0.1.10/20/30) on ports 80, 443, 53, 22,
25, plus short DNS queries to 8.8.8.8 — 120 flows, 2,753,526 bytes.
Attack traffic (122 flows): the 30-port scan, the 60-flow SYN
flood, 25 DNS tunnelling queries, the 120 MB and 60 MB exfiltration
flows, 3 flows to a known-bad IP and 2 to a known-bad port. Mixed
(`data/traffic.json` / `.csv`): normal + attack = 242 flows,
182,775,693 bytes. All IPs in the 203.0.113.x / 198.51.100.x ranges
are documentation ranges used as invented attacker addresses; the
internal addresses are RFC1918.

## Reports

`build_summary()` in `src/stats.py` produces one dict with: total
flows and bytes, skipped-record count, total alerts, counts by
severity and by rule, top 5 alert sources, top 5 talkers by bytes,
top 5 sources by flow count, and the full alert list (each with
evidence and incident summary). `src/report.py` renders that dict
as a console report, a JSON file and a Markdown file.
