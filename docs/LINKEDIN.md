# LinkedIn — Network Intrusion Detection Lab

## Professional project description

Built a network intrusion detection lab in Python and SQLite that
analyses synthetic flow records and raises alerts for the attack
patterns a NIDS looks for. It parses and normalises flow records,
computes per-IP statistics, and runs five detection rules: port
scan (distinct ports per source), SYN flood (half-open connections
to one port), DNS tunnelling (long / high-entropy query labels),
large outbound transfers (exfiltration), and connections to
known-bad IPs / ports. Each alert carries evidence and an incident
summary, and the system produces console, JSON and Markdown reports
with counts by severity, top source IPs, top alert types and top
talkers.

The lab datasets are deterministic: the mixed dataset is 242 flows
(120 normal + 122 attack) and raises 7 alerts — Critical 4, High 3
— while the normal-only dataset (120 flows) raises 0 alerts. 84
pytest tests pass. Everything is synthetic — no live traffic was
captured and no real network was analysed — and the project
documents its limits honestly, including that the thresholds are lab
values and the known-bad list is a short hard-coded list, not a
threat-intelligence feed.

## Suggested LinkedIn project entry

- **Project name:** Network Intrusion Detection Lab
- **Associated with:** Self-directed (career transition into cybersecurity)
- **Date:** December 2026
- **Project URL:** https://github.com/Akhil-DSec/network-intrusion-detection-lab
- **Description:** Python and SQLite NIDS lab that analyses synthetic
  flow records with five detection rules — port scan, SYN flood, DNS
  tunnelling, exfiltration and known-bad IP/port — and produces
  severity-ranked alerts with evidence and incident summaries. 242
  mixed flows, 7 alerts (Critical 4, High 3); normal-only dataset
  raises 0 alerts. 84 pytest tests passing. Built to practise the
  network-detection workflow: flows, statistics, rules, alerts,
  triage, report.
- **Skills to attach:** Python, SQLite, Network Security, Intrusion
  Detection, DNS Security, Incident Response, pytest, Git

## GitHub repository description

Network Intrusion Detection Lab — synthetic flow records, five
detection rules, severity-ranked alerts with evidence, console /
JSON / Markdown reports. Python, SQLite, pytest.

Suggested topics: `python`, `sqlite`, `intrusion-detection`,
`network-security`, `dns-tunnelling`, `cybersecurity`, `pytest`,
`synthetic-data`

## Technical skills demonstrated

| Skill | Evidence |
|---|---|
| Python | `ids.py`, `src/*.py` — CLI, loader, detection, stats, reports |
| SQLite | `src/database.py` — flows and alerts tables |
| Network intrusion detection | Five rules in `src/detection.py`, documented thresholds |
| DNS security | Shannon entropy and label-length analysis in `src/models.py` |
| Incident response | Per-alert incident summaries in `src/models.py` |
| Testing | `tests/` — 84 pytest tests, 84 passed |
| Git / GitHub | Repo above; see `docs/OWNERSHIP.md` |

## Suggested professional project announcement

> I built a Network Intrusion Detection Lab in Python and SQLite to
> practise the network-detection workflow a SOC analyst runs.
>
> It takes flow records — source and destination, ports, bytes, TCP
> flags, DNS queries — and runs five detection rules over them:
> port scans, SYN floods, DNS tunnelling, large outbound transfers,
> and connections to known-bad IPs or ports. Each hit becomes an
> alert with evidence and an incident summary.
>
> The mixed dataset is 242 synthetic flows and raises 7 alerts —
> 4 Critical, 3 High — including a 60-flow SYN flood, 25 suspicious
> DNS queries, and a 120 MB outbound transfer. The normal-only
> dataset (120 flows) raises 0 alerts, which is the control that
> the rules are not just firing on everything. 84 pytest tests pass.
>
> Everything is synthetic — no live traffic was captured — and the
> project documents what it does not do, including that the
> thresholds are lab values and the known-bad list is not a live
> feed. That honesty is part of the point: a portfolio project
> should be small, tested and honestly limited.
>
> Repository: https://github.com/Akhil-DSec/network-intrusion-detection-lab
>
> This is the fifth and last project in my five-project cybersecurity
> portfolio: AI threat detection, cloud misconfiguration scanning,
> SIEM log analysis, vulnerability remediation tracking, and now
> network intrusion detection.

Shorter version:

> New portfolio project: a Python NIDS lab that analyses synthetic
> flow records with five detection rules — port scan, SYN flood, DNS
> tunnelling, exfiltration, known-bad IP/port. 242 flows, 7 alerts
> (4 Critical, 3 High), 0 alerts on normal traffic, 84 tests
> passing. Repo: https://github.com/Akhil-DSec/network-intrusion-detection-lab

## Pre-posting checklist

- [ ] Repo is public and the README renders correctly
- [ ] `docs/RESUME.md` and `docs/INTERVIEW_PREP.md` are in the repo
- [ ] You have run the detector yourself and can explain the 7 alerts
- [ ] You can explain, without notes, why the SYN-flood rule groups
      by destination port
- [ ] Do not claim any real network, real capture, or real attack in
      the post
