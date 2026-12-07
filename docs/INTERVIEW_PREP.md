# Interview preparation

## Resume bullet (2–3 lines)

> Built a network intrusion detection lab in Python and SQLite that
> analyses synthetic flow records, runs five detection rules (port
> scan, SYN flood, DNS tunnelling, exfiltration, known-bad IP/port),
> and produces a prioritised alert list with evidence and incident
> summaries. Includes 84 pytest tests, documentation, and a
> reproducible local setup.

## GitHub description (1–2 sentences)

> Network Intrusion Detection Lab — synthetic flow records, five
> detection rules, severity-ranked alerts with evidence, and
> console / JSON / Markdown reports. Built with Python, SQLite and
> pytest.

## 2-minute explanation

> "I am transitioning into cybersecurity, and I wanted hands-on
> practice with network intrusion detection — the work a SOC analyst
> does when something odd shows up on the network. So I built a
> small NIDS in Python. It takes flow records — source and
> destination, ports, bytes, TCP flags, DNS queries — and runs five
> detection rules over them: port scans, SYN floods, DNS tunnelling,
> large outbound transfers, and connections to known-bad IPs or
> ports. Each hit becomes an alert with evidence and a short incident
> summary. The traffic is synthetic — 242 flows in the mixed dataset,
> 120 normal and 122 attack — so nothing real was captured, and I
> have 84 tests and documentation so I can explain every part."

## 5-minute technical explanation

> "The pipeline is: synthetic flows file → loader → SQLite →
> detection → statistics → reports.
>
> First, I generate the dataset — a deterministic script with a
> fixed seed, so the counts are the same every run. 120 normal flows
> from 10 internal hosts to 3 internal servers, plus 122 attack
> flows: a 30-port scan, a 60-flow SYN flood, 25 DNS tunnelling
> queries, two large exfiltration flows of 120 and 60 MB, and a few
> flows to a known-bad IP and a known-bad port. The loader reads
> JSON or CSV, normalises each record to a Flow object, validates
> IPs, ports, protocols and flags, and skips bad records instead of
> crashing.
>
> The detection rules each measure one thing. Port scan counts
> distinct destination ports per source — 20 or more is High.
> SYN flood counts SYN-only flows to one destination port — 50 or
> more is Critical. DNS tunnelling counts suspicious queries per
> source, where suspicious means the first DNS label is 40
> characters or longer, or its Shannon entropy is 4.0 or higher —
> 20 or more is Critical. Exfiltration looks at single-flow size —
> 100 MB or more is Critical. Known-bad IP is Critical, known-bad
> port is High.
>
> Alerts are sorted Critical first and numbered ALT-001 onwards.
> The mixed dataset raises 7 alerts — 4 Critical, 3 High — and the
> normal dataset raises none, which is the control that the rules
> are not just firing on everything. The reports all come from one
> summary dict, so the console, JSON and Markdown versions can never
> disagree. The CLI exits 1 when Critical or High alerts exist, 0
> when there are none, and 2 for a missing file.
>
> I tested it with pytest — 84 tests — including every rule's
> thresholds, the boundaries between no alert, Medium, High and
> Critical, bad-record handling, and CLI exit codes. The limitations
> are honest: the data is synthetic, the thresholds are lab values
> I chose, and the known-bad list is three IPs and four ports I
> wrote into the code."

## 10-minute detailed architecture explanation

Use the 5-minute version above, then add, minute by minute:

1. **Minutes 0–2 — the problem.** A network produces far too many
   flows for a person to read. A NIDS answers: which flows look
   like an attack, how bad are they, and what should an analyst
   look at first.
2. **Minutes 2–4 — ingestion.** Walk through `src/loader.py`:
   `load_file` dispatches on extension, `load_json` / `load_csv`
   read records, `_normalise_record` validates each one and returns
   None for bad data. Show a bad record being skipped in a test.
3. **Minutes 4–6 — the model.** Walk through `src/models.py`:
   the `Flow` dataclass and its validation, `is_syn_only` (SYN
   without ACK), `dns_entropy()` and why random-looking labels
   score ~4.5–5.0 while `www` scores ~1.0–2.5.
4. **Minutes 6–8 — the rules.** Walk through `src/detection.py`:
   one function per rule, the thresholds, and the SYN-flood
   grouping fix — why grouping by (source, destination, port)
   keeps a scan from also firing as a flood. Show the regression
   test.
5. **Minutes 8–10 — statistics, reports and the demo.** Walk
   through `src/stats.py` (per-IP stats, top talkers) and
   `src/report.py` (one summary dict, three renderings) and run
   the CLI live: `python ids.py data/traffic.json`. Point at the
   7 alerts and at the top talker, 10.0.0.12 with 180 MB.

## Explain each file in 30 seconds

| File | Say this |
|---|---|
| `ids.py` | "The CLI. It loads a traffic file, runs detection, stores the results, prints the report, and exits 0, 1 or 2." |
| `src/models.py` | "The Flow and Alert models: validation, half-open detection, and DNS entropy." |
| `src/loader.py` | "Reads JSON or CSV flows and normalises them. Bad records are skipped and counted." |
| `src/detection.py` | "The five detection rules and their thresholds, plus detect_all which sorts and numbers the alerts." |
| `src/stats.py` | "Per-IP statistics, top talkers, and the one summary dict the reports render from." |
| `src/database.py` | "SQLite storage — flows and alerts. Reloading replaces the tables, never duplicates." |
| `src/report.py` | "One summary dict, rendered as console, JSON and Markdown." |
| `scripts/generate_sample_data.py` | "Makes the synthetic datasets — normal 120, attack 122, mixed 242 flows, same every run." |
| `scripts/make_diagrams.py` | "Generates the architecture diagram and the three charts from the real data." |
| `tests/` | "pytest tests — models, loader, detection, stats, reports, database and CLI." |

## 25 interview questions and answers

**1. What does this project do?**
It analyses synthetic network flow records and raises alerts for
five attack patterns — port scan, SYN flood, DNS tunnelling,
exfiltration and known-bad IP/port — with evidence and an incident
summary per alert, plus console, JSON and Markdown reports.

**2. Why did you build it?**
I was transitioning into cybersecurity and wanted hands-on practice
with network intrusion detection — the work a SOC analyst does when
something odd shows up on the network — instead of only reading
about Snort, Suricata and Zeek.

**3. What data did you use?**
Only synthetic data I invented myself — 242 flows in the mixed
dataset, 120 normal and 122 attack. No live traffic was captured,
no real PCAP was used, no real network was touched.

**4. How does port-scan detection work?**
It counts distinct destination ports contacted by one source on
one destination. 20 or more is High, 10–19 is Medium. It counts
distinct ports, not flows — 25 flows to the same 5 ports is not a
scan. Example: 203.0.113.77 contacted 30 ports on 10.0.1.10.

**5. What is a SYN flood, in plain English?**
An attacker sends many TCP connection requests (SYN) and never
completes the handshake (no ACK), so the server keeps half-open
connections waiting and eventually cannot accept real ones. My rule
counts SYN-only flows to one destination port: 50 or more is
Critical.

**6. Why does the SYN-flood rule group by destination port?**
Because a flood concentrates on one service and a scan spreads
across ports. My first version grouped by (source, destination)
only, so the port scanner's 30 SYN-only flows also fired as a
flood — 8 alerts instead of 7. Grouping by (source, destination,
port) fixed it, and a regression test pins the fix.

**7. How does DNS tunnelling detection work?**
It looks for DNS queries whose first label is long (≥ 40 chars) or
high-entropy (Shannon entropy ≥ 4.0 bits per character) — the shape
of data encoded into a subdomain. Then it counts suspicious queries
per source: 20 or more is Critical. Example: 10.0.0.15 sent 25
suspicious queries, longest label 58 chars.

**8. What is Shannon entropy, and why does it help here?**
It measures how unpredictable a string is. Ordinary words like
`www` score ~1.0–2.5 bits per character; random-looking base64-style
labels score ~4.5–5.0. An attacker encoding data into DNS labels
produces high-entropy labels, so entropy is a useful signal — but
only a signal, not proof, which is why the rule also needs a count.

**9. How does exfiltration detection work?**
One flow carrying an unusually large transfer: ≥ 100 MB is
Critical, ≥ 50 MB High, ≥ 10 MB Medium. Example: 10.0.0.12 sent
120 MB in one flow (Critical) and 60 MB in another (High). Normal
flows in this lab are under 60,000 bytes.

**10. What is a known-bad IP / port?**
An indicator list: three IPs and four ports (4444, 1337, 6667,
31337) written into the code. A connection to a listed IP is
Critical, to a listed port is High. It is a lab list, not a live
threat-intelligence feed — see `docs/LIMITATIONS.md`.

**11. How are alerts ordered?**
By severity (Critical first), then rule name, then source IP, and
numbered ALT-001… in that order. So ALT-001 is the first Critical
alert alphabetically by rule (dns_tunnelling), not the first attack
chronologically.

**12. What is in an alert, and why?**
Rule, severity, source and destination, a title, evidence (the
numbers the rule measured), a flow count, first/last seen, and an
incident summary — what happened, who was involved, and the
recommended first step. An alert without evidence is just a guess.

**13. What are the top talkers, and why do they matter?**
The sources ranked by total bytes sent. In the mixed dataset the
top talker is 10.0.0.12 with 180,370,763 bytes — the two
exfiltration flows plus normal traffic. It is a second way to spot
the same host the exfiltration rule flagged, and it catches hosts
that are heavy without tripping any single-flow threshold.

**14. What happens to a bad record in the input file?**
It is skipped and counted. Missing fields, a bad IP, an
out-of-range port, an unknown protocol or an unknown flag all cause
a skip, never a crash. The CLI prints how many records were skipped.

**15. What happens if you run the detector twice on the same file?**
Nothing duplicates. `save_flows()` and `save_alerts()` delete
their tables first, then insert. A regression test re-saves and
checks the counts stay 242 flows and 7 alerts.

**16. What do the CLI exit codes mean?**
0 = no Critical/High alerts, 1 = Critical/High alerts exist,
2 = missing file or bad input. So the detector can be used in a
script or CI step. Normal dataset exits 0, mixed and attack exit 1.

**17. Why does the normal dataset matter?**
It is the control. If the rules fired on ordinary traffic, they
would be useless — every alert would be a false positive. The
normal dataset (120 flows, 0 alerts) shows the thresholds sit
above ordinary behaviour in this lab.

**18. What failed during the build?**
Two things, both in `docs/TEST_RESULTS.md`. The SYN-flood rule
double-counted the port scanner (8 alerts instead of 7) until I
grouped by destination port. And a test failed because I assumed
203.0.113.99 was an external address — Python treats that
documentation range as private, so the test was wrong, not the
code.

**19. How did you test it?**
pytest, 84 tests: flow validation, DNS entropy, each rule's
thresholds and boundaries, severity ordering, JSON and CSV loading,
bad-record handling, SQLite save/load, per-IP statistics, report
generation, and CLI exit codes. 84 passed.

**20. What is the difference between a flow and a packet?**
A packet is one unit on the wire. A flow is a summary of many
packets between the same source and destination over a period —
totals like bytes, packet count and duration. This project works
on flow summaries, not packets, so it cannot inspect payloads.

**21. What would you do differently in production?**
Baseline first — learn each host's normal volume and port profile,
then alert on deviation instead of fixed thresholds. Add
time-window analysis, correlate alerts from the same source into
one incident, and use a real, updating threat-intelligence feed.
Those are in `docs/FUTURE.md`.

**22. Did AI help you build this?**
Yes — I used AI as a tutor and pair-programmer to draft and debug
code. I ran it, tested it, found the SYN-flood double-count myself
in the output, fixed it, and I can walk through it live.

**23. How is this different from Project 3, the SIEM lab?**
Project 3 detects attacks in log events (failed logins, and so
on) and triages them with playbooks. This project detects attacks
in network flow summaries. A SOC uses both: logs tell you what
happened on a host, flows tell you what moved on the network.

**24. What is a false positive, and could this project produce one?**
An alert for benign activity — for example, a vulnerability
scanner legitimately contacting many ports, or a backup moving
100 MB. Yes, easily: the thresholds are fixed lab values with no
baselining, so in a real network this detector would fire on
legitimate heavy traffic. That is a documented limitation, and no
false-positive rate was measured because there is no labelled
real dataset.

**25. What did you learn?**
How network detection actually works at the rule level — measure
one behaviour, compare it to a threshold, attach the evidence —
and that the hard part is not writing a rule, it is choosing a
threshold that fires on attacks and not on normal traffic. Also
practical Python, SQLite, testing, and that a portfolio project is
trusted when it is small, tested, documented, and honestly limited
— not when it claims to be production-ready.

## Technical challenges

- **The scan that was also a flood:** the first SYN-flood rule
  grouped by (source, destination) only, so the scanner's 30
  SYN-only flows fired both rules. Fixing it meant thinking about
  what actually distinguishes the two behaviours — concentration
  on one port versus spread across ports — not just tuning a number.
- **Threshold choice:** every threshold is a judgement call. I had
  to pick values that the attack traffic clears and the normal
  traffic does not, and document that they are lab values, not
  tuned ones.
- **Entropy as a signal:** a long label is not automatically
  tunnelling, and a high-entropy label is not automatically
  tunnelling either. The rule needs both a per-query test and a
  per-source count before it fires.
- **Keeping the three reports honest:** the console, JSON and
  Markdown reports all render from one summary dict, so they
  cannot disagree — but that only works if the summary is built
  once, which is why `build_summary()` is a single function.
- **Small data, big claims:** 242 invented flows cannot prove a
  NIDS works in production. I documented the limit in
  `docs/LIMITATIONS.md` and in every summary.

## What failed and how I addressed it

See `docs/TEST_RESULTS.md` for the verified run — the exact test
count, the CLI output, and the two failures (the SYN-flood
double-count, and the wrong test assumption about 203.0.113.99)
and their fixes. Do not invent a failure story in an interview;
quote that file.

## What I learned

- Python, SQLite, CSV/JSON parsing, and pytest in one working pipeline.
- The network-detection workflow: flows → normalise → statistics
  → rules → alerts → triage → report.
- That a portfolio project is trusted when it is small, tested,
  documented, and honestly limited — not when it claims to be
  production-ready.
