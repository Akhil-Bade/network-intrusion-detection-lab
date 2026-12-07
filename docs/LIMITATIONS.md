# Limitations

Honest limits of this project. Saying these out loud in an interview
is part of the work — hiding them would be worse.

1. **Synthetic data only.** Every flow was invented by
   `scripts/generate_sample_data.py`. The results prove the loader,
   detector and reports work as designed on that file. They do not
   prove the detector would catch attacks on a real network, and
   the counts are a self-consistency check, not an independent
   evaluation.
2. **Thresholds are lab values, not tuned ones.** Port scan ≥ 20,
   SYN flood ≥ 50, DNS tunnelling ≥ 20 suspicious queries,
   exfiltration ≥ 100 MB — I chose these so the attack traffic in
   the dataset fires and the normal traffic does not. A real
   network would need baselining first: a backup server legitimately
   moves 100 MB, and a vulnerability scanner legitimately contacts
   many ports.
3. **The known-bad list is hard-coded and tiny.** Three IPs and
   four ports, written into `src/models.py`. It is not a live
   threat-intelligence feed, it is never updated, and it will miss
   anything not on it.
4. **No packet payloads are inspected.** The detector works on flow
   summaries (IPs, ports, byte counts, DNS query names). It cannot
   see what was actually in a packet, so it cannot detect payload
   attacks, and the DNS rule can only judge a query by its length
   and entropy, not by what the query actually exfiltrated.
5. **No live capture, no PCAP parsing.** The detector only reads a
   local JSON or CSV file. There is no packet capture, no raw
   socket, no Zeek / Suricata integration, and no real-time
   alerting — a batch analyser, not a live NIDS.
6. **No time-window analysis.** Rules count over the whole file,
   not per minute or per hour. A slow scan spread over a week would
   still fire, and a burst that stops would not age out. There is
   also no correlation across rules — the same source firing two
   rules produces two separate alerts, not one incident.
7. **No false-positive measurement.** There is no labelled dataset,
   so no precision, recall, or false-positive rate was measured,
   and none is claimed anywhere in this project.
8. **Alerts are not triaged or closed.** There is no analyst
   workflow — no acknowledgement, no false-positive marking, no
   suppression — so the same attack re-run produces the same alerts
   again.
9. **Single-user and local.** Flows and alerts live in a local
   SQLite file. There is no authentication, no audit log, and no way
   for two analysts to work the same alert queue.
10. **The "known-bad" and attacker addresses are invented.**
    The 203.0.113.x / 198.51.100.x addresses are documentation
    ranges used as made-up attacker IPs. No real host is accused of
    anything by this project.
