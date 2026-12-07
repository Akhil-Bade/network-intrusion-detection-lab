# Future enhancements

Things I would add next, in order, if I kept building this:

1. **Time-window analysis.** Count events per minute / per hour
   instead of over the whole file, so a slow scan and a burst are
   judged differently, and old activity ages out.
2. **Baselining.** Learn each host's normal byte volume, port
   profile and DNS rate from a week of normal traffic, then alert
   on deviation from that baseline instead of fixed thresholds —
   so a backup server moving 100 MB stops firing, and a quiet host
   moving 20 MB starts firing.
3. **Alert correlation.** Group alerts from the same source IP
   (for example the scanner that also sent SYN-only flows) into a
   single incident, with a combined severity, instead of separate
   alerts.
4. **Live threat-intelligence feed.** Replace the hard-coded
   known-bad list with a feed that updates (for example a blocklist
   file refreshed daily), and record which feed and version flagged
   each address.
5. **PCAP parsing.** Read a real PCAP file (from a lab capture I
   generate myself, never a real network) with a parser, and build
   flow summaries from packets instead of starting from summaries.
6. **Payload-aware DNS analysis.** Decode the labels instead of
   only measuring length and entropy, and check query frequency
   per domain, not just per source.
7. **Analyst triage workflow.** Add alert statuses (New /
   Investigating / False Positive / Confirmed) with notes in
   SQLite, and a way to suppress a known-benign source.
8. **More rules.** Brute-force login detection (many failed
   authentications), beaconing (regular callbacks at fixed
   intervals), and unusual-hour activity — the same rule pattern,
   new measurements.
9. **A small web dashboard.** A read-only view of the alert list,
   top talkers and severity counts, the way the Project 1 Streamlit
   dashboard shows alerts.
10. **SIEM export.** Forward alerts as structured events (JSON /
    syslog) so a SIEM can ingest them, with the field names a SOC
    would expect — source, destination, rule, severity, evidence.
