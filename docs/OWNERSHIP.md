# Ownership — how to make this project yours

This project was built with AI as a tutor / pair-programmer. For a
recruiter to trust that it is your work, you need to be able to prove
it live. Do these steps, in order.

## 1. Run it yourself

```bash
python scripts/generate_sample_data.py
python ids.py data/traffic.json --json reports/traffic.json --md reports/traffic.md
python ids.py data/normal.json
python ids.py data/attack.json
python -m pytest -v
```

You should be able to say, without notes, what each command does and
what the output means — especially why the mixed dataset raises 7
alerts, why the normal dataset raises 0, and why the exit code is 1
for the mixed dataset and 0 for the normal one.

## 2. Make 5 small changes yourself

Pick five, make them, and commit each one from your own machine with
your own git identity:

1. Change the port-scan threshold from 20 ports to 15 and update
   the test that pins it — then explain why you did or did not
   keep it.
2. Add a sixth rule, for example beaconing: a source contacting the
   same external IP at regular intervals. Add one test for it.
3. Add a `--dst` filter to the CLI, like the existing `--src`
   filter.
4. Add a chart of flows by protocol to `scripts/make_diagrams.py`.
5. Add an alert status (New / Investigating / False Positive /
   Confirmed) stored in the database and shown in the alert list.

Each change should be small enough to explain in one minute. The point
is not the size of the change — it is that the git history shows *you*
changing the code after it was built.

## 3. Learn the 30-second-per-file explanations

- `ids.py` — the CLI: load, detect, store, report; exit codes 0 / 1 / 2.
- `src/models.py` — Flow / Alert, validation, DNS entropy.
- `src/loader.py` — JSON / CSV loading, bad records skipped and counted.
- `src/detection.py` — the five detection rules and their thresholds.
- `src/stats.py` — per-IP statistics, top talkers, one summary dict.
- `src/database.py` — SQLite: flows and alerts; reload replaces,
  never duplicates.
- `src/report.py` — one summary dict, three renderings.
- `scripts/generate_sample_data.py` — deterministic synthetic
  datasets: normal 120, attack 122, mixed 242 flows.

## 4. Practise the walkthroughs

Use `docs/INTERVIEW_PREP.md`: the 2-minute explanation first, then
the 5-minute technical walkthrough, then the 10-minute architecture
explanation. Practise out loud, with the terminal open, so you can
run a command when the interviewer asks "show me".

## 5. Do not claim what is not true

- Do not say this monitored a real network, captured real traffic,
  or caught a real attack — all traffic is synthetic.
- Do not quote accuracy, precision, recall, or a false-positive
  rate — none was measured.
- Do not say the thresholds are tuned or production values — they
  are lab values I chose for this dataset.
- Do not say the known-bad list is a threat-intelligence feed —
  it is three IPs and four ports I wrote into the code.
- If asked about a line you cannot explain, say so — "I used AI as a
  tutor and pair-programmer to draft that part, I tested it, and here
  is what I understand it does" — then explain what you do understand.
