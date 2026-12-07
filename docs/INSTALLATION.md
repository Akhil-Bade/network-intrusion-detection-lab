# Installation

## Requirements

- Python 3.12 (tested with 3.12.3)
- No system packages beyond Python and pip
- No cloud account, no network access, no credentials

## Steps

```bash
git clone <your-repo-url>
cd network-intrusion-detection-lab

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
```

`requirements.txt` pins matplotlib 3.9.2 (diagrams only) and pytest
8.3.4 (tests only). The detector itself uses only the Python
standard library plus those two.

## Verify the install

```bash
python scripts/generate_sample_data.py
# Wrote data/normal.json (120 flows)
# Wrote data/attack.json (122 flows)
# Wrote data/traffic.json (242 flows)

python ids.py data/traffic.json
# Flows analysed: 242 (182,775,693 bytes total)
# Alerts: 7
# By severity: Critical 4, High 3, Medium 0, Low 0

python ids.py data/normal.json
# Alerts: 0 (exit code 0)

python -m pytest -q
# 84 passed
```

## Common problems

- **`python: command not found`** — use `python3` instead, or install
  Python 3.12 from python.org.
- **`ModuleNotFoundError: matplotlib`** — you are not in the virtual
  environment. Run `source .venv/bin/activate` first, then
  `pip install -r requirements.txt`.
- **`Error: Traffic file not found`** — run the commands from the
  project root, not from inside `src/` or `scripts/`.
- **More alerts than the README says** — the README counts (7 alerts)
  are for the mixed dataset `data/traffic.json`. The normal dataset
  has 0 alerts and the attack dataset has 7 alerts on 122 flows.
  If you edited a threshold in `src/detection.py`, the counts will
  change — that is the detector working as designed.
