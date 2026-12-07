#!/usr/bin/env python3
"""Generate the architecture diagram and alert charts.

Both images are built from the real project, not hand-drawn:
- docs/architecture.png: boxes and arrows mirroring the actual modules
  (ids.py -> src/loader.py -> src/database.py -> src/detection.py
  -> src/stats.py -> src/report.py, with src/models.py underneath).
- docs/screenshots/alerts-by-type.png: alerts by rule from a real
  run on data/traffic.json (mixed dataset).
- docs/screenshots/alerts-by-severity.png: alerts by severity
  from the same run.
- docs/screenshots/top-talkers.png: top talkers by bytes from the
  same run.

Run from the project root:  python scripts/make_diagrams.py
"""

import os
import sys
from collections import Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.detection import detect_all  # noqa: E402
from src.loader import load_file  # noqa: E402
from src.stats import build_summary  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
SHOTS = os.path.join(DOCS, "screenshots")


def _box(ax, x, y, w, h, title, subtitle, color="#eaf2f8", edge="#2e86c1"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                facecolor=color, edgecolor=edge, linewidth=1.5))
    ax.text(x + w / 2, y + h * 0.62, title, ha="center", va="center",
            fontsize=10, fontweight="bold")
    ax.text(x + w / 2, y + h * 0.32, subtitle, ha="center", va="center", fontsize=8)


def _arrow(ax, x1, y1, x2, y2):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="->",
                                 mutation_scale=14, linewidth=1.5, color="#2c3e50"))


def make_architecture():
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6)
    ax.axis("off")
    ax.set_title("Network Intrusion Detection Lab — Architecture",
                 fontsize=13, fontweight="bold", pad=12)
    _box(ax, 0.3, 4.6, 2.6, 1.0, "Synthetic traffic", "data/traffic.json / .csv\nflow records, no live capture",
         color="#fef9e7", edge="#b7950b")
    _box(ax, 3.9, 4.6, 2.6, 1.0, "CLI entry point", "ids.py\nargparse, exit codes 0 / 1 / 2")
    _box(ax, 7.1, 4.6, 2.6, 1.0, "Loader", "src/loader.py\nnormalise JSON / CSV")
    _box(ax, 7.1, 2.9, 2.6, 1.0, "SQLite store", "src/database.py\nflows + alerts",
         color="#eafaf1", edge="#1e8449")
    _box(ax, 3.9, 2.9, 2.6, 1.0, "Detection rules", "src/detection.py\n5 rules, thresholds",
         color="#fdedec", edge="#922b21")
    _box(ax, 0.3, 2.9, 2.6, 1.0, "Flow / Alert model", "src/models.py\nvalidation, entropy",
         color="#f5eef8", edge="#6c3483")
    _box(ax, 0.3, 1.0, 2.6, 1.0, "Statistics", "src/stats.py\nper-IP stats, top talkers",
         color="#f4f6f7", edge="#5d6d7e")
    _box(ax, 3.9, 1.0, 2.6, 1.0, "Reports", "src/report.py\nconsole / JSON / Markdown",
         color="#f4f6f7", edge="#5d6d7e")
    _box(ax, 7.1, 1.0, 2.6, 1.0, "Alert list", "severity order,\nevidence + summary",
         color="#f4f6f7", edge="#5d6d7e")
    _box(ax, 3.9, 0.1, 2.6, 0.55, "Tests: pytest", "84 tests, 5 test files",
         color="#f5eef8", edge="#6c3483")
    _arrow(ax, 2.9, 5.1, 3.9, 5.1)
    _arrow(ax, 6.5, 5.1, 7.1, 5.1)
    _arrow(ax, 8.4, 4.6, 8.4, 3.9)
    _arrow(ax, 7.1, 3.4, 6.5, 3.4)
    _arrow(ax, 3.9, 3.4, 2.9, 3.4)
    _arrow(ax, 1.6, 2.9, 1.6, 2.0)
    _arrow(ax, 2.9, 1.5, 3.9, 1.5)
    _arrow(ax, 6.5, 1.5, 7.1, 1.5)
    ax.text(5, 5.85, "Synthetic data only — no live traffic is ever captured.",
            ha="center", fontsize=9, style="italic", color="#5d6d7e")
    plt.tight_layout()
    out = os.path.join(DOCS, "architecture.png")
    plt.savefig(out, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"Wrote {out}")


def make_charts():
    flows, _ = load_file(os.path.join(ROOT, "data", "traffic.json"))
    alerts = detect_all(flows)
    summary = build_summary(flows, alerts)

    by_rule = Counter(a.rule for a in alerts)
    rules = sorted(by_rule)
    values = [by_rule[r] for r in rules]
    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.bar(rules, values, color="#922b21", edgecolor="#2c3e50", linewidth=1)
    for bar, value in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.05,
                str(value), ha="center", va="bottom", fontsize=12, fontweight="bold")
    ax.set_title(f"Alerts by rule — mixed synthetic dataset\n({len(flows)} flows, {len(alerts)} alerts)",
                 fontsize=12, fontweight="bold")
    ax.set_ylabel("Number of alerts")
    ax.set_ylim(0, max(values) + 1)
    plt.xticks(rotation=20, ha="right")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.set_axisbelow(True)
    plt.tight_layout()
    out = os.path.join(SHOTS, "alerts-by-type.png")
    plt.savefig(out, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"Wrote {out} (rules: {dict(by_rule)})")

    sev_order = ["Critical", "High", "Medium", "Low"]
    counts = summary["by_severity"]
    values = [counts[s] for s in sev_order]
    colors = ["#c0392b", "#e67e22", "#f1c40f", "#5dade2"]
    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.bar(sev_order, values, color=colors, edgecolor="#2c3e50", linewidth=1)
    for bar, value in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.1,
                str(value), ha="center", va="bottom", fontsize=12, fontweight="bold")
    ax.set_title(f"Alerts by severity — mixed synthetic dataset\n({len(flows)} flows, {len(alerts)} alerts)",
                 fontsize=12, fontweight="bold")
    ax.set_ylabel("Number of alerts")
    ax.set_ylim(0, max(values) + 2)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.set_axisbelow(True)
    plt.tight_layout()
    out = os.path.join(SHOTS, "alerts-by-severity.png")
    plt.savefig(out, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"Wrote {out} (severity: {dict(zip(sev_order, values))})")

    talkers = summary["top_talkers"]
    labels = [t["src_ip"] for t in talkers]
    mb = [t["bytes"] / 1_000_000 for t in talkers]
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.barh(labels[::-1], mb[::-1], color="#2e86c1", edgecolor="#2c3e50", linewidth=1)
    for i, value in enumerate(mb[::-1]):
        ax.text(value + 1, i, f"{value:.1f} MB", va="center", fontsize=11, fontweight="bold")
    ax.set_title("Top talkers by bytes sent — mixed synthetic dataset",
                 fontsize=12, fontweight="bold")
    ax.set_xlabel("Megabytes sent")
    ax.set_xlim(0, max(mb) + 20)
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    ax.set_axisbelow(True)
    plt.tight_layout()
    out = os.path.join(SHOTS, "top-talkers.png")
    plt.savefig(out, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"Wrote {out} (top talker: {labels[0]}, {mb[0]:.1f} MB)")


if __name__ == "__main__":
    os.makedirs(SHOTS, exist_ok=True)
    make_architecture()
    make_charts()
