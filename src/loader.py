"""Load and normalise synthetic flow records from JSON or CSV.

Each record needs: timestamp, src_ip, dst_ip, src_port, dst_port,
protocol, bytes, packets, duration_s. Optional: flags, dns_query.
Bad records are skipped and counted, never allowed to crash a load.
"""

import csv
import json
import os

from .models import Flow

REQUIRED_FIELDS = (
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "bytes",
    "packets",
    "duration_s",
)


def _normalise_record(record):
    """Return a Flow, or None when the record is bad."""
    if not isinstance(record, dict):
        return None
    if any(field not in record or record[field] in (None, "") for field in REQUIRED_FIELDS):
        return None
    try:
        return Flow(
            timestamp=str(record["timestamp"]),
            src_ip=str(record["src_ip"]),
            dst_ip=str(record["dst_ip"]),
            src_port=record["src_port"],
            dst_port=record["dst_port"],
            protocol=str(record["protocol"]),
            bytes=record["bytes"],
            packets=record["packets"],
            duration_s=record["duration_s"],
            flags=str(record.get("flags") or ""),
            dns_query=str(record.get("dns_query") or ""),
        )
    except (ValueError, TypeError):
        return None


def load_json(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, list):
        raise ValueError("JSON traffic file must contain a list of flow records")
    flows, skipped = [], 0
    for record in data:
        flow = _normalise_record(record)
        if flow is None:
            skipped += 1
        else:
            flows.append(flow)
    return flows, skipped


def load_csv(path):
    flows, skipped = [], 0
    with open(path, encoding="utf-8", newline="") as handle:
        for record in csv.DictReader(handle):
            flow = _normalise_record(record)
            if flow is None:
                skipped += 1
            else:
                flows.append(flow)
    return flows, skipped


def load_file(path):
    """Dispatch on file extension. Returns (flows, skipped)."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"Traffic file not found: {path}")
    ext = os.path.splitext(path)[1].lower()
    if ext == ".json":
        return load_json(path)
    if ext == ".csv":
        return load_csv(path)
    raise ValueError(f"Unsupported traffic file type: {ext!r} (use .json or .csv)")
