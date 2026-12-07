#!/usr/bin/env python3
"""Generate deterministic synthetic network traffic datasets.

All traffic is invented in this file — no live capture, no real
PCAP, no real network. Three scenarios, all from the same generator
with a fixed seed (42), so the counts are identical on every run:

- normal: 120 ordinary flows, no attack traffic -> 0 alerts.
- mixed:  normal (120) + all attack traffic (122) = 242 flows.
- attack: attack traffic only (122 flows).

Attack traffic (identical in mixed and attack):
- port scan:  203.0.113.77 scans 30 distinct ports on 10.0.1.10
- SYN flood:  198.51.100.23 sends 60 SYN-only flows to 10.0.1.10:80
- DNS tunnelling: 10.0.0.15 sends 25 long/high-entropy DNS queries
- exfiltration: 10.0.0.12 sends 120 MB and 60 MB flows to 203.0.113.99
- known-bad IP: 10.0.0.18 -> 45.67.89.10 (3 flows)
- known-bad port: 10.0.0.19 -> 203.0.113.50:4444 (2 flows)

Run from the project root:  python scripts/generate_sample_data.py
Writes data/traffic.json + data/traffic.csv (mixed),
data/normal.json and data/attack.json.
"""

import csv
import json
import os
import random
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")

BASE = datetime(2026, 12, 7, 9, 0, 0)
INTERNAL_HOSTS = [f"10.0.0.{i}" for i in range(10, 20)]
SERVERS = ["10.0.1.10", "10.0.1.20", "10.0.1.30"]
NORMAL_PORTS = [80, 443, 53, 22, 25]
NORMAL_DOMAINS = ["www.example.com", "mail.example.com", "api.example.com",
                  "intranet.example.com", "update.example.com"]
SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993,
              995, 1723, 3306, 3389, 5432, 5900, 8080, 8443, 8000, 8001,
              8002, 8003, 8004, 8005, 8006, 8007, 8008]


def _flow(ts, src, dst, sport, dport, proto, nbytes, packets, dur, flags, dns=""):
    return {
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S"),
        "src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport,
        "protocol": proto, "bytes": nbytes, "packets": packets,
        "duration_s": dur, "flags": flags, "dns_query": dns,
    }


def _normal_flows(rng):
    flows = []
    for i in range(120):
        ts = BASE + timedelta(seconds=i * 20)
        src = INTERNAL_HOSTS[i % len(INTERNAL_HOSTS)]
        if i % 5 == 0:  # DNS lookup, short ordinary query
            flows.append(_flow(ts, src, "8.8.8.8", 40000 + i, 53, "UDP",
                               rng.randint(80, 200), 2, 0.05, "",
                               NORMAL_DOMAINS[i % len(NORMAL_DOMAINS)]))
        else:
            dst = SERVERS[i % len(SERVERS)]
            port = NORMAL_PORTS[i % len(NORMAL_PORTS)]
            flows.append(_flow(ts, src, dst, 40000 + i, port, "TCP",
                               rng.randint(400, 60000),
                               rng.randint(2, 40),
                               round(rng.uniform(0.1, 5.0), 2), "SYN,ACK"))
    return flows


def _attack_flows(rng):
    flows = []
    ts = BASE + timedelta(minutes=45)
    # Port scan: 30 distinct ports, SYN only, tiny flows.
    for i, port in enumerate(SCAN_PORTS):
        flows.append(_flow(ts + timedelta(seconds=i), "203.0.113.77",
                           "10.0.1.10", 50000 + i, port, "TCP",
                           60, 1, 0.01, "SYN"))
    # SYN flood: 60 half-open flows to port 80.
    ts = BASE + timedelta(minutes=50)
    for i in range(60):
        flows.append(_flow(ts + timedelta(seconds=i), "198.51.100.23",
                           "10.0.1.10", 51000 + i, 80, "TCP",
                           60, 1, 0.0, "SYN"))
    # DNS tunnelling: 25 long, random-looking labels.
    ts = BASE + timedelta(minutes=55)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(25):
        label = "".join(rng.choice(alphabet) for _ in range(rng.randint(48, 60)))
        flows.append(_flow(ts + timedelta(seconds=i * 2), "10.0.0.15",
                           "8.8.8.8", 53000 + i, 53, "UDP",
                           rng.randint(200, 400), 2, 0.05, "",
                           f"{label}.tunnel.example.com"))
    # Exfiltration: one 120 MB flow (Critical) and one 60 MB flow (High).
    ts = BASE + timedelta(hours=1)
    flows.append(_flow(ts, "10.0.0.12", "203.0.113.99", 45000, 443, "TCP",
                       120_000_000, 80000, 300.0, "PSH,ACK"))
    flows.append(_flow(ts + timedelta(minutes=5), "10.0.0.12", "203.0.113.99",
                       45001, 443, "TCP", 60_000_000, 40000, 180.0, "PSH,ACK"))
    # Known-bad IP: 3 flows.
    ts = BASE + timedelta(hours=1, minutes=10)
    for i in range(3):
        flows.append(_flow(ts + timedelta(seconds=i * 10), "10.0.0.18",
                           "45.67.89.10", 46000 + i, 443, "TCP",
                           2000, 4, 1.0, "SYN,ACK"))
    # Known-bad port 4444: 2 flows to an otherwise ordinary IP.
    for i in range(2):
        flows.append(_flow(ts + timedelta(minutes=1, seconds=i * 10),
                           "10.0.0.19", "203.0.113.50", 47000 + i, 4444,
                           "TCP", 1500, 3, 0.5, "SYN,ACK"))
    return flows


def _write(name, flows):
    path = os.path.join(DATA, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(flows, handle, indent=2)
    print(f"Wrote {path} ({len(flows)} flows)")
    return path


def main():
    os.makedirs(DATA, exist_ok=True)
    rng = random.Random(42)
    normal = _normal_flows(rng)
    attack = _attack_flows(rng)
    mixed = normal + attack
    _write("normal.json", normal)
    _write("attack.json", attack)
    _write("traffic.json", mixed)
    csv_path = os.path.join(DATA, "traffic.csv")
    fields = ["timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
              "protocol", "bytes", "packets", "duration_s", "flags", "dns_query"]
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(mixed)
    print(f"Wrote {csv_path} ({len(mixed)} flows)")
    print(f"Summary: normal {len(normal)}, attack {len(attack)}, mixed {len(mixed)}")


if __name__ == "__main__":
    main()
