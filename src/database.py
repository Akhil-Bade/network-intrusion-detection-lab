"""SQLite storage for flows and alerts.

``save_flows`` / ``save_alerts`` replace their tables first, so
re-running the detector on the same file never duplicates rows.
"""

import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    packets INTEGER NOT NULL,
    duration_s REAL NOT NULL,
    flags TEXT NOT NULL,
    dns_query TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence TEXT NOT NULL,
    flow_count INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    summary TEXT NOT NULL
);
"""


def connect(path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    return conn


def save_flows(conn, flows):
    conn.execute("DELETE FROM flows")
    conn.executemany(
        "INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        [
            (
                f.timestamp, f.src_ip, f.dst_ip, f.src_port, f.dst_port,
                f.protocol, f.bytes, f.packets, f.duration_s, f.flags,
                f.dns_query,
            )
            for f in flows
        ],
    )
    conn.commit()


def save_alerts(conn, alerts):
    conn.execute("DELETE FROM alerts")
    conn.executemany(
        "INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        [
            (
                a.alert_id, a.rule, a.severity, a.src_ip, a.dst_ip,
                a.title, a.evidence, a.flow_count, a.first_seen,
                a.last_seen, a.summary,
            )
            for a in alerts
        ],
    )
    conn.commit()


def count_flows(conn):
    return conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]


def count_alerts(conn):
    return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]


def get_alert(conn, alert_id):
    row = conn.execute(
        "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)
    ).fetchone()
    return row
