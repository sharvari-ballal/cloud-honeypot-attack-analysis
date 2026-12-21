# database.py
import sqlite3
import threading
from datetime import datetime
from config import DB_PATH

_local = threading.local()

def get_conn():
    if not hasattr(_local, "conn"):
        _local.conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10)
        _local.conn.row_factory = sqlite3.Row
    return _local.conn

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            service TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            src_port INTEGER,
            event_type TEXT NOT NULL,
            payload TEXT,
            raw_data TEXT
        );
        CREATE TABLE IF NOT EXISTS mitre_mapping (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            technique_id TEXT NOT NULL,
            technique_name TEXT,
            tactic TEXT,
            FOREIGN KEY(event_id) REFERENCES events(id)
        );
        CREATE TABLE IF NOT EXISTS attackers (
            ip TEXT PRIMARY KEY,
            first_seen TEXT,
            last_seen TEXT,
            event_count INTEGER DEFAULT 0
        );
    """)
    conn.commit()
    conn.close()

def insert_event(service, src_ip, src_port, event_type, payload="", raw_data=""):
    conn = get_conn()
    cur = conn.cursor()
    ts = datetime.utcnow().isoformat() + "Z"
    cur.execute(
        "INSERT INTO events (timestamp, service, src_ip, src_port, event_type, payload, raw_data) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (ts, service, src_ip, src_port, event_type, payload, raw_data)
    )
    event_id = cur.lastrowid
    cur.execute("""
        INSERT INTO attackers (ip, first_seen, last_seen, event_count)
        VALUES (?, ?, ?, 1)
        ON CONFLICT(ip) DO UPDATE SET
            last_seen = excluded.last_seen,
            event_count = event_count + 1
    """, (src_ip, ts, ts))
    conn.commit()
    return event_id