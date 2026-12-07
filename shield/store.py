"""SQLite storage: events, bans and an audit trail. Times are UTC epoch seconds. All SQL is parameterized."""
from __future__ import annotations

import sqlite3
import threading
from typing import List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    ip TEXT NOT NULL,
    method TEXT,
    path TEXT,
    category TEXT,
    rules TEXT,
    score INTEGER,
    action TEXT NOT NULL,
    evidence TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS bans (
    ip TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    source TEXT NOT NULL,
    banned_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    strikes INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_bans_expires ON bans(expires_at);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT
);
"""


class Store:
    def __init__(self, path: str = ":memory:"):
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.executescript(SCHEMA)
            self._db.commit()

    # ---- events
    def add_event(self, ts, ip, method, path, category, rules, score, action, evidence) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO events (ts, ip, method, path, category, rules, score, action, evidence) VALUES (?,?,?,?,?,?,?,?,?)",
                (ts, ip, method, (path or "")[:300], category, rules, score, action, (evidence or "")[:160]),
            )
            self._db.commit()
            return cur.lastrowid

    def recent_events(self, limit: int = 50) -> List[sqlite3.Row]:
        with self._lock:
            return self._db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def event_counts(self):
        with self._lock:
            rows = self._db.execute("SELECT action, COUNT(*) AS n FROM events GROUP BY action").fetchall()
            return {r["action"]: r["n"] for r in rows}

    def category_counts(self):
        with self._lock:
            rows = self._db.execute(
                "SELECT category, COUNT(*) AS n FROM events WHERE category != '' GROUP BY category ORDER BY n DESC"
            ).fetchall()
            return {r["category"]: r["n"] for r in rows}

    # ---- bans
    def get_ban(self, ip: str) -> Optional[sqlite3.Row]:
        with self._lock:
            return self._db.execute("SELECT * FROM bans WHERE ip = ?", (ip,)).fetchone()

    def active_bans(self, now: float) -> List[sqlite3.Row]:
        with self._lock:
            return self._db.execute(
                "SELECT * FROM bans WHERE expires_at > ? ORDER BY expires_at DESC", (now,)
            ).fetchall()

    def upsert_ban(self, ip, reason, source, banned_at, expires_at, strikes):
        with self._lock:
            self._db.execute(
                "INSERT INTO bans (ip, reason, source, banned_at, expires_at, strikes) VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, source=excluded.source, "
                "banned_at=excluded.banned_at, expires_at=excluded.expires_at, strikes=excluded.strikes",
                (ip, reason[:300], source, banned_at, expires_at, strikes),
            )
            self._db.commit()

    def end_ban(self, ip: str, now: float):
        with self._lock:
            self._db.execute("UPDATE bans SET expires_at = ? WHERE ip = ?", (now, ip))
            self._db.commit()

    # ---- audit trail
    def add_audit(self, ts, actor, action, detail=""):
        with self._lock:
            self._db.execute(
                "INSERT INTO audit (ts, actor, action, detail) VALUES (?,?,?,?)", (ts, actor, action, detail[:300])
            )
            self._db.commit()

    def recent_audit(self, limit: int = 30):
        with self._lock:
            return self._db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def close(self):
        with self._lock:
            self._db.close()
