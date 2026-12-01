"""SQLite connection management, schema initialization, and demo reset."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Optional

from config import DATABASE_PATH, DEFAULT_SIGNATURES


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Open a SQLite connection with row factory and foreign keys enabled."""
    conn = sqlite3.connect(db_path or DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Optional[str] = None) -> None:
    """Initialize SQLite tables and seed default attack signatures if empty."""
    conn = get_connection(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS signatures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                pattern TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'Medium',
                enabled INTEGER NOT NULL DEFAULT 1,
                is_default INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input_sequence TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                is_threat INTEGER NOT NULL,
                threat_count INTEGER NOT NULL DEFAULT 0,
                detected_patterns_json TEXT NOT NULL DEFAULT '[]',
                state_trace_json TEXT NOT NULL DEFAULT '[]',
                processing_time_ms REAL NOT NULL,
                source TEXT NOT NULL DEFAULT 'manual',
                scenario_name TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                signature_id INTEGER,
                attack_name TEXT NOT NULL,
                pattern TEXT NOT NULL,
                matched_sequence TEXT NOT NULL,
                start_pos INTEGER NOT NULL,
                end_pos INTEGER NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Unreviewed',
                created_at TEXT NOT NULL,
                reviewed_at TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
                FOREIGN KEY (signature_id) REFERENCES signatures(id) ON DELETE SET NULL
            );
            """
        )

        count = conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0]
        if count == 0:
            seed_default_signatures(conn)
        conn.commit()
    finally:
        conn.close()


def seed_default_signatures(conn: sqlite3.Connection) -> None:
    """Insert the initial educational attack signatures."""
    now = utc_now_iso()
    for sig in DEFAULT_SIGNATURES:
        conn.execute(
            """
            INSERT INTO signatures (name, pattern, description, severity, enabled, is_default, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                sig["name"],
                sig["pattern"],
                sig["description"],
                sig["severity"],
                1 if sig["enabled"] else 0,
                now,
                now,
            ),
        )


def reset_demo_data(db_path: Optional[str] = None) -> None:
    """Clear scan history and alerts and restore default attack signatures."""
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM alerts;")
        conn.execute("DELETE FROM scans;")
        conn.execute("DELETE FROM signatures;")
        conn.execute(
            "DELETE FROM sqlite_sequence WHERE name IN ('alerts', 'scans', 'signatures');"
        )
        seed_default_signatures(conn)
        conn.commit()
    finally:
        conn.close()
