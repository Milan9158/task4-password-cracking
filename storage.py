"""
SQLite storage — logs every attack attempt and result.
"""
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent / "lab_results.db"


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS attempts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at  TEXT    NOT NULL,
            username    TEXT    NOT NULL,
            password    TEXT    NOT NULL,
            hash_type   TEXT    NOT NULL,
            success     INTEGER NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS attack_runs (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at      TEXT    NOT NULL,
            mode            TEXT    NOT NULL,
            hash_type       TEXT    NOT NULL,
            total_attempts  INTEGER NOT NULL,
            successes       INTEGER NOT NULL,
            elapsed_seconds REAL    NOT NULL,
            cracked_pass    TEXT,
            status          TEXT    NOT NULL
        )
    """)
    conn.commit()
    return conn


def log_attempt(username: str, password: str, hash_type: str, success: bool):
    with _connect() as conn:
        conn.execute(
            "INSERT INTO attempts(created_at, username, password, hash_type, success) VALUES (?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), username, password, hash_type, int(success))
        )
        conn.commit()


def save_run(mode: str, hash_type: str, attempts: int, successes: int,
             elapsed: float, cracked: str | None, status: str):
    with _connect() as conn:
        conn.execute(
            """INSERT INTO attack_runs
               (started_at, mode, hash_type, total_attempts, successes,
                elapsed_seconds, cracked_pass, status)
               VALUES (?,?,?,?,?,?,?,?)""",
            (datetime.now(timezone.utc).isoformat(), mode, hash_type,
             attempts, successes, elapsed, cracked, status)
        )
        conn.commit()


def get_stats():
    with _connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM attempts").fetchone()[0]
        success = conn.execute("SELECT COUNT(*) FROM attempts WHERE success=1").fetchone()[0]
        by_hash = conn.execute(
            "SELECT hash_type, COUNT(*), SUM(success) FROM attempts GROUP BY hash_type"
        ).fetchall()
        runs = conn.execute(
            "SELECT * FROM attack_runs ORDER BY id DESC LIMIT 20"
        ).fetchall()
    return {
        "total_attempts": total,
        "total_successes": success,
        "by_hash_type": [{"hash": r[0], "attempts": r[1], "successes": r[2]} for r in by_hash],
        "recent_runs": runs,
    }


def get_all_attempts():
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, created_at, username, password, hash_type, success FROM attempts ORDER BY id DESC LIMIT 500"
        ).fetchall()
    return rows


def get_all_runs():
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM attack_runs ORDER BY id DESC"
        ).fetchall()
    return rows
