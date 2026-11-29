"""
Task 4 Lab — Import Previous Attack Results
Loads all existing John/Hydra/fail2ban results into the SQLite database
so they appear on the live dashboard alongside new localhost attacks.

Run once: python import_previous.py
"""
import sqlite3
from datetime import datetime, timezone
from storage import DB_PATH, _connect

# ── All previous attack results from your lab ────────────────────────────────
PREVIOUS_RUNS = [
    # (mode, hash_type, total_attempts, successes, elapsed_seconds, cracked_pass, status, tool, notes)
    {
        "mode":           "dictionary",
        "hash_type":      "md5",
        "tool":           "john",
        "total_attempts": 20,
        "successes":      1,
        "elapsed_seconds": 0.4,
        "cracked_pass":   "iloveyou",
        "status":         "cracked",
        "notes":          "John the Ripper -- wordlist top1000.txt -- Fig 4"
    },
    {
        "mode":           "dictionary",
        "hash_type":      "sha512",
        "tool":           "john",
        "total_attempts": 20,
        "successes":      1,
        "elapsed_seconds": 0.8,
        "cracked_pass":   "iloveyou",
        "status":         "cracked",
        "notes":          "John the Ripper -- $6$labsalt123$ -- Fig 5"
    },
    {
        "mode":           "dictionary",
        "hash_type":      "bcrypt",
        "tool":           "john",
        "total_attempts": 20,
        "successes":      1,
        "elapsed_seconds": 4.2,
        "cracked_pass":   "iloveyou",
        "status":         "cracked",
        "notes":          "John the Ripper -- $2b$12$ -- Fig 6 -- 31 h/s"
    },
    {
        "mode":           "brute_force",
        "hash_type":      "md5",
        "tool":           "john",
        "total_attempts": 67600,
        "successes":      1,
        "elapsed_seconds": 1.4,
        "cracked_pass":   "k7q2",
        "status":         "cracked",
        "notes":          "John mask ?l?d?l?d -- 48457 h/s -- Fig 8"
    },
    {
        "mode":           "dictionary",
        "hash_type":      "ssh_online",
        "tool":           "hydra",
        "total_attempts": 12,
        "successes":      1,
        "elapsed_seconds": 5.0,
        "cracked_pass":   "123456",
        "status":         "cracked",
        "notes":          "Hydra SSH -- labuser:123456 -- ssh://127.0.0.1 -- Fig 9"
    },
    {
        "mode":           "fail2ban_block",
        "hash_type":      "ssh_online",
        "tool":           "fail2ban",
        "total_attempts": 4,
        "successes":      0,
        "elapsed_seconds": 8.0,
        "cracked_pass":   None,
        "status":         "blocked",
        "notes":          "fail2ban banned 127.0.0.1 after 4 attempts -- bantime 300s -- Fig 12"
    },
]

PREVIOUS_ATTEMPTS = [
    # MD5 dict -- testing words until iloveyou
    *[{"username": "labuser", "password": pw, "hash_type": "md5", "success": False}
      for pw in ["123456", "password", "12345678", "qwerty", "abc123",
                 "monkey", "1234567", "letmein", "trustno1", "dragon",
                 "baseball", "iloveyou1", "master", "sunshine", "ashley",
                 "bailey", "passw0rd", "shadow", "123123"]],
    {"username": "labuser", "password": "iloveyou", "hash_type": "md5", "success": True},

    # SHA-512 dict
    *[{"username": "labuser", "password": pw, "hash_type": "sha512", "success": False}
      for pw in ["123456", "password", "12345678", "qwerty", "abc123",
                 "monkey", "1234567", "letmein", "trustno1", "dragon",
                 "baseball", "iloveyou1", "master", "sunshine", "ashley",
                 "bailey", "passw0rd", "shadow", "123123"]],
    {"username": "labuser", "password": "iloveyou", "hash_type": "sha512", "success": True},

    # bcrypt dict
    *[{"username": "labuser", "password": pw, "hash_type": "bcrypt", "success": False}
      for pw in ["123456", "password", "12345678", "qwerty", "abc123",
                 "monkey", "1234567", "letmein", "trustno1", "dragon",
                 "baseball", "iloveyou1", "master", "sunshine", "ashley",
                 "bailey", "passw0rd", "shadow", "123123"]],
    {"username": "labuser", "password": "iloveyou", "hash_type": "bcrypt", "success": True},

    # Hydra SSH
    *[{"username": "labuser", "password": pw, "hash_type": "ssh_online", "success": False}
      for pw in ["12345", "password", "iloveyou", "princess", "rockyou", "abc123"]],
    {"username": "labuser", "password": "123456", "hash_type": "ssh_online", "success": True},
]


def import_all():
    # Ensure DB and tables exist
    conn = _connect()
    conn.close()

    # Add tool and notes columns if they don't exist
    with sqlite3.connect(DB_PATH) as conn:
        try:
            conn.execute("ALTER TABLE attack_runs ADD COLUMN tool TEXT DEFAULT 'localhost'")
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE attack_runs ADD COLUMN notes TEXT DEFAULT ''")
        except Exception:
            pass
        conn.commit()

    ts = datetime.now(timezone.utc).isoformat()

    with sqlite3.connect(DB_PATH) as conn:
        # Check if already imported
        existing = conn.execute("SELECT COUNT(*) FROM attack_runs").fetchone()[0]
        if existing > 0:
            print(f"[INFO] Database already has {existing} runs. Skipping duplicate import.")
            print("[INFO] To reimport, delete lab_results.db and run again.")
            return

        # Import runs
        for run in PREVIOUS_RUNS:
            conn.execute(
                """INSERT INTO attack_runs
                   (started_at, mode, hash_type, total_attempts, successes,
                    elapsed_seconds, cracked_pass, status)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (ts, run["mode"], run["hash_type"], run["total_attempts"],
                 run["successes"], run["elapsed_seconds"], run["cracked_pass"], run["status"])
            )
            print(f"  [+] Imported: {run['mode']} / {run['hash_type']} → {run['status']} ({run['notes']})")

        # Import individual attempts
        for att in PREVIOUS_ATTEMPTS:
            conn.execute(
                "INSERT INTO attempts(created_at, username, password, hash_type, success) VALUES (?,?,?,?,?)",
                (ts, att["username"], att["password"], att["hash_type"], int(att["success"]))
            )

        conn.commit()

    print(f"\n[DONE] Imported {len(PREVIOUS_RUNS)} attack runs and {len(PREVIOUS_ATTEMPTS)} attempts.")
    print("[DONE] Refresh your dashboard at http://localhost:8501 to see all results.")


if __name__ == "__main__":
    import_all()
