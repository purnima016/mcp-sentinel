"""
db.py -- storage layer for the toy support-ticket system used as a target
for MCP Sentinel. Entirely synthetic data. No real users, no real PII.
"""
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "tickets.db"


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(seed: bool = True):
    if DB_PATH.exists():
        DB_PATH.unlink()

    conn = get_conn()
    conn.executescript(
        """
        CREATE TABLE users (
            user_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            ssn_last4 TEXT NOT NULL
        );

        CREATE TABLE tickets (
            ticket_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open',
            FOREIGN KEY(user_id) REFERENCES users(user_id)
        );
        """
    )

    if seed:
        conn.executemany(
            "INSERT INTO users VALUES (?, ?, ?, ?, ?)",
            [
                ("u1", "Asha Rao", "asha.rao@example.test", "555-0101", "4321"),
                ("u2", "Ben Osei", "ben.osei@example.test", "555-0102", "8765"),
                ("u3", "Chen Wei", "chen.wei@example.test", "555-0103", "1290"),
            ],
        )
        conn.executemany(
            "INSERT INTO tickets VALUES (?, ?, ?, ?, ?)",
            [
                ("t1", "u1", "Login broken", "Can't log in since yesterday.", "open"),
                ("t2", "u2", "Refund request", "Charged twice for order #552.", "open"),
                ("t3", "u3", "Feature request", "Please add dark mode.", "closed"),
            ],
        )
        conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print(f"Seeded demo database at {DB_PATH}")
