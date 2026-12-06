
import sqlite3
import json
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_NAME = BASE_DIR / "voiceguard.db"

RULE_VERSION = "1.0.0"


def get_connection():
    connection = sqlite3.connect(
        DATABASE_NAME,
        timeout=30
    )
    connection.row_factory = sqlite3.Row
    return connection


def create_table():
    connection = get_connection()

    try:
        connection.execute("PRAGMA journal_mode=WAL")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS safety_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input_text TEXT NOT NULL,
                safe BOOLEAN NOT NULL,
                violations TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(safety_logs)"
            ).fetchall()
        }

        if "rule_version" not in columns:
            connection.execute("""
                ALTER TABLE safety_logs
                ADD COLUMN rule_version TEXT NOT NULL DEFAULT '1.0.0'
            """)

        connection.commit()

    finally:
        connection.close()


def save_safety_log(input_text, safe, violations):
    connection = get_connection()

    try:
        connection.execute("""
            INSERT INTO safety_logs
            (input_text, safe, violations, rule_version)
            VALUES (?, ?, ?, ?)
        """, (
            input_text,
            safe,
            json.dumps(violations),
            RULE_VERSION
        ))

        connection.commit()

    finally:
        connection.close()
