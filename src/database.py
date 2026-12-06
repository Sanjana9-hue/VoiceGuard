import sqlite3
import json
import uuid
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

        if "event_id" not in columns:
            connection.execute("""
                ALTER TABLE safety_logs
                ADD COLUMN event_id TEXT
            """)

        # Generate event IDs for existing records.
        connection.execute("""
            UPDATE safety_logs
            SET event_id = lower(hex(randomblob(16)))
            WHERE event_id IS NULL
        """)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_safety_logs_event_id
            ON safety_logs(event_id)
        """)

        connection.commit()

    finally:
        connection.close()


def save_safety_log(input_text, safe, violations):
    connection = get_connection()

    try:
        event_id = str(uuid.uuid4())

        connection.execute("""
            INSERT INTO safety_logs
            (input_text, safe, violations, rule_version, event_id)
            VALUES (?, ?, ?, ?, ?)
        """, (
            input_text,
            safe,
            json.dumps(violations),
            RULE_VERSION,
            event_id
        ))

        connection.commit()

        return event_id

    finally:
        connection.close()