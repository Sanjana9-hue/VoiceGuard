import sqlite3
import json
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_NAME = BASE_DIR / "voiceguard.db"


def get_connection():
    connection = sqlite3.connect(
        DATABASE_NAME,
        timeout=30
    )
    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA journal_mode=WAL")
    
    return connection


def create_table():
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS safety_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input_text TEXT NOT NULL,
                safe BOOLEAN NOT NULL,
                violations TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.commit()

    finally:
        connection.close()


def save_safety_log(input_text, safe, violations):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO safety_logs (input_text, safe, violations)
            VALUES (?, ?, ?)
        """, (
            input_text,
            safe,
            json.dumps(violations)
        ))

        connection.commit()

    finally:
        connection.close()