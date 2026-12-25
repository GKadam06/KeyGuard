
import sqlite3
import hashlib
import time

from datetime import datetime
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE = BASE_DIR / "keyguard.db"

ALERT_COOLDOWN = 1800  # 30 minutes


def initialize_event_database():

    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alert_throttle (
            fingerprint TEXT PRIMARY KEY,
            last_logged REAL NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def log_event(event_type, severity, description):
    """Store a normal security event."""

    initialize_event_database()

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO security_events
        (timestamp, event_type, severity, description)
        VALUES (?, ?, ?, ?)
    """, (
        timestamp,
        event_type,
        severity,
        description
    ))

    connection.commit()
    connection.close()


def log_event_throttled(event_type, severity, description):
    """Prevent repeated identical alerts within the cooldown."""

    initialize_event_database()

    fingerprint_text = (
        f"{event_type}|{severity}|{description}"
    )

    fingerprint = hashlib.sha256(
        fingerprint_text.encode("utf-8")
    ).hexdigest()

    current_time = time.time()

    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT last_logged
        FROM alert_throttle
        WHERE fingerprint = ?
    """, (fingerprint,))

    previous = cursor.fetchone()

    if previous is not None:

        elapsed = current_time - previous[0]

        if elapsed < ALERT_COOLDOWN:
            connection.close()
            return False

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    cursor.execute("""
        INSERT INTO security_events
        (timestamp, event_type, severity, description)
        VALUES (?, ?, ?, ?)
    """, (
        timestamp,
        event_type,
        severity,
        description
    ))

    cursor.execute("""
        INSERT OR REPLACE INTO alert_throttle
        (fingerprint, last_logged)
        VALUES (?, ?)
    """, (
        fingerprint,
        current_time
    ))

    connection.commit()
    connection.close()

    return True


def get_recent_events(limit=50):
    """Retrieve the latest security events."""

    initialize_event_database()

    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT *
        FROM security_events
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))

    events = [
        dict(row)
        for row in cursor.fetchall()
    ]

    connection.close()

    return events
