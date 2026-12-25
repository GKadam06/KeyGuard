
import os
import sqlite3
import hashlib

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
MONITOR_DIR = BASE_DIR / "monitored_files"
DATABASE = BASE_DIR / "keyguard.db"


def get_file_hash(file_path):
    """Calculate SHA-256 hash of a file."""

    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:
            for chunk in iter(lambda: file.read(4096), b""):
                sha256.update(chunk)

        return sha256.hexdigest()

    except (OSError, PermissionError):
        return None


def initialize_database():
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS file_baseline (
            file_path TEXT PRIMARY KEY,
            file_hash TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS file_tracking (
            file_path TEXT PRIMARY KEY
        )
    """)

    connection.commit()
    connection.close()


def get_current_files():
    files = {}

    MONITOR_DIR.mkdir(parents=True, exist_ok=True)

    for root, dirs, filenames in os.walk(MONITOR_DIR):
        for filename in filenames:
            full_path = Path(root) / filename

            relative_path = str(
                full_path.relative_to(MONITOR_DIR)
            )

            file_hash = get_file_hash(full_path)

            if file_hash:
                files[relative_path] = file_hash

    return files


def create_baseline():
    initialize_database()

    current_files = get_current_files()

    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("DELETE FROM file_baseline")
    cursor.execute("DELETE FROM file_tracking")

    for file_path, file_hash in current_files.items():

        cursor.execute("""
            INSERT INTO file_baseline (file_path, file_hash)
            VALUES (?, ?)
        """, (file_path, file_hash))

        cursor.execute("""
            INSERT INTO file_tracking (file_path)
            VALUES (?)
        """, (file_path,))

    connection.commit()
    connection.close()

    return len(current_files)


def scan_files():
    initialize_database()

    current_files = get_current_files()

    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT file_path, file_hash
        FROM file_baseline
    """)

    baseline_files = dict(cursor.fetchall())

    cursor.execute("""
        SELECT file_path
        FROM file_tracking
    """)

    tracked_files = {
        row[0] for row in cursor.fetchall()
    }

    results = []

    for file_path, current_hash in current_files.items():

        if file_path not in baseline_files:

            status = "New"

            # Remember newly discovered files
            if file_path not in tracked_files:

                cursor.execute("""
                    INSERT OR IGNORE INTO file_tracking (file_path)
                    VALUES (?)
                """, (file_path,))

                tracked_files.add(file_path)

        elif current_hash != baseline_files[file_path]:

            status = "Modified"

        else:

            status = "Unchanged"

        results.append({
            "file": file_path,
            "status": status
        })

    # Detect files that existed previously but are now missing
    known_files = set(baseline_files.keys()) | tracked_files

    for file_path in known_files:

        if file_path not in current_files:

            results.append({
                "file": file_path,
                "status": "Deleted"
            })

    connection.commit()
    connection.close()

    return results
