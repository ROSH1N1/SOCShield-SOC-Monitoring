import sys
import json
import re
import hashlib
import sqlite3
from pathlib import Path
from datetime import datetime

DB_PATH = Path.home() / "SOCShield/database/socshield.db"

SSH_FAILURE = re.compile(
    r"sshd.*(?:Failed password|Invalid user)",
    re.IGNORECASE
)

IP_PATTERN = re.compile(r"\bfrom\s+([0-9a-fA-F:.]+)")


def collect():
    found = 0
    inserted = 0

    with sqlite3.connect(DB_PATH) as db:
        for line in sys.stdin:
            line = line.strip()

            if not line or not SSH_FAILURE.search(line):
                continue

            found += 1

            timestamp_text = line[:32].strip()
            try:
                timestamp = datetime.fromisoformat(timestamp_text).isoformat()
            except ValueError:
                timestamp = datetime.now().astimezone().isoformat()

            match = IP_PATTERN.search(line)
            src_ip = match.group(1) if match else None

            event_id = hashlib.sha256(line.encode()).hexdigest()

            raw = json.dumps({"log": line})

            cursor = db.execute("""
                INSERT OR IGNORE INTO events
                (event_id, timestamp, source, event_type, src_ip,
                 protocol, description, severity, raw_json)
                VALUES (?, ?, 'host', 'auth_failure', ?, 'SSH',
                        'Failed SSH authentication attempt', 2, ?)
            """, (event_id, timestamp, src_ip, raw))

            inserted += cursor.rowcount

        db.commit()

    print("Host collector completed.")
    print("SSH failure records found:", found)
    print("New host events inserted:", inserted)


if __name__ == "__main__":
    collect()
