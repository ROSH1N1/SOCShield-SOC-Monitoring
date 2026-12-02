import json
import hashlib
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

BASE = Path.home() / "SOCShield"
DB_PATH = BASE / "database" / "socshield.db"
LOG_PATH = Path("/var/log/suricata/eve.json")
COLLECTOR = "suricata_eve"
INITIAL_IMPORT_BYTES = 2 * 1024 * 1024


def connect():
    db = sqlite3.connect(DB_PATH)
    db.execute("PRAGMA foreign_keys = ON")
    return db


def get_event_id(raw):
    content = json.dumps(raw, sort_keys=True)
    return hashlib.sha256(content.encode()).hexdigest()


def normalize(raw):
    event_type = raw.get("event_type", "unknown")
    alert = raw.get("alert") or {}

    return {
        "event_id": get_event_id(raw),
        "timestamp": raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "source": "suricata",
        "event_type": event_type,
        "src_ip": raw.get("src_ip"),
        "dest_ip": raw.get("dest_ip"),
        "protocol": raw.get("proto"),
        "description": alert.get("signature") or event_type,
        "severity": alert.get("severity"),
        "raw_json": json.dumps(raw)
    }


def load_checkpoint(db):
    row = db.execute(
        "SELECT file_inode, byte_offset FROM collector_state "
        "WHERE collector_name = ?", (COLLECTOR,)
    ).fetchone()
    return row


def save_checkpoint(db, inode, offset):
    db.execute("""
        INSERT INTO collector_state
        (collector_name, file_path, file_inode, byte_offset, updated_at)
        VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(collector_name) DO UPDATE SET
        file_path=excluded.file_path,
        file_inode=excluded.file_inode,
        byte_offset=excluded.byte_offset,
        updated_at=CURRENT_TIMESTAMP
    """, (COLLECTOR, str(LOG_PATH), inode, offset))


def collect():
    if not LOG_PATH.exists():
        raise FileNotFoundError(LOG_PATH)

    with connect() as db:
        stat = LOG_PATH.stat()
        inode = stat.st_ino
        checkpoint = load_checkpoint(db)

        if checkpoint is None or checkpoint[0] != inode:
            start = max(0, stat.st_size - INITIAL_IMPORT_BYTES)
        else:
            start = checkpoint[1]

        if start > stat.st_size:
            start = 0

        inserted = 0
        processed = 0

        with LOG_PATH.open("rb") as log:
            log.seek(start)

            while True:
                line_start = log.tell()
                line = log.readline()

                if not line:
                    break

                # Leave an incomplete final line for the next run.
                if not line.endswith(b"\n"):
                    break

                try:
                    raw = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue

                event = normalize(raw)

                cursor = db.execute("""
                    INSERT OR IGNORE INTO events
                    (event_id, timestamp, source, event_type, src_ip,
                     dest_ip, protocol, description, severity, raw_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event["event_id"], event["timestamp"],
                    event["source"], event["event_type"],
                    event["src_ip"], event["dest_ip"],
                    event["protocol"], event["description"],
                    event["severity"], event["raw_json"]
                ))

                inserted += cursor.rowcount
                processed += 1

            offset = log.tell()
            save_checkpoint(db, inode, offset)

        print("Suricata collector completed.")
        print("Events processed:", processed)
        print("New events inserted:", inserted)
        print("Checkpoint offset:", offset)


if __name__ == "__main__":
    collect()
