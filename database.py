import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "socshield.db"
SCHEMA_PATH = BASE_DIR / "schema.sql"


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    with get_connection() as connection:
        connection.executescript(SCHEMA_PATH.read_text())


def insert_event(event):
    with get_connection() as connection:
        connection.execute("""
            INSERT OR IGNORE INTO events
            (event_id, timestamp, source, event_type, src_ip,
             dest_ip, protocol, description, severity, raw_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event["event_id"],
            event["timestamp"],
            event["source"],
            event["event_type"],
            event.get("src_ip"),
            event.get("dest_ip"),
            event.get("protocol"),
            event.get("description"),
            event.get("severity"),
            event.get("raw_json")
        ))


def insert_alert(alert):
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO alerts
            (event_id, rule_id, rule_name, description, severity,
             mitre_tactic, mitre_technique)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            alert.get("event_id"),
            alert["rule_id"],
            alert["rule_name"],
            alert["description"],
            alert["severity"],
            alert.get("mitre_tactic"),
            alert.get("mitre_technique")
        ))


def create_incident(title, description, severity, assigned_to=None):
    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO incidents
            (title, description, severity, assigned_to)
            VALUES (?, ?, ?, ?)
        """, (title, description, severity, assigned_to))
        return cursor.lastrowid


def add_investigation_note(incident_id, author, note):
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO investigation_notes
            (incident_id, author, note)
            VALUES (?, ?, ?)
        """, (incident_id, author, note))


def update_incident_status(incident_id, status):
    allowed = {"open", "investigating", "closed"}
    if status not in allowed:
        raise ValueError("Invalid incident status")

    with get_connection() as connection:
        connection.execute("""
            UPDATE incidents
            SET status = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (status, incident_id))


if __name__ == "__main__":
    initialize_database()
    print("SOCShield database module ready.")
    print("Database:", DB_PATH)
