import json
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta

BASE = Path.home() / "SOCShield"
DB_PATH = BASE / "database" / "socshield.db"
RULES_PATH = BASE / "detection" / "rules.json"


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def load_rules():
    with RULES_PATH.open() as f:
        return json.load(f)["rules"]


def get_events(db, rule):
    rows = db.execute("""
        SELECT event_id, timestamp, source, event_type,
               src_ip, dest_ip, protocol, raw_json
        FROM events
        WHERE source = ? AND event_type = ?
        ORDER BY timestamp DESC
    """, (rule["source"], rule["event_type"])).fetchall()

    return rows


def evaluate_rule(db, rule):
    if rule["source"] == "host":
        return []

    events = get_events(db, rule)
    groups = {}

    for event in events:
        try:
            timestamp = parse_time(event[1])
        except (ValueError, TypeError):
            continue

        source_ip = event[4]
        if not source_ip:
            continue

        raw = json.loads(event[7] or "{}")

        if rule["id"] == "NET001":
            # Only consider flow events with a destination port.
            dest_port = raw.get("dest_port")
            if dest_port is None:
                continue
            group_key = source_ip
            groups.setdefault(group_key, []).append(
                (timestamp, event[0], dest_port)
            )

        elif rule["id"] == "NET002":
            # Only count ICMP alerts, not unrelated Suricata alerts.
            if raw.get("proto") != "ICMP":
                continue
            group_key = source_ip
            groups.setdefault(group_key, []).append(
                (timestamp, event[0], None)
            )

    findings = []
    window = timedelta(seconds=rule["window_seconds"])

    for source_ip, items in groups.items():
        items.sort(key=lambda x: x[0])

        for start_index, start_item in enumerate(items):
            start_time = start_item[0]
            matching = [
                item for item in items[start_index:]
                if item[0] - start_time <= window
            ]

            if rule["id"] == "NET001":
                unique_ports = {item[2] for item in matching}
                count = len(unique_ports)
                evidence = f"{count} unique destination ports"
            else:
                count = len(matching)
                evidence = f"{count} ICMP alerts"

            if count >= rule["threshold"]:
                findings.append({
                    "source_ip": source_ip,
                    "count": count,
                    "evidence": evidence,
                    "event_id": matching[-1][1]
                })
                break

    return findings


def run_detection():
    rules = load_rules()
    created = 0

    with sqlite3.connect(DB_PATH) as db:
        for rule in rules:
            findings = evaluate_rule(db, rule)

            for finding in findings:
                description = (
                    f"{rule['description']}: "
                    f"{finding['evidence']} from {finding['source_ip']}"
                )

                # Prevent duplicate findings for the same rule/source.
                exists = db.execute("""
                    SELECT 1 FROM alerts
                    WHERE rule_id = ? AND description = ?
                      AND status = 'open'
                """, (rule["id"], description)).fetchone()

                if exists:
                    continue

                db.execute("""
                    INSERT INTO alerts
                    (event_id, rule_id, rule_name, description, severity,
                     mitre_tactic, mitre_technique)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    finding["event_id"],
                    rule["id"],
                    rule["name"],
                    description,
                    rule["severity"],
                    rule["mitre_tactic"],
                    rule["mitre_technique"]
                ))

                created += 1
                print("[DETECTION]", description)

        db.commit()

    print("Detection engine completed.")
    print("New detection alerts:", created)


if __name__ == "__main__":
    run_detection()
