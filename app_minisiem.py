
from flask import Flask, jsonify, render_template_string
from collections import Counter
import json
import os
import subprocess
import sqlite3
from pathlib import Path

app = Flask(__name__)

LOG_FILE = "/var/log/suricata/eve.json"

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>SOCShield | Live Monitoring</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta http-equiv="refresh" content="300">
    <style>
        body {
            margin: 0;
            padding: 25px;
            background: #101827;
            color: #e5e7eb;
            font-family: Arial, sans-serif;
        }
        h1 { color: #38bdf8; margin-bottom: 5px; }
        .subtitle { color: #9ca3af; margin-bottom: 25px; }
        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit,minmax(180px,1fr));
            gap: 15px;
            margin-bottom: 25px;
        }
        .card {
            background: #1e293b;
            padding: 20px;
            border-radius: 10px;
        }
        .card h3 { color: #94a3b8; margin: 0 0 12px; }
        .number { font-size: 28px; font-weight: bold; }
        .section {
            background: #1e293b;
            padding: 20px;
            border-radius: 10px;
            overflow-x: auto;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            min-width: 700px;
        }
        th, td {
            padding: 12px;
            border-bottom: 1px solid #334155;
            text-align: left;
            font-size: 13px;
        }
        th { color: #38bdf8; }
        .status { color: #4ade80; }
        .offline { color: #f87171; }
        .severity { font-weight: bold; }
        .sev1 { color: #f87171; }
        .sev2 { color: #fb923c; }
        .sev3 { color: #facc15; }
        .sev4 { color: #4ade80; }
        #updated { color: #94a3b8; margin-top: 15px; }
    </style>
</head>
<body>
    <h1>SOCShield</h1>
    <div class="subtitle">Security Operations Center | Live Monitoring Dashboard</div>

    <div class="cards">
        <div class="card">
            <h3>Suricata Status</h3>
            <div class="number" id="status">Loading...</div>
        </div>
        <div class="card">
            <h3>Recent Alerts</h3>
            <div class="number" id="alerts">0</div>
        </div>
        <div class="card">
            <h3>Protocols Observed</h3>
            <div class="number" id="protocols">0</div>
        </div>
        <div class="card">
            <h3>Events Read</h3>
            <div class="number" id="events">0</div>
        </div>
    </div>

    <div class="section">
        <h2>Latest Security Alerts</h2>
        <table>
            <thead>
                <tr>
                    <th>Time</th>
                    <th>Signature</th>
                    <th>Source IP</th>
                    <th>Destination IP</th>
                    <th>Protocol</th>
                    <th>Severity</th>
                </tr>
            </thead>
            <tbody id="alertTable">
                <tr><td colspan="6">Loading alerts...</td></tr>
            </tbody>
        </table>
        <div id="updated">Waiting for data...</div>

    <div class="section">
        <h2>SQLite Mini-SIEM Overview</h2>
        <div class="cards">
            <div class="card"><h3>Database</h3><div class="number" id="dbStatus">Loading...</div></div>
            <div class="card"><h3>Stored Events</h3><div class="number" id="dbEvents">0</div></div>
            <div class="card"><h3>Detection Alerts</h3><div class="number" id="dbAlerts">0</div></div>
            <div class="card"><h3>Incidents</h3><div class="number" id="dbIncidents">0</div></div>
            <div class="card"><h3>Investigation Notes</h3><div class="number" id="dbNotes">0</div></div>
        </div>
    </div>

    <div class="section">
        <h2>Stored Event Summary</h2>
        <table>
            <thead><tr><th>Source</th><th>Event Type</th><th>Total</th></tr></thead>
            <tbody id="eventSummaryTable"><tr><td colspan="3">Loading...</td></tr></tbody>
        </table>
    </div>

    <div class="section">
        <h2>SOCShield Detection Alerts</h2>
        <table>
            <thead><tr><th>Rule</th><th>Description</th><th>Severity</th><th>Status</th><th>Created</th></tr></thead>
            <tbody id="detectionTable"><tr><td colspan="5">Loading...</td></tr></tbody>
        </table>
    </div>

    <div class="section">
        <h2>Incident Management</h2>
        <table>
            <thead><tr><th>Title</th><th>Description</th><th>Severity</th><th>Status</th><th>Assigned To</th></tr></thead>
            <tbody id="incidentTable"><tr><td colspan="5">Loading...</td></tr></tbody>
        </table>
        <div id="dbUpdated">Waiting for database data...</div>
    </div>

    </div>

<script>
async function updateDashboard() {
    try {
        const response = await fetch('/api/data');
        const data = await response.json();

        const status = document.getElementById('status');
        status.textContent = data.status;
        status.className = 'number ' +
            (data.status === 'ACTIVE' ? 'status' : 'offline');

        document.getElementById('alerts').textContent = data.alert_count;
        document.getElementById('protocols').textContent = data.protocol_count;
        document.getElementById('events').textContent = data.event_count;

        const table = document.getElementById('alertTable');

        if (data.alerts.length === 0) {
            table.innerHTML =
                '<tr><td colspan="6">No alerts in the recent log window.</td></tr>';
        } else {
            table.innerHTML = data.alerts.map(a => `
                <tr>
                    <td>${a.time}</td>
                    <td>${escapeHTML(a.signature)}</td>
                    <td>${escapeHTML(a.source)}</td>
                    <td>${escapeHTML(a.destination)}</td>
                    <td>${escapeHTML(a.protocol)}</td>
                    <td class="severity sev${a.severity}">
                        ${a.severity_label}
                    </td>
                </tr>
            `).join('');
        }

        document.getElementById('updated').textContent =
            'Last refreshed: ' + new Date().toLocaleTimeString() +
            ' | Refresh interval: 5 seconds';

    } catch (error) {
        document.getElementById('updated').textContent =
            'Unable to retrieve dashboard data: ' + error;
    }
}

function escapeHTML(value) {
    return String(value ?? '').replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;',
        '"': '&quot;', "'": '&#39;'
    }[c]));
}

async function updateMiniSIEM() {
    try {
        const response = await fetch('/api/minisiem');
        if (!response.ok) throw new Error('HTTP ' + response.status);

        const data = await response.json();

        document.getElementById('dbStatus').textContent = data.database_status;
        document.getElementById('dbEvents').textContent = data.event_count;
        document.getElementById('dbAlerts').textContent = data.detection_alerts.length;
        document.getElementById('dbIncidents').textContent = data.incidents.length;
        document.getElementById('dbNotes').textContent = data.investigation_note_count;

        document.getElementById('eventSummaryTable').innerHTML =
            data.event_summary.length
            ? data.event_summary.map(e => `<tr>
                <td>${escapeHTML(e.source)}</td>
                <td>${escapeHTML(e.event_type)}</td>
                <td>${escapeHTML(e.total)}</td>
            </tr>`).join('')
            : '<tr><td colspan="3">No stored events.</td></tr>';

        document.getElementById('detectionTable').innerHTML =
            data.detection_alerts.length
            ? data.detection_alerts.map(a => `<tr>
                <td>${escapeHTML(a.rule_id)} - ${escapeHTML(a.rule_name)}</td>
                <td>${escapeHTML(a.description)}</td>
                <td>${escapeHTML(a.severity)}</td>
                <td>${escapeHTML(a.status)}</td>
                <td>${escapeHTML(a.created_at)}</td>
            </tr>`).join('')
            : '<tr><td colspan="5">No SOCShield detection alerts recorded.</td></tr>';

        document.getElementById('incidentTable').innerHTML =
            data.incidents.length
            ? data.incidents.map(i => `<tr>
                <td>${escapeHTML(i.title)}</td>
                <td>${escapeHTML(i.description)}</td>
                <td>${escapeHTML(i.severity)}</td>
                <td>${escapeHTML(i.status)}</td>
                <td>${escapeHTML(i.assigned_to || '-')}</td>
            </tr>`).join('')
            : '<tr><td colspan="5">No incidents recorded.</td></tr>';

        document.getElementById('dbUpdated').textContent =
            'Database refreshed: ' + new Date().toLocaleTimeString();

    } catch (error) {
        document.getElementById('dbStatus').textContent = 'ERROR';
        document.getElementById('dbUpdated').textContent =
            'Unable to retrieve Mini-SIEM data: ' + error;
    }
}

updateDashboard();
updateMiniSIEM();
setInterval(updateDashboard, 5000);
setInterval(updateMiniSIEM, 5000);
</script>
</body>
</html>
"""

def get_suricata_status():
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "suricata"],
            capture_output=True, text=True, timeout=3
        )
        return "ACTIVE" if result.stdout.strip() == "active" else "INACTIVE"
    except Exception:
        return "UNKNOWN"


def read_recent_events():
    if not os.path.isfile(LOG_FILE):
        return []

    # Read only the last 2 MB to keep dashboard refreshes lightweight.
    with open(LOG_FILE, "rb") as file:
        file.seek(0, os.SEEK_END)
        size = file.tell()
        file.seek(max(0, size - 2_000_000))
        data = file.read().decode("utf-8", errors="replace")

    lines = data.splitlines()

    # Ignore a possibly incomplete first line after seeking.
    if size > 2_000_000 and lines:
        lines = lines[1:]

    events = []
    for line in lines[-2000:]:
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    return events


@app.route("/")
def dashboard():
    return render_template_string(HTML)


@app.route("/api/data")
def api_data():
    events = read_recent_events()
    alerts = [e for e in events if e.get("event_type") == "alert"]

    severity_names = {
        1: "Critical", 2: "High", 3: "Medium", 4: "Low"
    }

    latest_alerts = []
    for event in reversed(alerts[-20:]):
        alert = event.get("alert", {})
        severity = alert.get("severity", 4)

        latest_alerts.append({
            "time": event.get("timestamp", ""),
            "signature": alert.get("signature", "Unknown"),
            "source": event.get("src_ip", "-"),
            "destination": event.get("dest_ip", "-"),
            "protocol": event.get("proto", "-"),
            "severity": severity,
            "severity_label": severity_names.get(severity, "Unknown")
        })

    protocols = {
        e.get("proto") for e in events if e.get("proto")
    }

    return jsonify({
        "status": get_suricata_status(),
        "alert_count": len(alerts),
        "protocol_count": len(protocols),
        "event_count": len(events),
        "alerts": latest_alerts
    })


DB_PATH = Path.home() / "SOCShield/database/socshield.db"


@app.route("/api/minisiem")
def api_minisiem():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row

    try:
        event_count = db.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        event_summary = db.execute("""
            SELECT source, event_type, COUNT(*) AS total
            FROM events
            GROUP BY source, event_type
            ORDER BY source, event_type
        """).fetchall()

        alerts = db.execute("""
            SELECT id, rule_id, rule_name, description,
                   severity, status, created_at
            FROM alerts
            ORDER BY id DESC LIMIT 20
        """).fetchall()

        incidents = db.execute("""
            SELECT id, title, description, severity,
                   status, assigned_to, created_at
            FROM incidents
            ORDER BY id DESC LIMIT 20
        """).fetchall()

        note_count = db.execute(
            "SELECT COUNT(*) FROM investigation_notes"
        ).fetchone()[0]

        return jsonify({
            "database_status": "CONNECTED",
            "event_count": event_count,
            "event_summary": [dict(row) for row in event_summary],
            "detection_alerts": [dict(row) for row in alerts],
            "incidents": [dict(row) for row in incidents],
            "investigation_note_count": note_count
        })

    except sqlite3.Error as error:
        return jsonify({
            "database_status": "ERROR",
            "error": str(error)
        }), 500

    finally:
        db.close()



if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
