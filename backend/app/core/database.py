"""
SOC Sentinel – Database layer
Safe schema evolution that preserves all existing data.
"""

from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Optional

BASE_DIR = Path(__file__).resolve().parents[2]
DB_PATH = BASE_DIR / "siem.db"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def column_exists(db: sqlite3.Connection, table: str, column: str) -> bool:
    rows = db.execute(f"PRAGMA table_info({table})").fetchall()
    return any(r["name"] == column for r in rows)


def table_exists(db: sqlite3.Connection, table: str) -> bool:
    row = db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone()
    return row is not None


def migrate_schema(db: sqlite3.Connection) -> None:
    """
    Expand existing tables and create new ones.
    Never drops data. Safe to run on every startup.
    """

    # ------------------------------------------------------------------
    # 1. Expand existing `events` table
    # ------------------------------------------------------------------
    event_new_cols = {
        "hostname": "TEXT",
        "destination_ip": "TEXT",
        "log_source": "TEXT DEFAULT 'manual'",
        "severity": "TEXT DEFAULT 'informational'",
        "origin": "TEXT DEFAULT 'real'",          # real | simulated
        "raw_data": "TEXT",
        "process_name": "TEXT",
        "destination_port": "INTEGER",
        "source_port": "INTEGER",
        "protocol": "TEXT",
        "user_agent": "TEXT",
        "event_id_external": "TEXT",              # original Windows Event ID etc.
    }
    for col, typedef in event_new_cols.items():
        if not column_exists(db, "events", col):
            db.execute(f"ALTER TABLE events ADD COLUMN {col} {typedef}")

    # ------------------------------------------------------------------
    # 2. Expand existing `alerts` table
    # ------------------------------------------------------------------
    alert_new_cols = {
        "title": "TEXT",
        "destination_ip": "TEXT",
        "hostname": "TEXT",
        "detection_rule_id": "INTEGER",
        "evidence": "TEXT",                       # JSON string of related event IDs
        "acknowledged_at": "TEXT",
        "acknowledged_by": "TEXT",
        "resolved_at": "TEXT",
        "resolved_by": "TEXT",
        "updated_at": "TEXT",
        "priority": "INTEGER DEFAULT 3",
    }
    for col, typedef in alert_new_cols.items():
        if not column_exists(db, "alerts", col):
            db.execute(f"ALTER TABLE alerts ADD COLUMN {col} {typedef}")

    # Back-fill title from rule_name if empty
    db.execute(
        "UPDATE alerts SET title = rule_name WHERE title IS NULL OR title = ''"
    )

    # ------------------------------------------------------------------
    # 3. Expand existing `incidents` table
    # ------------------------------------------------------------------
    incident_new_cols = {
        "priority": "INTEGER DEFAULT 3",
        "category": "TEXT",
        "closed_at": "TEXT",
        "closed_by": "TEXT",
        "summary": "TEXT",
    }
    for col, typedef in incident_new_cols.items():
        if not column_exists(db, "incidents", col):
            db.execute(f"ALTER TABLE incidents ADD COLUMN {col} {typedef}")

    # ------------------------------------------------------------------
    # 4. New tables required for full SOC
    # ------------------------------------------------------------------

    # Users & roles (simple RBAC)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            full_name TEXT,
            email TEXT,
            role TEXT NOT NULL DEFAULT 'analyst',   -- admin | analyst | viewer
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            last_login TEXT
        )
        """
    )

    # Log / Data Sources status
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS log_sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,               -- Windows Logs, Firewall Logs, etc.
            source_type TEXT NOT NULL,              -- windows, linux, firewall, dns, edr, cloudtrail
            status TEXT NOT NULL DEFAULT 'not_configured',  -- connected | disconnected | error | not_configured
            host TEXT,
            last_event_at TEXT,
            events_count INTEGER DEFAULT 0,
            config_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )

    # Seed default data sources (connected by default)
    existing = db.execute("SELECT COUNT(*) AS c FROM log_sources").fetchone()["c"]
    if existing == 0:
        now = utc_now_iso()
        defaults = [
            ("Windows Logs", "windows"),
            ("Firewall Logs", "firewall"),
            ("DNS Logs", "dns"),
            ("EDR", "edr"),
            ("CloudTrail", "cloudtrail"),
            ("Linux Auth Logs", "linux"),
        ]
        for name, stype in defaults:
            db.execute(
                """
                INSERT INTO log_sources (name, source_type, status, created_at, updated_at)
                VALUES (?, ?, 'connected', ?, ?)
                """,
                (name, stype, now, now),
            )
    else:
        # Upgrade legacy unconfigured sources to connected so all default collectors start active
        db.execute(
            """
            UPDATE log_sources
            SET status = 'connected', updated_at = ?
            WHERE status = 'not_configured'
            """,
            (utc_now_iso(),),
        )

    # Detection Rules (configurable)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS detection_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT,
            category TEXT,                          -- authentication, network, endpoint, etc.
            severity TEXT NOT NULL DEFAULT 'medium',
            enabled INTEGER NOT NULL DEFAULT 1,
            threshold INTEGER DEFAULT 5,
            time_window_minutes INTEGER DEFAULT 5,
            config_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_triggered_at TEXT,
            trigger_count INTEGER DEFAULT 0
        )
        """
    )

    # Seed core detection rules if empty
    rule_count = db.execute("SELECT COUNT(*) AS c FROM detection_rules").fetchone()["c"]
    if rule_count == 0:
        now = utc_now_iso()
        core_rules = [
            ("Repeated Failed Logins", "Multiple failed logins for same user/IP", "authentication", "high", 5, 5),
            ("Password Spraying Detection", "Failed logins against many usernames from one IP", "authentication", "high", 5, 5),
            ("Successful Login After Failures", "Successful login after repeated failures", "authentication", "high", 5, 5),
            ("Privilege Escalation Detection", "Process started with elevated privileges", "endpoint", "high", 1, 1),
            ("Sensitive File Modification", "Modification of critical system paths", "endpoint", "high", 1, 1),
            ("Suspicious Process Execution", "Known suspicious process names or command lines", "endpoint", "medium", 1, 1),
            ("Port Scan Detection", "Multiple connection attempts to different ports", "network", "medium", 10, 2),
            ("Suspicious DNS Activity", "Queries to known malicious or unusual domains", "network", "medium", 3, 10),
            ("Firewall Anomaly", "Unusual volume of blocked connections", "network", "medium", 20, 5),
            ("Unauthorized Account Change", "User account creation or privilege change", "authentication", "high", 1, 1),
            ("Threat Intelligence IOC Match", "Event matches an active Threat Intelligence indicator (IP/domain/hash/URL)", "threat_intel", "critical", 1, 1),
        ]
        for name, desc, cat, sev, thresh, window in core_rules:
            db.execute(
                """
                INSERT INTO detection_rules
                    (name, description, category, severity, enabled, threshold, time_window_minutes, created_at, updated_at)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (name, desc, cat, sev, thresh, window, now, now),
            )
    else:
        now = utc_now_iso()
        db.execute(
            """
            INSERT OR IGNORE INTO detection_rules
                (name, description, category, severity, enabled, threshold, time_window_minutes, created_at, updated_at)
            VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
            """,
            (
                "Threat Intelligence IOC Match",
                "Event matches an active Threat Intelligence indicator (IP/domain/hash/URL)",
                "threat_intel",
                "critical",
                1,
                1,
                now,
                now,
            ),
        )

    # Endpoints
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS endpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hostname TEXT NOT NULL,
            ip_address TEXT,
            os_type TEXT,                           -- windows | linux | other
            os_version TEXT,
            agent_version TEXT,
            status TEXT DEFAULT 'unknown',          -- online | offline | unknown
            last_seen TEXT,
            tags TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(hostname, ip_address)
        )
        """
    )

    # Network Events (for Network Watch – no ping)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS network_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT,
            destination_ip TEXT,
            source_port INTEGER,
            destination_port INTEGER,
            protocol TEXT,
            action TEXT,                            -- allow | deny | drop
            bytes_sent INTEGER,
            bytes_received INTEGER,
            log_source TEXT,
            hostname TEXT,
            details TEXT,
            origin TEXT DEFAULT 'real'
        )
        """
    )

    # Threat Intelligence Indicators
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS threat_indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            indicator_type TEXT NOT NULL,           -- ip | domain | hash | url
            value TEXT NOT NULL,
            threat_category TEXT,
            confidence TEXT DEFAULT 'medium',       -- low | medium | high
            source TEXT,
            first_seen TEXT,
            last_seen TEXT,
            description TEXT,
            is_active INTEGER DEFAULT 1,
            created_at TEXT NOT NULL,
            UNIQUE(indicator_type, value)
        )
        """
    )

    # Vulnerabilities
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT,
            title TEXT NOT NULL,
            description TEXT,
            cvss_score REAL,
            severity TEXT,
            affected_asset TEXT,
            status TEXT DEFAULT 'open',             -- open | in_progress | remediated | accepted
            remediation TEXT,
            discovered_at TEXT,
            updated_at TEXT,
            source TEXT
        )
        """
    )

    # Cases (investigation workspace)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_key TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            description TEXT,
            status TEXT DEFAULT 'open',             -- open | investigating | resolved | closed
            severity TEXT DEFAULT 'medium',
            assigned_to TEXT,
            created_by TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            closed_at TEXT
        )
        """
    )

    db.execute(
        """
        CREATE TABLE IF NOT EXISTS case_links (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            link_type TEXT NOT NULL,                -- alert | incident | event | indicator
            link_id INTEGER NOT NULL,
            linked_at TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
        )
        """
    )

    db.execute(
        """
        CREATE TABLE IF NOT EXISTS case_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            note TEXT NOT NULL,
            author TEXT DEFAULT 'SOC Analyst',
            created_at TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
        )
        """
    )

    # Playbooks
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS playbooks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT,
            trigger_condition TEXT,
            steps_json TEXT,                        -- ordered investigation / response steps
            is_active INTEGER DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )

    # Seed default playbooks if empty
    pb_count = db.execute("SELECT COUNT(*) AS c FROM playbooks").fetchone()["c"]
    if pb_count == 0:
        now = utc_now_iso()
        default_playbooks = [
            (
                "Brute Force Investigation",
                "Investigate repeated failed login attempts against a single account.",
                "Alert: Repeated Failed Logins",
                [
                    "Identify the target username and source IP from the alert",
                    "Check SIEM Search for all failed logins from that IP in the last 24 hours",
                    "Determine if any successful login followed the failures",
                    "Check whether the source IP appears in Threat Intelligence indicators",
                    "If confirmed malicious: document findings, create incident, recommend account lockout (human approval required)",
                    "Update alert status and add investigation notes",
                ],
            ),
            (
                "Suspicious Login Investigation",
                "Investigate a successful login after repeated failures.",
                "Alert: Successful Login After Failures",
                [
                    "Confirm the successful login timestamp, username, and source IP",
                    "Review preceding failed login attempts",
                    "Check endpoint activity for the affected host around the login time",
                    "Verify whether the login was expected (user travel, VPN, etc.)",
                    "If unauthorized: recommend session termination and password reset (human approval)",
                    "Document findings in the linked incident or case",
                ],
            ),
            (
                "Malware Indicator Investigation",
                "Investigate events matching malware behavioral indicators.",
                "Alert: Suspicious Process Execution or Malware Indicator",
                [
                    "Identify the process name, command line, and host",
                    "Search for other events from the same host in the same time window",
                    "Check file hash / process name against Threat Intelligence",
                    "Review network connections initiated by the host after the event",
                    "Recommend isolation of the endpoint if confirmed (human approval required)",
                    "Create or update incident with full evidence trail",
                ],
            ),
            (
                "Port Scan Investigation",
                "Investigate port scan patterns detected on the network.",
                "Alert: Port Scan Detection",
                [
                    "Identify source IP and the range of destination ports targeted",
                    "Determine internal vs external source",
                    "Check firewall logs for allowed vs blocked connections from that IP",
                    "Search Threat Intelligence for the source IP",
                    "If external and malicious: recommend firewall block rule (human approval)",
                    "Document scope and affected assets",
                ],
            ),
            (
                "Suspicious DNS Investigation",
                "Investigate DNS queries to suspicious or known-bad domains.",
                "Alert: Suspicious DNS Activity",
                [
                    "Extract the queried domain and requesting host/IP",
                    "Check domain against Threat Intelligence indicators",
                    "Review other DNS queries from the same host",
                    "Look for subsequent network connections to resolved IPs",
                    "If C2 suspected: recommend host isolation and further malware analysis (human approval)",
                    "Add IOC to Threat Intelligence if newly confirmed",
                ],
            ),
        ]
        for pb_name, pb_desc, pb_trig, pb_steps in default_playbooks:
            db.execute(
                """
                INSERT INTO playbooks (name, description, trigger_condition, steps_json, is_active, created_at, updated_at)
                VALUES (?, ?, ?, ?, 1, ?, ?)
                """,
                (pb_name, pb_desc, pb_trig, json.dumps(pb_steps), now, now),
            )

    db.execute(
        """
        CREATE TABLE IF NOT EXISTS playbook_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            playbook_id INTEGER NOT NULL,
            related_alert_id INTEGER,
            related_incident_id INTEGER,
            status TEXT DEFAULT 'pending',          -- pending | running | completed | failed
            started_at TEXT,
            completed_at TEXT,
            executed_by TEXT,
            log_json TEXT,
            FOREIGN KEY (playbook_id) REFERENCES playbooks(id)
        )
        """
    )

    # Audit logs
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor TEXT,
            action TEXT NOT NULL,
            resource_type TEXT,
            resource_id TEXT,
            details TEXT,
            ip_address TEXT
        )
        """
    )

    # Training / NIELIT Practical Lab exercises
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS lab_exercises (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            objective TEXT,
            requirements TEXT,
            steps_json TEXT,
            expected_output TEXT,
            category TEXT,
            difficulty TEXT DEFAULT 'beginner',
            is_active INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        )
        """
    )

    lab_count = db.execute("SELECT COUNT(*) AS c FROM lab_exercises").fetchone()["c"]
    if lab_count == 0:
        now = utc_now_iso()
        exercises = [
            (
                "Lab 1: Brute Force & Account Lockout Triage",
                "Detect repeated failed logins and correlate with subsequent success.",
                "Practical Lab Simulator, Alerts, Incidents",
                [
                    "Run the 'Successful Login After Failures' simulation",
                    "Inspect the triggered alerts under Alerts",
                    "Create an Incident from the alert and add an investigation note",
                    "Run AI Analysis and export the Incident PDF report",
                ],
                "Incident created with linked alert, analyst note, and risk score.",
                "authentication",
                "beginner",
            ),
            (
                "Lab 2: Password Spraying & IOC Correlation",
                "Identify horizontal password spraying from a single source IP and flag it as an IOC.",
                "Practical Lab Simulator, Threat Intelligence, SIEM Search",
                [
                    "Run the 'Password Spraying' simulation",
                    "Locate the attacking source IP in Alerts or SIEM Search",
                    "Add that source IP as a high-confidence IOC in Threat Intelligence",
                    "Re-run simulation or check IOC Matches for automated correlation alerts",
                ],
                "IOC matched against events and Threat Intelligence IOC Match alert triggered.",
                "threat_intel",
                "intermediate",
            ),
            (
                "Lab 3: Port Scan & Firewall Monitoring",
                "Analyze multi-port reconnaissance and firewall blocks in Network Watch.",
                "Practical Lab Simulator, Network Watch, Playbooks",
                [
                    "Run the 'Port Scan Activity' and 'Firewall Blocked Traffic' simulations",
                    "Open Network Watch to inspect targeted destination ports and source IPs",
                    "Start the 'Port Scan Investigation' playbook and mark the run completed",
                ],
                "Port Scan Detection alert generated and playbook run completed.",
                "network",
                "beginner",
            ),
            (
                "Lab 4: Suspicious DNS & C2 Domain Hunting",
                "Investigate queries to suspicious domains and track affected endpoints.",
                "Practical Lab Simulator, Endpoint Security, Case Management",
                [
                    "Run the 'Suspicious DNS Activity' simulation",
                    "Register the affected host in Endpoint Security",
                    "Create a Case in Case Management and link the alert/event ID",
                ],
                "Case opened with linked evidence and endpoint asset tracked.",
                "network",
                "intermediate",
            ),
            (
                "Lab 5: Endpoint Privilege Escalation & Malware Triage",
                "Detect elevated suspicious processes and sensitive system file modifications.",
                "Practical Lab Simulator, Detection Rules, Audit Trail",
                [
                    "Run 'Privilege Escalation', 'Malware Indicator', and 'Sensitive File Modification'",
                    "Review rule trigger counts under Settings -> Detection Rules",
                    "Verify all triage actions appear in Settings -> Audit Trail",
                ],
                "Endpoint alerts triaged and full SOC audit trail recorded.",
                "endpoint",
                "advanced",
            ),
        ]
        for title, obj, reqs, steps, expected, cat, diff in exercises:
            db.execute(
                """
                INSERT INTO lab_exercises
                    (title, objective, requirements, steps_json, expected_output, category, difficulty, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (title, obj, reqs, json.dumps(steps), expected, cat, diff, now),
            )

    db.execute(
        """
        CREATE TABLE IF NOT EXISTS lab_progress (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            exercise_id INTEGER NOT NULL,
            user_id INTEGER,
            status TEXT DEFAULT 'not_started',      -- not_started | in_progress | completed
            started_at TEXT,
            completed_at TEXT,
            actual_result TEXT,
            notes TEXT,
            FOREIGN KEY (exercise_id) REFERENCES lab_exercises(id)
        )
        """
    )

    # Indexes for performance
    indexes = [
        "CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)",
        "CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)",
        "CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip)",
        "CREATE INDEX IF NOT EXISTS idx_events_username ON events(username)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_network_ts ON network_events(timestamp)",
        "CREATE INDEX IF NOT EXISTS idx_network_src ON network_events(source_ip)",
        "CREATE INDEX IF NOT EXISTS idx_ti_value ON threat_indicators(value)",
        "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp)",
    ]
    for stmt in indexes:
        db.execute(stmt)

    db.commit()


def init_db() -> None:
    """Initialize / migrate database on startup."""
    with closing(get_db()) as db:
        # Keep original minimal tables for backward compatibility
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                details TEXT
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                created_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open'
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_key TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                severity TEXT NOT NULL DEFAULT 'Medium',
                status TEXT NOT NULL DEFAULT 'New',
                assigned_to TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                resolved_at TEXT
            );

            CREATE TABLE IF NOT EXISTS incident_alerts (
                incident_id INTEGER NOT NULL,
                alert_id INTEGER NOT NULL,
                linked_at TEXT DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (incident_id, alert_id)
            );

            CREATE TABLE IF NOT EXISTS incident_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                note TEXT NOT NULL,
                author TEXT DEFAULT 'SOC Analyst',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS incident_timeline (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                details TEXT,
                performed_by TEXT DEFAULT 'SOC Analyst',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS ai_analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                incident_summary TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                severity_explanation TEXT,
                investigation_steps TEXT,
                recommended_actions TEXT,
                confidence TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (incident_id) REFERENCES incidents(id)
            );
            """
        )
        db.commit()
        migrate_schema(db)


def add_audit_log(
    db: sqlite3.Connection,
    action: str,
    actor: str = "system",
    resource_type: Optional[str] = None,
    resource_id: Optional[str] = None,
    details: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> None:
    db.execute(
        """
        INSERT INTO audit_logs (timestamp, actor, action, resource_type, resource_id, details, ip_address)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (utc_now_iso(), actor, action, resource_type, resource_id, details, ip_address),
    )
