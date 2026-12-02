"""
SOC Sentinel – Modular Detection Engine
Runs rule checks against newly ingested events and creates alerts.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def find_open_alert(
    db: sqlite3.Connection,
    rule_name: str,
    username: Optional[str] = None,
    source_ip: Optional[str] = None,
) -> Optional[sqlite3.Row]:
    if rule_name == "Password Spraying Detection":
        return db.execute(
            """
            SELECT id FROM alerts
            WHERE rule_name = ? AND source_ip IS ? AND status = 'open'
            LIMIT 1
            """,
            (rule_name, source_ip),
        ).fetchone()
    return db.execute(
        """
        SELECT id FROM alerts
        WHERE rule_name = ? AND username IS ? AND source_ip IS ?
          AND status = 'open'
        LIMIT 1
        """,
        (rule_name, username, source_ip),
    ).fetchone()


def create_alert(
    db: sqlite3.Connection,
    rule_name: str,
    severity: str,
    description: str,
    username: Optional[str],
    source_ip: Optional[str],
    timestamp: str,
    evidence: Optional[list] = None,
    hostname: Optional[str] = None,
    destination_ip: Optional[str] = None,
) -> Optional[int]:
    if find_open_alert(db, rule_name, username, source_ip):
        return None
    cursor = db.execute(
        """
        INSERT INTO alerts
            (rule_name, title, severity, description, username, source_ip,
             hostname, destination_ip, created_at, status, evidence)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
        """,
        (
            rule_name,
            rule_name,
            severity,
            description,
            username,
            source_ip,
            hostname,
            destination_ip,
            timestamp,
            json.dumps(evidence or []),
        ),
    )
    # Update rule trigger stats if table exists
    try:
        db.execute(
            """
            UPDATE detection_rules
            SET last_triggered_at = ?, trigger_count = COALESCE(trigger_count, 0) + 1
            WHERE name = ?
            """,
            (timestamp, rule_name),
        )
    except Exception:
        pass
    return cursor.lastrowid


def get_rule_config(db: sqlite3.Connection, name: str) -> dict:
    """Load threshold/window from detection_rules if available."""
    try:
        row = db.execute(
            "SELECT threshold, time_window_minutes, enabled, severity FROM detection_rules WHERE name = ?",
            (name,),
        ).fetchone()
        if row and row["enabled"]:
            return {
                "threshold": row["threshold"] or 5,
                "window": row["time_window_minutes"] or 5,
                "severity": row["severity"] or "high",
                "enabled": True,
            }
        if row and not row["enabled"]:
            return {"enabled": False}
    except Exception:
        pass
    return {"threshold": 5, "window": 5, "severity": "high", "enabled": True}


def run_detection(db: sqlite3.Connection, event: dict) -> list[int]:
    """
    Run all enabled detection rules against a single newly inserted event.
    Returns list of created alert IDs.
    """
    created: list[int] = []
    event_type = event.get("event_type")
    username = event.get("username")
    source_ip = event.get("source_ip")
    details = (event.get("details") or "").lower()
    timestamp = event.get("timestamp") or utc_now_iso()
    hostname = event.get("hostname")
    destination_ip = event.get("destination_ip")

    try:
        event_time = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except Exception:
        event_time = datetime.now(timezone.utc)

    # --- Rule: Repeated Failed Logins ---
    if event_type == "failed_login" and username and source_ip:
        cfg = get_rule_config(db, "Repeated Failed Logins")
        if cfg.get("enabled", True):
            cutoff = (event_time - timedelta(minutes=cfg["window"])).isoformat()
            count = db.execute(
                """
                SELECT COUNT(*) AS total FROM events
                WHERE event_type = 'failed_login'
                  AND username = ? AND source_ip = ?
                  AND timestamp >= ? AND timestamp <= ?
                """,
                (username, source_ip, cutoff, timestamp),
            ).fetchone()["total"]
            if count >= cfg["threshold"]:
                aid = create_alert(
                    db,
                    "Repeated Failed Logins",
                    cfg.get("severity", "high"),
                    f"At least {count} failed login attempts within {cfg['window']} minutes for {username}.",
                    username,
                    source_ip,
                    timestamp,
                    hostname=hostname,
                )
                if aid:
                    created.append(aid)

    # --- Rule: Password Spraying ---
    if event_type == "failed_login" and source_ip:
        cfg = get_rule_config(db, "Password Spraying Detection")
        if cfg.get("enabled", True):
            cutoff = (event_time - timedelta(minutes=cfg["window"])).isoformat()
            distinct = db.execute(
                """
                SELECT COUNT(DISTINCT username) AS total FROM events
                WHERE event_type = 'failed_login'
                  AND source_ip = ?
                  AND timestamp >= ? AND timestamp <= ?
                """,
                (source_ip, cutoff, timestamp),
            ).fetchone()["total"]
            if distinct >= cfg["threshold"]:
                aid = create_alert(
                    db,
                    "Password Spraying Detection",
                    cfg.get("severity", "high"),
                    f"Failed login attempts against {distinct} different usernames from one IP.",
                    username,
                    source_ip,
                    timestamp,
                    hostname=hostname,
                )
                if aid:
                    created.append(aid)

    # --- Rule: Successful Login After Failures ---
    if event_type == "successful_login" and username and source_ip:
        cfg = get_rule_config(db, "Successful Login After Failures")
        if cfg.get("enabled", True):
            cutoff = (event_time - timedelta(minutes=cfg["window"])).isoformat()
            failures = db.execute(
                """
                SELECT COUNT(*) AS total FROM events
                WHERE event_type = 'failed_login'
                  AND username = ? AND source_ip = ?
                  AND timestamp >= ? AND timestamp <= ?
                """,
                (username, source_ip, cutoff, timestamp),
            ).fetchone()["total"]
            if failures >= cfg["threshold"]:
                aid = create_alert(
                    db,
                    "Successful Login After Failures",
                    cfg.get("severity", "high"),
                    f"Successful login after {failures} failed attempts.",
                    username,
                    source_ip,
                    timestamp,
                    hostname=hostname,
                )
                if aid:
                    created.append(aid)

    # --- Rule: Sensitive File Modification ---
    if event_type == "file_modified" and details:
        cfg = get_rule_config(db, "Sensitive File Modification")
        if cfg.get("enabled", True):
            sensitive = (
                "c:\\windows\\system32", "c:\\windows\\system32\\drivers",
                "/etc/passwd", "/etc/shadow", "sam", "important.dll",
            )
            details_norm = details.replace("/", "\\")
            if any(p.replace("/", "\\") in details_norm for p in sensitive):
                aid = create_alert(
                    db,
                    "Sensitive File Modification",
                    cfg.get("severity", "high"),
                    f"Sensitive system path modified: {event.get('details')}",
                    username,
                    source_ip,
                    timestamp,
                    hostname=hostname,
                )
                if aid:
                    created.append(aid)

    # --- Rule: Privilege Escalation ---
    if event_type == "process_started" and details:
        cfg = get_rule_config(db, "Privilege Escalation Detection")
        if cfg.get("enabled", True):
            phrases = (
                "privilege escalation", "granted administrator privileges",
                "elevated privileges", "run as administrator",
            )
            if any(p in details for p in phrases):
                aid = create_alert(
                    db,
                    "Privilege Escalation Detection",
                    cfg.get("severity", "high"),
                    f"Possible privilege escalation detected: {event.get('details')}",
                    username,
                    source_ip,
                    timestamp,
                    hostname=hostname,
                )
                if aid:
                    created.append(aid)

    # --- Rule: Suspicious Process Execution ---
    if event_type == "process_started":
        cfg = get_rule_config(db, "Suspicious Process Execution")
        if cfg.get("enabled", True):
            suspicious = (
                "mimikatz", "psexec", "powershell.exe -enc", "certutil",
                "bitsadmin", "mshta", "regsvr32", "rundll32",
            )
            proc = (event.get("process_name") or "").lower()
            if any(s in details or s in proc for s in suspicious):
                aid = create_alert(
                    db,
                    "Suspicious Process Execution",
                    cfg.get("severity", "medium"),
                    f"Suspicious process detected: {event.get('details') or event.get('process_name')}",
                    username,
                    source_ip,
                    timestamp,
                    hostname=hostname,
                )
                if aid:
                    created.append(aid)

    # --- Rule: Port Scan Detection ---
    if event_type == "network_connection" and source_ip:
        cfg = get_rule_config(db, "Port Scan Detection")
        if cfg.get("enabled", True):
            cutoff = (event_time - timedelta(minutes=cfg["window"])).isoformat()
            distinct_ports = db.execute(
                """
                SELECT COUNT(DISTINCT destination_port) AS total FROM events
                WHERE event_type = 'network_connection'
                  AND source_ip = ?
                  AND timestamp >= ? AND timestamp <= ?
                """,
                (source_ip, cutoff, timestamp),
            ).fetchone()["total"]
            if distinct_ports >= cfg["threshold"]:
                aid = create_alert(
                    db,
                    "Port Scan Detection",
                    cfg.get("severity", "medium"),
                    f"Port scan pattern: {distinct_ports} distinct destination ports from {source_ip}.",
                    username,
                    source_ip,
                    timestamp,
                    hostname=hostname,
                    destination_ip=destination_ip,
                )
                if aid:
                    created.append(aid)

    # --- Rule: Suspicious DNS ---
    if event_type == "dns_query" and details:
        cfg = get_rule_config(db, "Suspicious DNS Activity")
        if cfg.get("enabled", True):
            suspicious_dns = ("malware", "phish", "badactor", "evil.", "suspicious", "c2.", "exfil")
            if any(s in details for s in suspicious_dns):
                aid = create_alert(
                    db,
                    "Suspicious DNS Activity",
                    cfg.get("severity", "medium"),
                    f"Suspicious DNS activity: {event.get('details')}",
                    username,
                    source_ip,
                    timestamp,
                    hostname=hostname,
                )
                if aid:
                    created.append(aid)

    # --- Rule: Firewall Anomaly ---
    if event_type == "firewall_block" and source_ip:
        cfg = get_rule_config(db, "Firewall Anomaly")
        if cfg.get("enabled", True):
            cutoff = (event_time - timedelta(minutes=cfg["window"])).isoformat()
            block_count = db.execute(
                """
                SELECT COUNT(*) AS total FROM events
                WHERE event_type = 'firewall_block'
                  AND source_ip = ?
                  AND timestamp >= ? AND timestamp <= ?
                """,
                (source_ip, cutoff, timestamp),
            ).fetchone()["total"]
            if block_count >= cfg["threshold"]:
                aid = create_alert(
                    db,
                    "Firewall Anomaly",
                    cfg.get("severity", "medium"),
                    f"Unusual volume of blocked connections ({block_count}) from {source_ip}.",
                    username,
                    source_ip,
                    timestamp,
                    hostname=hostname,
                )
                if aid:
                    created.append(aid)

    # --- Rule: Threat Intelligence IOC Match ---
    ti_cfg = get_rule_config(db, "Threat Intelligence IOC Match")
    if ti_cfg.get("enabled", True):
        try:
            indicators = db.execute(
                "SELECT id, indicator_type, value, threat_category, confidence FROM threat_indicators WHERE is_active = 1"
            ).fetchall()
            cand_values = {v.lower() for v in (source_ip, destination_ip, hostname) if v}
            for ind in indicators:
                val = (ind["value"] or "").strip()
                if not val:
                    continue
                val_low = val.lower()
                matched = val_low in cand_values or (details and val_low in details)
                if matched:
                    conf_sev = {"high": "critical", "medium": "high", "low": "medium"}.get(
                        (ind["confidence"] or "medium").lower(),
                        ti_cfg.get("severity", "critical"),
                    )
                    db.execute(
                        "UPDATE threat_indicators SET last_seen = ? WHERE id = ?",
                        (timestamp, ind["id"]),
                    )
                    aid = create_alert(
                        db,
                        "Threat Intelligence IOC Match",
                        conf_sev,
                        f"Event matched active {ind['indicator_type']} IOC '{val}'"
                        + (f" ({ind['threat_category']})" if ind["threat_category"] else ""),
                        username,
                        source_ip or val,
                        timestamp,
                        hostname=hostname,
                        destination_ip=destination_ip,
                    )
                    if aid:
                        created.append(aid)
        except Exception:
            pass

    return created
