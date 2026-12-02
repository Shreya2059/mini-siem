"""
SOC Sentinel – Lab Event Simulator
Generates realistic security events for NIELIT practical exercises.
All events are clearly marked origin='simulated'.
"""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

# Realistic sample data for lab scenarios
USERNAMES = [
    "admin", "administrator", "root", "user1", "jsmith", "alice", "bob",
    "service_account", "backup_user", "testuser", "guest", "operator",
    "dbadmin", "webapp", "devops", "analyst", "intern", "contractor",
]

SOURCE_IPS = [
    "192.168.1.50", "192.168.1.75", "192.168.1.90", "192.168.1.100",
    "10.0.0.15", "10.0.0.22", "10.0.1.5", "172.16.0.8",
    "203.0.113.45", "198.51.100.23", "192.0.2.10",
]

HOSTNAMES = [
    "WS-FINANCE-01", "WS-HR-02", "SRV-DC-01", "SRV-WEB-02",
    "LAPTOP-DEV-03", "SRV-DB-01", "WS-ADMIN-01", "JUMP-HOST-01",
]

PROCESSES = [
    "powershell.exe", "cmd.exe", "wmic.exe", "net.exe", "whoami.exe",
    "mimikatz.exe", "psexec.exe", "rundll32.exe", "regsvr32.exe",
    "certutil.exe", "bitsadmin.exe", "mshta.exe",
]

SUSPICIOUS_DOMAINS = [
    "malware-c2.example.com", "phish-login.example.net",
    "update-check.badactor.org", "dns-tunnel.evil.io",
    "exfil-drop.suspicious.biz",
]

NORMAL_DOMAINS = [
    "google.com", "microsoft.com", "github.com", "office.com",
    "windows.update.com", "cloudflare.com",
]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def _pick(items: list) -> Any:
    return random.choice(items)


def simulate_failed_logins(
    count: int = 6,
    username: str | None = None,
    source_ip: str | None = None,
    spread_seconds: int = 120,
) -> list[dict]:
    """Generate repeated failed login events (brute-force style)."""
    username = username or _pick(USERNAMES)
    source_ip = source_ip or _pick(SOURCE_IPS)
    hostname = _pick(HOSTNAMES)
    base = _now() - timedelta(seconds=spread_seconds)
    events = []
    for i in range(count):
        ts = base + timedelta(seconds=(spread_seconds / max(count, 1)) * i)
        events.append({
            "event_type": "failed_login",
            "username": username,
            "source_ip": source_ip,
            "hostname": hostname,
            "details": f"Failed login attempt {i + 1}/{count} (simulated)",
            "timestamp": _iso(ts),
            "log_source": "lab_simulator",
            "severity": "medium",
            "origin": "simulated",
            "event_id_external": "4625",
        })
    return events


def simulate_password_spray(
    user_count: int = 6,
    source_ip: str | None = None,
    spread_seconds: int = 90,
) -> list[dict]:
    """Generate failed logins against many usernames from one IP."""
    source_ip = source_ip or _pick(SOURCE_IPS)
    users = random.sample(USERNAMES, min(user_count, len(USERNAMES)))
    base = _now() - timedelta(seconds=spread_seconds)
    events = []
    for i, user in enumerate(users):
        ts = base + timedelta(seconds=(spread_seconds / max(len(users), 1)) * i)
        events.append({
            "event_type": "failed_login",
            "username": user,
            "source_ip": source_ip,
            "hostname": _pick(HOSTNAMES),
            "details": f"Password spray attempt against {user} (simulated)",
            "timestamp": _iso(ts),
            "log_source": "lab_simulator",
            "severity": "medium",
            "origin": "simulated",
            "event_id_external": "4625",
        })
    return events


def simulate_successful_login_after_failures(
    username: str | None = None,
    source_ip: str | None = None,
) -> list[dict]:
    """Failed logins followed by a successful login."""
    events = simulate_failed_logins(count=5, username=username, source_ip=source_ip)
    last = events[-1]
    success_ts = datetime.fromisoformat(last["timestamp"]) + timedelta(seconds=15)
    events.append({
        "event_type": "successful_login",
        "username": last["username"],
        "source_ip": last["source_ip"],
        "hostname": last["hostname"],
        "details": "Successful login after repeated failures (simulated)",
        "timestamp": _iso(success_ts),
        "log_source": "lab_simulator",
        "severity": "high",
        "origin": "simulated",
        "event_id_external": "4624",
    })
    return events


def simulate_privilege_escalation() -> list[dict]:
    """Suspicious process with elevated privileges."""
    return [{
        "event_type": "process_started",
        "username": _pick(["administrator", "SYSTEM", "admin"]),
        "source_ip": _pick(SOURCE_IPS),
        "hostname": _pick(HOSTNAMES),
        "process_name": _pick(["powershell.exe", "cmd.exe", "wmic.exe"]),
        "details": "Process started with elevated privileges / privilege escalation (simulated)",
        "timestamp": _iso(_now()),
        "log_source": "lab_simulator",
        "severity": "high",
        "origin": "simulated",
    }]


def simulate_suspicious_process() -> list[dict]:
    """Known suspicious process execution."""
    proc = _pick(["mimikatz.exe", "psexec.exe", "powershell.exe -enc", "certutil.exe -urlcache"])
    return [{
        "event_type": "process_started",
        "username": _pick(USERNAMES),
        "source_ip": _pick(SOURCE_IPS),
        "hostname": _pick(HOSTNAMES),
        "process_name": proc.split()[0],
        "details": f"Suspicious process execution: {proc} (simulated)",
        "timestamp": _iso(_now()),
        "log_source": "lab_simulator",
        "severity": "high",
        "origin": "simulated",
    }]


def simulate_port_scan(
    source_ip: str | None = None,
    port_count: int = 12,
) -> list[dict]:
    """Multiple connection attempts to different ports."""
    source_ip = source_ip or _pick(SOURCE_IPS)
    dest_ip = _pick(["10.0.0.1", "192.168.1.1", "10.0.1.10"])
    ports = random.sample(range(20, 1024), min(port_count, 50))
    base = _now() - timedelta(seconds=30)
    events = []
    for i, port in enumerate(ports):
        ts = base + timedelta(seconds=i * 1.5)
        events.append({
            "event_type": "network_connection",
            "username": None,
            "source_ip": source_ip,
            "destination_ip": dest_ip,
            "destination_port": port,
            "source_port": random.randint(49152, 65535),
            "protocol": "TCP",
            "hostname": _pick(HOSTNAMES),
            "details": f"Connection attempt to port {port} (simulated port scan)",
            "timestamp": _iso(ts),
            "log_source": "lab_simulator",
            "severity": "medium",
            "origin": "simulated",
        })
    return events


def simulate_firewall_blocks(count: int = 8) -> list[dict]:
    """Blocked firewall traffic."""
    events = []
    base = _now() - timedelta(seconds=60)
    for i in range(count):
        ts = base + timedelta(seconds=i * 5)
        events.append({
            "event_type": "firewall_block",
            "username": None,
            "source_ip": _pick(SOURCE_IPS),
            "destination_ip": _pick(["10.0.0.1", "192.168.1.1"]),
            "destination_port": _pick([22, 23, 3389, 445, 1433, 3306]),
            "protocol": _pick(["TCP", "UDP"]),
            "hostname": _pick(HOSTNAMES),
            "details": f"Firewall blocked connection (simulated)",
            "timestamp": _iso(ts),
            "log_source": "lab_simulator",
            "severity": "low",
            "origin": "simulated",
        })
    return events


def simulate_suspicious_dns(count: int = 4) -> list[dict]:
    """DNS queries to suspicious domains."""
    events = []
    base = _now() - timedelta(seconds=40)
    for i in range(count):
        domain = _pick(SUSPICIOUS_DOMAINS)
        ts = base + timedelta(seconds=i * 8)
        events.append({
            "event_type": "dns_query",
            "username": _pick(USERNAMES),
            "source_ip": _pick(SOURCE_IPS),
            "hostname": _pick(HOSTNAMES),
            "details": f"DNS query to suspicious domain: {domain} (simulated)",
            "timestamp": _iso(ts),
            "log_source": "lab_simulator",
            "severity": "medium",
            "origin": "simulated",
        })
    return events


def simulate_malware_indicator() -> list[dict]:
    """Event resembling malware activity."""
    return [{
        "event_type": "process_started",
        "username": _pick(USERNAMES),
        "source_ip": _pick(SOURCE_IPS),
        "hostname": _pick(HOSTNAMES),
        "process_name": "svchost.exe",
        "details": "Suspicious process injection / malware indicator matched (simulated)",
        "timestamp": _iso(_now()),
        "log_source": "lab_simulator",
        "severity": "critical",
        "origin": "simulated",
    }]


def simulate_file_modification() -> list[dict]:
    """Sensitive system file modification."""
    path = _pick([
        r"C:\Windows\System32\drivers\etc\hosts",
        r"C:\Windows\System32\config\SAM",
        "/etc/passwd",
        "/etc/shadow",
        r"C:\Windows\System32\important.dll",
    ])
    return [{
        "event_type": "file_modified",
        "username": _pick(["administrator", "root", "SYSTEM"]),
        "source_ip": _pick(SOURCE_IPS),
        "hostname": _pick(HOSTNAMES),
        "details": f"Sensitive system path modified: {path} (simulated)",
        "timestamp": _iso(_now()),
        "log_source": "lab_simulator",
        "severity": "high",
        "origin": "simulated",
    }]


SCENARIOS = {
    "failed_logins": {
        "name": "Failed Login Attempts",
        "description": "Simulate multiple failed logins for one user (brute-force pattern)",
        "generator": simulate_failed_logins,
    },
    "password_spray": {
        "name": "Password Spraying",
        "description": "Simulate failed logins against many usernames from one IP",
        "generator": simulate_password_spray,
    },
    "login_after_failures": {
        "name": "Successful Login After Failures",
        "description": "Failed logins followed by a successful login",
        "generator": simulate_successful_login_after_failures,
    },
    "privilege_escalation": {
        "name": "Privilege Escalation",
        "description": "Process started with elevated privileges",
        "generator": simulate_privilege_escalation,
    },
    "suspicious_process": {
        "name": "Suspicious Process Execution",
        "description": "Known suspicious binary or command line",
        "generator": simulate_suspicious_process,
    },
    "port_scan": {
        "name": "Port Scan Activity",
        "description": "Multiple connection attempts to different ports",
        "generator": simulate_port_scan,
    },
    "firewall_blocks": {
        "name": "Firewall Blocked Traffic",
        "description": "Series of blocked firewall connections",
        "generator": simulate_firewall_blocks,
    },
    "suspicious_dns": {
        "name": "Suspicious DNS Activity",
        "description": "DNS queries to known-suspicious domains",
        "generator": simulate_suspicious_dns,
    },
    "malware_indicator": {
        "name": "Malware Indicator",
        "description": "Event matching a malware behavioral indicator",
        "generator": simulate_malware_indicator,
    },
    "file_modification": {
        "name": "Sensitive File Modification",
        "description": "Modification of critical system paths",
        "generator": simulate_file_modification,
    },
}


def list_scenarios() -> list[dict]:
    return [
        {"id": k, "name": v["name"], "description": v["description"]}
        for k, v in SCENARIOS.items()
    ]


def run_scenario(scenario_id: str, **kwargs) -> list[dict]:
    if scenario_id not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {scenario_id}")
    return SCENARIOS[scenario_id]["generator"](**kwargs)
