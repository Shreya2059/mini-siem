"""
SOC Sentinel – 100% Local Intelligent Triage & MITRE ATT&CK Analyzer.
Runs completely offline with zero external API keys required.
"""

from __future__ import annotations

MITRE_RULE_MAP = {
    "Repeated Failed Logins": {
        "technique_id": "T1110.001",
        "technique": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "steps": [
            "Check SIEM Search for all failed_login events from the source IP over the past 24 hours.",
            "Verify whether any successful_login followed the brute-force burst for the target user.",
            "Inspect source IP reputation in Threat Intelligence and flag if external/unauthorized.",
        ],
        "actions": [
            "Recommend temporary account lockout or MFA challenge for targeted account(s) (human approval required).",
            "Recommend rate-limiting or blocking persistent offending external IP at perimeter firewall (human approval required).",
        ],
    },
    "Password Spraying Detection": {
        "technique_id": "T1110.003",
        "technique": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
        "steps": [
            "List every distinct username targeted by this source IP in SIEM Search.",
            "Confirm if any sprayed account logged in successfully from the same IP or subnet.",
            "Check if the source IP matches an active Threat Intelligence IOC.",
        ],
        "actions": [
            "Recommend alerting targeted users and enforcing MFA / password hygiene checks (human approval required).",
            "Add confirmed malicious source IP to Threat Intelligence IOCs for ongoing monitoring.",
        ],
    },
    "Successful Login After Failures": {
        "technique_id": "T1078",
        "technique": "Valid Accounts",
        "tactic": "Initial Access",
        "steps": [
            "Compare the successful login timestamp and host against preceding failed attempts.",
            "Verify with the account owner whether the login (location, time, host) was legitimate.",
            "Audit process_started, file_modified, and network_connection events on that host after login.",
        ],
        "actions": [
            "Recommend immediate session revocation and credential rotation if login is unverified (human approval required).",
            "Escalate host for endpoint forensic review if post-login anomalies exist.",
        ],
    },
    "Privilege Escalation Detection": {
        "technique_id": "T1068",
        "technique": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "steps": [
            "Inspect the elevated process name, parent process, and user context in SIEM Search.",
            "Verify whether the elevation occurred during an approved maintenance window.",
            "Check for subsequent sensitive file modifications or suspicious child processes on the same host.",
        ],
        "actions": [
            "Recommend auditing local administrator group membership on the affected host (human approval required).",
            "Recommend isolating the endpoint if unauthorized elevation is confirmed (human approval required).",
        ],
    },
    "Sensitive File Modification": {
        "technique_id": "T1565.001",
        "technique": "Data Manipulation: Stored Data Manipulation",
        "tactic": "Impact",
        "steps": [
            "Identify the exact file path modified (e.g., SAM, /etc/passwd, /etc/shadow, hosts, system DLL).",
            "Check file integrity checksums and correlate with the user session that performed the write.",
            "Review recent process_started events on the same hostname.",
        ],
        "actions": [
            "Recommend restoring the critical system file from a verified known-good backup (human approval required).",
            "Recommend preserving forensic logs and snapshot before remediation.",
        ],
    },
    "Suspicious Process Execution": {
        "technique_id": "T1059",
        "technique": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "steps": [
            "Inspect the full command line (e.g., encoded PowerShell, certutil, mimikatz, psexec) and host.",
            "Check Endpoint Security for asset ownership and current online/offline state.",
            "Look for outbound network connections or DNS queries immediately following execution.",
        ],
        "actions": [
            "Recommend host containment / endpoint isolation pending malware triage (human approval required).",
            "Collect process memory/binary hash and add confirmed malicious hashes to Threat Intelligence.",
        ],
    },
    "Port Scan Detection": {
        "technique_id": "T1046",
        "technique": "Network Service Discovery",
        "tactic": "Discovery",
        "steps": [
            "Open Network Watch to inspect the targeted destination IP and port range.",
            "Determine whether the source IP is an authorized vulnerability scanner or an unknown host.",
            "Check Firewall Logs for any allowed connections following the scan.",
        ],
        "actions": [
            "Recommend blocking unapproved scanning source IP at internal/perimeter firewall (human approval required).",
            "Verify exposed services on scanned destination ports against Vulnerability Management.",
        ],
    },
    "Suspicious DNS Activity": {
        "technique_id": "T1071.004",
        "technique": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "steps": [
            "Extract queried domain(s) from SIEM Search and check against Threat Intelligence IOCs.",
            "Inspect the requesting host for suspicious processes or malware indicators.",
            "Check Network Watch for outbound connections to IPs associated with the queried domain.",
        ],
        "actions": [
            "Recommend DNS sinkholing or blocking the suspicious domain on internal resolvers (human approval required).",
            "Add newly observed malicious domains to Threat Intelligence IOCs.",
        ],
    },
    "Firewall Anomaly": {
        "technique_id": "T1595",
        "technique": "Active Scanning",
        "tactic": "Reconnaissance",
        "steps": [
            "Review denied connection bursts in Network Watch filtered by 'Denied / Blocked'.",
            "Identify targeted ports (e.g., 22, 3389, 445, 1433) and source IP origin.",
            "Correlate source IP with authentication logs to verify no traffic bypassed controls.",
        ],
        "actions": [
            "Recommend adding source IP to perimeter blocklist if external and persistent (human approval required).",
        ],
    },
    "Unauthorized Account Change": {
        "technique_id": "T1136",
        "technique": "Create Account",
        "tactic": "Persistence",
        "steps": [
            "Confirm who initiated the account or privilege change and via which host.",
            "Check ticket/change-management records for authorization.",
        ],
        "actions": [
            "Recommend disabling unauthorized accounts and reviewing IAM/AD audit logs (human approval required).",
        ],
    },
    "Threat Intelligence IOC Match": {
        "technique_id": "T1071",
        "technique": "Application Layer Protocol (Known IOC)",
        "tactic": "Command and Control",
        "steps": [
            "Inspect the matched IOC indicator type, confidence, and category in Threat Intelligence.",
            "Pivot in SIEM Search on the matched IP/domain/host to scope all affected systems.",
            "Check linked endpoint status and recent process/network telemetry.",
        ],
        "actions": [
            "Recommend immediate containment of affected endpoints and perimeter blocking of the IOC (human approval required).",
            "Open or link a Case in Case Management to preserve full evidence.",
        ],
    },
}


def map_rule_to_mitre(rule_name: str | None) -> dict | None:
    if not rule_name:
        return None
    if rule_name in MITRE_RULE_MAP:
        entry = MITRE_RULE_MAP[rule_name]
        return {
            "rule_name": rule_name,
            "technique_id": entry["technique_id"],
            "technique": entry["technique"],
            "tactic": entry["tactic"],
        }
    low = rule_name.lower()
    if "spray" in low:
        return {"rule_name": rule_name, **MITRE_RULE_MAP["Password Spraying Detection"]}
    if "failed" in low:
        return {"rule_name": rule_name, **MITRE_RULE_MAP["Repeated Failed Logins"]}
    if "port scan" in low:
        return {"rule_name": rule_name, **MITRE_RULE_MAP["Port Scan Detection"]}
    if "dns" in low:
        return {"rule_name": rule_name, **MITRE_RULE_MAP["Suspicious DNS Activity"]}
    if "privilege" in low:
        return {"rule_name": rule_name, **MITRE_RULE_MAP["Privilege Escalation Detection"]}
    if "file" in low:
        return {"rule_name": rule_name, **MITRE_RULE_MAP["Sensitive File Modification"]}
    return None


def analyze_incident(incident_data: dict) -> dict:
    """
    Perform 100% local SOC triage & MITRE ATT&CK risk analysis without any external API keys.
    Returns structured incident analysis compatible with incident history and PDF reporting.
    """
    incident = incident_data.get("incident", {})
    alerts = incident_data.get("linked_alerts", [])
    related_events_count = incident_data.get("related_events_count", 0)
    ioc_matches_count = incident_data.get("ioc_matches_count", 0)

    severity = (incident.get("severity") or "Medium").lower()
    base_scores = {"critical": 80, "high": 65, "medium": 45, "low": 25}
    risk_score = base_scores.get(severity, 45)

    # Dynamic risk amplification based on observed evidence
    if alerts:
        risk_score += min(len(alerts) * 5, 15)
    if any((a.get("severity") or "").lower() == "critical" for a in alerts):
        risk_score += 8
    if ioc_matches_count > 0:
        risk_score += min(ioc_matches_count * 6, 12)
    if related_events_count >= 5:
        risk_score += 5

    rules = sorted({a.get("rule_name") for a in alerts if a.get("rule_name")})
    ips = sorted({a.get("source_ip") for a in alerts if a.get("source_ip")})
    users = sorted({a.get("username") for a in alerts if a.get("username")})

    # Multi-stage kill-chain escalation bonus (e.g., failed logins -> successful login or exec)
    rule_set_lower = " ".join(r.lower() for r in rules)
    if ("failed" in rule_set_lower and "successful" in rule_set_lower) or (
        "privilege" in rule_set_lower and "file" in rule_set_lower
    ):
        risk_score += 7

    risk_score = max(0, min(99, int(risk_score)))

    mitre_tags = []
    steps: list[str] = []
    actions: list[str] = []
    seen_steps = set()
    seen_actions = set()

    for rname in rules:
        mapped = map_rule_to_mitre(rname)
        if mapped:
            mitre_tags.append(f"{mapped['technique_id']} ({mapped['technique']} / {mapped['tactic']})")
            key = mapped["rule_name"]
            if key in MITRE_RULE_MAP:
                for st in MITRE_RULE_MAP[key]["steps"]:
                    if st not in seen_steps:
                        seen_steps.add(st)
                        steps.append(st)
                for act in MITRE_RULE_MAP[key]["actions"]:
                    if act not in seen_actions:
                        seen_actions.add(act)
                        actions.append(act)

    if not steps:
        steps = [
            f"Review SIEM Search logs for source IP(s): {', '.join(ips[:4])}" if ips else "Review SIEM Search events around the incident creation timestamp.",
            f"Verify authentication and endpoint activity for user(s): {', '.join(users[:4])}" if users else "Identify affected user accounts and hostnames from event telemetry.",
            "Cross-check all observed IPs, domains, and hosts against Threat Intelligence IOCs.",
        ]

    if not actions:
        actions = [
            "Escalate findings to Tier-2 SOC analyst for containment approval (no automated actions executed).",
            "Document investigation findings in Incident Notes and link supporting evidence.",
        ]

    summary_parts = [
        f"Incident '{incident.get('title', 'Untitled')}' ({incident.get('severity', 'Medium')} severity, status: {incident.get('status', 'New')})."
    ]
    if alerts:
        summary_parts.append(f"Correlated with {len(alerts)} alert(s): {', '.join(rules[:4])}.")
    else:
        summary_parts.append("No linked alerts recorded yet.")
    if mitre_tags:
        summary_parts.append(f"MITRE ATT&CK mapping: {'; '.join(mitre_tags[:3])}.")
    if ips:
        summary_parts.append(f"Source IP(s): {', '.join(ips[:4])}.")
    if users:
        summary_parts.append(f"User(s): {', '.join(users[:4])}.")
    if ioc_matches_count:
        summary_parts.append(f"Matched {ioc_matches_count} active Threat Intelligence IOC(s).")

    confidence = "High" if (len(alerts) >= 2 or ioc_matches_count > 0) else ("Medium" if alerts else "Low")

    severity_explanation = (
        f"Local SOC Risk Score {risk_score}/100 derived from incident severity '{incident.get('severity', 'Medium')}', "
        f"{len(alerts)} linked alert(s), {related_events_count} related telemetry event(s), and "
        f"{ioc_matches_count} active IOC match(es). "
        + (f"Mapped MITRE ATT&CK technique(s): {', '.join(mitre_tags)}." if mitre_tags else "No specific MITRE rule mapping matched; general triage steps generated.")
    )

    return {
        "incident_summary": " ".join(summary_parts),
        "risk_score": risk_score,
        "severity_explanation": severity_explanation,
        "investigation_steps": steps[:6],
        "recommended_actions": actions[:5],
        "confidence": confidence,
    }
