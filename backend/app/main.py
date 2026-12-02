from contextlib import closing
from datetime import datetime, timezone
import json
import sqlite3
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.collectors.lab_simulator import list_scenarios, run_scenario
from app.core.database import DB_PATH, add_audit_log, get_db, init_db
from app.detection.engine import run_detection
from app.services.ai_service import analyze_incident, map_rule_to_mitre
from app.services.report_service import generate_incident_pdf

app = FastAPI(
    title="SOC Sentinel – Advanced SIEM & Cybersecurity Operations Platform",
    version="1.0.0",
    description="Professional SOC platform for NIELIT cybersecurity education and security monitoring.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:5175",
        "http://127.0.0.1:5175",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def add_timeline_entry(
    db,
    incident_id: int,
    action: str,
    details: str = "",
    performed_by: str = "SOC Analyst",
):
    db.execute(
        """
        INSERT INTO incident_timeline
        (incident_id, action, details, performed_by, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            incident_id,
            action,
            details,
            performed_by,
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        ),
    )


init_db()


class EventIn(BaseModel):
    event_type: str = Field(max_length=64)
    username: str | None = Field(default=None, max_length=100)
    source_ip: str | None = Field(default=None, max_length=45)
    destination_ip: str | None = Field(default=None, max_length=45)
    hostname: str | None = Field(default=None, max_length=128)
    details: str | None = Field(default=None, max_length=2000)
    timestamp: datetime | None = None
    log_source: str | None = Field(default="manual", max_length=64)
    severity: str | None = Field(default="informational", max_length=32)
    origin: str | None = Field(default="real", max_length=32)
    process_name: str | None = Field(default=None, max_length=256)
    destination_port: int | None = None
    source_port: int | None = None
    protocol: str | None = Field(default=None, max_length=16)
    event_id_external: str | None = Field(default=None, max_length=64)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


@app.get("/health")
def health():
    return {"status": "ok", "service": "mini-siem"}


@app.get("/log-sources")
def list_log_sources():
    """Return configured data sources and their real connection status."""
    with closing(get_db()) as db:
        try:
            rows = db.execute(
                "SELECT id, name, source_type, status, host, last_event_at, events_count, updated_at FROM log_sources ORDER BY id"
            ).fetchall()
            return [dict(r) for r in rows]
        except Exception:
            # Table may not exist yet on older DBs
            return [
                {"name": "Windows Logs", "source_type": "windows", "status": "connected"},
                {"name": "Firewall Logs", "source_type": "firewall", "status": "connected"},
                {"name": "DNS Logs", "source_type": "dns", "status": "connected"},
                {"name": "EDR", "source_type": "edr", "status": "connected"},
                {"name": "CloudTrail", "source_type": "cloudtrail", "status": "connected"},
                {"name": "Linux Auth Logs", "source_type": "linux", "status": "connected"},
            ]


def _resolve_source_type(event_dict: dict) -> str | None:
    log_source = (event_dict.get("log_source") or "").lower()
    event_type = (event_dict.get("event_type") or "").lower()
    ext_id = str(event_dict.get("event_id_external") or "")

    for stype in ("windows", "firewall", "dns", "edr", "cloudtrail", "linux"):
        if stype in log_source:
            return stype
    if event_type == "firewall_block" or event_type == "network_connection":
        return "firewall"
    if event_type == "dns_query":
        return "dns"
    if event_type in ("process_started", "file_modified"):
        return "edr"
    if ext_id in ("4624", "4625") or event_type in ("failed_login", "successful_login"):
        return "windows"
    return None


def _record_log_source_activity(db, event_dict: dict, timestamp: str) -> None:
    stype = _resolve_source_type(event_dict)
    if not stype:
        return
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        db.execute(
            """
            UPDATE log_sources
            SET events_count = COALESCE(events_count, 0) + 1,
                last_event_at = ?,
                updated_at = ?,
                status = CASE WHEN status = 'not_configured' THEN 'connected' ELSE status END
            WHERE source_type = ?
            """,
            (timestamp, now, stype),
        )
    except Exception:
        pass


@app.patch("/log-sources/{source_id}/toggle")
def toggle_log_source(source_id: int):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        row = db.execute("SELECT * FROM log_sources WHERE id = ?", (source_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Log source not found")
        new_status = "disconnected" if row["status"] == "connected" else "connected"
        db.execute(
            "UPDATE log_sources SET status = ?, updated_at = ? WHERE id = ?",
            (new_status, now, source_id),
        )
        add_audit_log(db, "log_source_toggled", resource_type="log_source", resource_id=str(source_id), details=f"{row['name']} -> {new_status}")
        db.commit()
        updated = db.execute("SELECT * FROM log_sources WHERE id = ?", (source_id,)).fetchone()
        return dict(updated)


@app.post("/log-sources/connect-all")
def connect_all_log_sources():
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        db.execute(
            "UPDATE log_sources SET status = 'connected', updated_at = ?",
            (now,),
        )
        add_audit_log(db, "log_sources_connect_all", resource_type="log_source", details="Connected all data sources")
        db.commit()
        rows = db.execute(
            "SELECT id, name, source_type, status, host, last_event_at, events_count, updated_at FROM log_sources ORDER BY id"
        ).fetchall()
        return [dict(r) for r in rows]




@app.post("/events", status_code=201)
def ingest_event(event: EventIn):
    event_time = event.timestamp or utc_now()
    timestamp = normalize_timestamp(event_time)

    with closing(get_db()) as db:
        cursor = db.execute(
            """
            INSERT INTO events (
                timestamp, event_type, username, source_ip, details,
                hostname, destination_ip, log_source, severity, origin,
                process_name, destination_port, source_port, protocol, event_id_external
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp, event.event_type, event.username, event.source_ip, event.details,
                getattr(event, "hostname", None),
                getattr(event, "destination_ip", None),
                getattr(event, "log_source", None) or "manual",
                getattr(event, "severity", None) or "informational",
                getattr(event, "origin", None) or "real",
                getattr(event, "process_name", None),
                getattr(event, "destination_port", None),
                getattr(event, "source_port", None),
                getattr(event, "protocol", None),
                getattr(event, "event_id_external", None),
            ),
        )
        event_id = cursor.lastrowid

        # Run modular detection engine
        event_dict = {
            "event_type": event.event_type,
            "username": event.username,
            "source_ip": event.source_ip,
            "details": event.details,
            "timestamp": timestamp,
            "hostname": getattr(event, "hostname", None),
            "destination_ip": getattr(event, "destination_ip", None),
            "process_name": getattr(event, "process_name", None),
            "log_source": getattr(event, "log_source", None) or "manual",
            "event_id_external": getattr(event, "event_id_external", None),
        }
        try:
            run_detection(db, event_dict)
        except Exception as det_err:
            print(f"[detection] error: {det_err}")

        _record_log_source_activity(db, event_dict, timestamp)
        db.commit()

    return {"message": "Event recorded", "event_id": event_id}


@app.get("/events")
def list_events(limit: int = 100):
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
    with closing(get_db()) as db:
        rows = db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]


@app.get("/events/search")
def search_events(
    q: str | None = None,
    event_type: str | None = None,
    severity: str | None = None,
    origin: str | None = None,
    source_ip: str | None = None,
    limit: int = 200,
):
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
    clauses = []
    params: list = []
    if q and q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(username LIKE ? OR source_ip LIKE ? OR event_type LIKE ? OR details LIKE ? OR hostname LIKE ? OR process_name LIKE ?)")
        params.extend([like, like, like, like, like, like])
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    if severity:
        clauses.append("LOWER(severity) = LOWER(?)")
        params.append(severity)
    if origin:
        clauses.append("origin = ?")
        params.append(origin)
    if source_ip:
        clauses.append("source_ip = ?")
        params.append(source_ip)

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with closing(get_db()) as db:
        rows = db.execute(
            f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [dict(row) for row in rows]


@app.get("/alerts")
def list_alerts(status: Literal["open", "acknowledged", "resolved", "closed"] | None = None):
    with closing(get_db()) as db:
        if status:
            rows = db.execute(
                "SELECT * FROM alerts WHERE status = ? ORDER BY id DESC", (status,)
            ).fetchall()
        else:
            rows = db.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
        return [dict(row) for row in rows]


@app.post("/alerts/{alert_id}/close")
def close_alert(alert_id: int):
    with closing(get_db()) as db:
        cursor = db.execute(
            "UPDATE alerts SET status = 'closed' WHERE id = ? AND status = 'open'",
            (alert_id,),
        )
        db.commit()
        if cursor.rowcount == 0:
            exists = db.execute("SELECT id FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not exists:
                raise HTTPException(status_code=404, detail="Alert not found")
            raise HTTPException(status_code=409, detail="Alert is already closed")
    return {"message": "Alert closed", "alert_id": alert_id}


@app.get("/stats")
def get_stats():
    with closing(get_db()) as db:
        event_count = db.execute("SELECT COUNT(*) AS total FROM events").fetchone()["total"]
        open_alerts = db.execute(
            "SELECT COUNT(*) AS total FROM alerts WHERE status = 'open'"
        ).fetchone()["total"]
        event_types = db.execute(
            "SELECT event_type, COUNT(*) AS total FROM events GROUP BY event_type"
        ).fetchall()
    return {
        "total_events": event_count,
        "open_alerts": open_alerts,
        "events_by_type": {row["event_type"]: row["total"] for row in event_types},
    }

@app.get("/incidents")
def list_incidents(status: Literal["New", "In Progress", "Resolved", "Closed"] | None = None):
    with closing(get_db()) as db:
        if status:
            rows = db.execute(
                "SELECT * FROM incidents WHERE status = ? ORDER BY id DESC",
                (status,),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM incidents ORDER BY id DESC"
            ).fetchall()

        return [dict(row) for row in rows]

class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    severity: Literal["Low", "Medium", "High", "Critical"] = "Medium"
    assigned_to: str | None = Field(default=None, max_length=100)


@app.post("/incidents", status_code=201)
def create_incident(incident: IncidentCreate):
    now = utc_now().isoformat()
    incident_key = f"INC-{utc_now().strftime('%Y%m%d%H%M%S%f')}"

    with closing(get_db()) as db:
        cursor = db.execute(
            """
            INSERT INTO incidents
                (incident_key, title, description, severity, status,
                 assigned_to, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'New', ?, ?, ?)
            """,
            (
                incident_key,
                incident.title,
                incident.description,
                incident.severity,
                incident.assigned_to,
                now,
                now,
            ),
        )
        db.commit()
        add_timeline_entry(
            db,
             cursor.lastrowid,
              "Incident Created",
               f"Incident '{incident.title}' was created with severity {incident.severity}.",
               "SOC Analyst",
        )
        db.commit()
        

        row = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()

        return dict(row)

class IncidentStatusUpdate(BaseModel):
    status: Literal["New", "In Progress", "Resolved", "Closed"]


@app.patch("/incidents/{incident_id}/status")
def update_incident_status(
    incident_id: int,
    update: IncidentStatusUpdate,
):
    now = utc_now().isoformat()

    with closing(get_db()) as db:
        row = db.execute(
            "SELECT id FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        if row is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

        resolved_at = now if update.status == "Resolved" else None
        previous = db.execute(
             "SELECT status FROM incidents WHERE id = ?",
              (incident_id,),
        ).fetchone()

        old_status=previous["status"]

        db.execute(
            """
            UPDATE incidents
            SET status = ?, updated_at = ?, resolved_at = ?
            WHERE id = ?
            """,
            (update.status, now, resolved_at, incident_id),
        )
        db.commit()
        add_timeline_entry(
            db,
              incident_id,
             "Status Changed",
             f"Status changed from {old_status} to {update.status}.",
             "SOC Analyst",
        )
        db.commit()

        updated = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        return dict(updated)

class LinkAlertRequest(BaseModel):
    alert_id: int = Field(gt=0)


@app.post("/incidents/{incident_id}/alerts/{alert_id}")
def link_alert_to_incident(incident_id: int, alert_id: int):
    now = utc_now().isoformat()

    with closing(get_db()) as db:
        incident = db.execute(
            "SELECT id FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

        alert = db.execute(
            "SELECT id FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()

        if alert is None:
            raise HTTPException(
                status_code=404,
                detail="Alert not found",
            )

        try:
            db.execute(
                """
                INSERT INTO incident_alerts
                    (incident_id, alert_id, linked_at)
                VALUES (?, ?, ?)
                """,
                (incident_id, alert_id, now),
            )
            db.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=409,
                detail="This alert is already linked to the incident",
            )

    return {
        "message": "Alert linked to incident successfully",
        "incident_id": incident_id,
        "alert_id": alert_id,
    }

class IncidentAssignmentUpdate(BaseModel):
    assigned_to: str | None = Field(default=None, max_length=100)


@app.patch("/incidents/{incident_id}/assign")
def assign_incident(
    incident_id: int,
    update: IncidentAssignmentUpdate,
):
    now = utc_now().isoformat()

    with closing(get_db()) as db:
        incident = db.execute(
            "SELECT id FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )
        
        previous = db.execute(
            "SELECT assigned_to FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        old_assignee = previous["assigned_to"]
        new_assignee = update.assigned_to


        db.execute(
            """
            UPDATE incidents
            SET assigned_to = ?, updated_at = ?
            WHERE id = ?
            """,
            (update.assigned_to, now, incident_id),
        )
        db.commit()
        
        if old_assignee != new_assignee:
            add_timeline_entry(
                db,
                incident_id,
                "Incident Assigned",
                f"Assignee changed from {old_assignee or 'Unassigned'} to {new_assignee or 'Unassigned'}.",
                "SOC Analyst",
            )
            db.commit()


        updated = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        return dict(updated)

class IncidentNoteCreate(BaseModel):
    note: str = Field(min_length=1, max_length=5000)
    author: str = Field(default="SOC Analyst", max_length=100)


@app.post("/incidents/{incident_id}/notes")
def add_incident_note(incident_id: int, note_data: IncidentNoteCreate):
    from datetime import datetime

    now = datetime.now().isoformat(timespec="seconds")

    with closing(get_db()) as db:
        incident = db.execute(
            "SELECT id FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")

        note_cursor = db.execute(
            """
            INSERT INTO incident_notes (incident_id, note, author, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (incident_id, note_data.note, note_data.author, now),
        )
        note_id = note_cursor.lastrowid
        db.commit()
        
        add_timeline_entry(
            db,
            incident_id,
            "Investigation Note Added",
            f"Investigation note added by {note_data.author}.",
            note_data.author,
        )
        db.commit()

        saved_note = db.execute(
            """
            SELECT id, incident_id, note, author, created_at
            FROM incident_notes
            WHERE id = ?
            """,
            (note_id,),
        ).fetchone()

        return dict(saved_note)


@app.get("/incidents/{incident_id}/notes")
def get_incident_notes(incident_id: int):
    with closing(get_db()) as db:
        incident = db.execute(
            "SELECT id FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")

        notes = db.execute(
            """
            SELECT id, incident_id, note, author, created_at
            FROM incident_notes
            WHERE incident_id = ?
            ORDER BY id DESC
            """,
            (incident_id,),
        ).fetchall()

        return [dict(note) for note in notes]

@app.get("/incidents/{incident_id}")
def get_incident_details(incident_id: int):
    with closing(get_db()) as db:
        incident = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

        alerts = db.execute(
            """
            SELECT a.*
            FROM alerts a
            JOIN incident_alerts ia ON ia.alert_id = a.id
            WHERE ia.incident_id = ?
            ORDER BY a.id DESC
            """,
            (incident_id,),
        ).fetchall()

        return {
            "incident": dict(incident),
            "alerts": [dict(alert) for alert in alerts],
        }

@app.post("/incidents/{incident_id}/ai-analysis")
async def analyze_incident_with_ai(incident_id: int):
    # Fetch incident and linked alerts from SQLite
    
    with closing(get_db()) as db:
        incident = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

        alerts = db.execute(
            """
            SELECT a.id, a.rule_name, a.severity, a.description,
                   a.username, a.source_ip, a.created_at, a.status
            FROM alerts a
            JOIN incident_alerts ia ON ia.alert_id = a.id
            WHERE ia.incident_id = ?
            ORDER BY a.id DESC
            """,
            (incident_id,),
        ).fetchall()

        alert_dicts = [dict(alert) for alert in alerts]
        ips = [a["source_ip"] for a in alert_dicts if a.get("source_ip")]
        users = [a["username"] for a in alert_dicts if a.get("username")]

        related_events_count = 0
        if ips or users:
            placeholders_ip = ",".join("?" for _ in ips)
            placeholders_u = ",".join("?" for _ in users)
            conds = []
            params = []
            if ips:
                conds.append(f"source_ip IN ({placeholders_ip})")
                params.extend(ips)
            if users:
                conds.append(f"username IN ({placeholders_u})")
                params.extend(users)
            related_events_count = db.execute(
                f"SELECT COUNT(*) AS c FROM events WHERE {' OR '.join(conds)}",
                params,
            ).fetchone()["c"]

        ioc_matches_count = 0
        if ips:
            placeholders_ip = ",".join("?" for _ in ips)
            ioc_matches_count = db.execute(
                f"SELECT COUNT(*) AS c FROM threat_indicators WHERE is_active = 1 AND value IN ({placeholders_ip})",
                ips,
            ).fetchone()["c"]

        incident_data = {
            "incident": dict(incident),
            "linked_alerts": alert_dicts,
            "related_events_count": related_events_count,
            "ioc_matches_count": ioc_matches_count,
        }

    try:
        analysis = await run_in_threadpool(
            analyze_incident,
            incident_data,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"AI analysis failed: {type(exc).__name__}: {exc}",
        )
    
    with closing(get_db()) as db:
        cursor = db.execute(
            """
            INSERT INTO ai_analysis_history (
                incident_id,
                incident_summary,
                risk_score,
                severity_explanation,
                investigation_steps,
                recommended_actions,
                confidence,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                analysis.get("incident_summary", ""),
                analysis["risk_score"],
                analysis.get("severity_explanation", ""),
                json.dumps(analysis.get("investigation_steps", [])),
                json.dumps(analysis.get("recommended_actions", [])),
                analysis.get("confidence", "Unknown"),
                datetime.now().isoformat(timespec="seconds"),
            ),
        )
        db.commit()

        history_id = cursor.lastrowid

    return {
        "incident_id": incident_id,
         "history_id": history_id,
        "analysis": analysis,
        "message": "AI incident analysis completed successfully",
    }

@app.get("/incidents/{incident_id}/ai-analysis-history")
def get_ai_analysis_history(incident_id: int):
    with closing(get_db()) as db:
        incident = db.execute(
            "SELECT id FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

        rows = db.execute(
            """
            SELECT *
            FROM ai_analysis_history
            WHERE incident_id = ?
            ORDER BY id DESC
            """,
            (incident_id,),
        ).fetchall()

        history = []

        for row in rows:
            item = dict(row)
            item["investigation_steps"] = json.loads(
                item["investigation_steps"] or "[]"
            )
            item["recommended_actions"] = json.loads(
                item["recommended_actions"] or "[]"
            )
            history.append(item)

        return history

@app.get("/incidents/{incident_id}/report")
async def download_incident_report(incident_id: int):
    with closing(get_db()) as db:
        incident = db.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,)
        ).fetchone()

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found."
            )

        alerts = db.execute(
            """
            SELECT a.*
            FROM alerts a
            JOIN incident_alerts ia ON ia.alert_id = a.id
            WHERE ia.incident_id = ?
            """,
            (incident_id,)
        ).fetchall()

        history = db.execute(
            """
            SELECT *
            FROM ai_analysis_history
            WHERE incident_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (incident_id,)
        ).fetchone()

    if history is None:
        raise HTTPException(
            status_code=404,
            detail="Generate AI analysis before downloading the report."
        )

    ai_analysis = dict(history)
    ai_analysis["investigation_steps"] = json.loads(
        ai_analysis.get("investigation_steps") or "[]"
    )
    ai_analysis["recommended_actions"] = json.loads(
        ai_analysis.get("recommended_actions") or "[]"
    )

    incident_data = {
        "incident": dict(incident),
        "linked_alerts": [dict(alert) for alert in alerts]
    }

    pdf_buffer = await run_in_threadpool(
        generate_incident_pdf,
        incident_data,
        ai_analysis
    )

    return StreamingResponse(
        pdf_buffer,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="SentinelSIEM_Incident_{incident_id}_Report.pdf"'
            )
        }
    )

@app.get("/incidents/{incident_id}/timeline")
def get_incident_timeline(incident_id: int):
    with closing(get_db()) as db:
        incident = db.execute(
            "SELECT id FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

        rows = db.execute(
            """
            SELECT id, incident_id, action, details,
                   performed_by, created_at
            FROM incident_timeline
            WHERE incident_id = ?
            ORDER BY id DESC
            """,
            (incident_id,),
        ).fetchall()

        return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# Lab Event Simulator (NIELIT practicals)
# ---------------------------------------------------------------------------

class SimulateRequest(BaseModel):
    scenario: str = Field(min_length=1, max_length=64)
    count: int | None = Field(default=None, ge=1, le=50)


@app.get("/simulator/scenarios")
def simulator_scenarios():
    """List available lab simulation scenarios."""
    return list_scenarios()


@app.post("/simulator/run")
def simulator_run(req: SimulateRequest):
    """
    Run a lab simulation scenario.
    Events are stored with origin='simulated' and detection rules are applied.
    """
    try:
        kwargs = {}
        if req.count is not None:
            # Only some generators accept count
            if req.scenario in ("failed_logins", "firewall_blocks", "suspicious_dns"):
                kwargs["count"] = req.count
            elif req.scenario == "password_spray":
                kwargs["user_count"] = req.count
            elif req.scenario == "port_scan":
                kwargs["port_count"] = req.count
        events = run_scenario(req.scenario, **kwargs)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    stored_ids = []
    alerts_created = 0

    with closing(get_db()) as db:
        for ev in events:
            ts = ev.get("timestamp") or datetime.now(timezone.utc).isoformat(timespec="seconds")
            cursor = db.execute(
                """
                INSERT INTO events (
                    timestamp, event_type, username, source_ip, details,
                    hostname, destination_ip, log_source, severity, origin,
                    process_name, destination_port, source_port, protocol, event_id_external
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    ev.get("event_type"),
                    ev.get("username"),
                    ev.get("source_ip"),
                    ev.get("details"),
                    ev.get("hostname"),
                    ev.get("destination_ip"),
                    ev.get("log_source", "lab_simulator"),
                    ev.get("severity", "informational"),
                    "simulated",
                    ev.get("process_name"),
                    ev.get("destination_port"),
                    ev.get("source_port"),
                    ev.get("protocol"),
                    ev.get("event_id_external"),
                ),
            )
            stored_ids.append(cursor.lastrowid)
            try:
                created = run_detection(db, {**ev, "timestamp": ts, "origin": "simulated"})
                alerts_created += len(created)
            except Exception as det_err:
                print(f"[detection] simulator error: {det_err}")
            _record_log_source_activity(db, ev, ts)
        add_audit_log(db, "simulator_run", resource_type="simulator", resource_id=req.scenario, details=f"events={len(stored_ids)}, alerts={alerts_created}")
        db.commit()

    return {
        "message": f"Scenario '{req.scenario}' executed",
        "events_created": len(stored_ids),
        "event_ids": stored_ids,
        "alerts_created": alerts_created,
        "origin": "simulated",
    }


# ---------------------------------------------------------------------------
# Alert management actions
# ---------------------------------------------------------------------------

class AlertAction(BaseModel):
    performed_by: str | None = Field(default="SOC Analyst", max_length=100)


@app.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: int, body: AlertAction | None = None):
    actor = (body.performed_by if body else None) or "SOC Analyst"
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        row = db.execute("SELECT id, status FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")
        db.execute(
            """
            UPDATE alerts
            SET status = 'acknowledged', acknowledged_at = ?, acknowledged_by = ?, updated_at = ?
            WHERE id = ?
            """,
            (now, actor, now, alert_id),
        )
        add_audit_log(db, "alert_acknowledged", actor=actor, resource_type="alert", resource_id=str(alert_id))
        db.commit()
    return {"message": "Alert acknowledged", "alert_id": alert_id, "status": "acknowledged"}


@app.post("/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: int, body: AlertAction | None = None):
    actor = (body.performed_by if body else None) or "SOC Analyst"
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        row = db.execute("SELECT id FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")
        db.execute(
            """
            UPDATE alerts
            SET status = 'resolved', resolved_at = ?, resolved_by = ?, updated_at = ?
            WHERE id = ?
            """,
            (now, actor, now, alert_id),
        )
        add_audit_log(db, "alert_resolved", actor=actor, resource_type="alert", resource_id=str(alert_id))
        db.commit()
    return {"message": "Alert resolved", "alert_id": alert_id, "status": "resolved"}


@app.post("/alerts/bulk-resolve")
def bulk_resolve_alerts(body: AlertAction | None = None):
    actor = (body.performed_by if body else None) or "SOC Analyst"
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        cursor = db.execute(
            """
            UPDATE alerts
            SET status = 'resolved', resolved_at = ?, resolved_by = ?, updated_at = ?
            WHERE status IN ('open', 'acknowledged')
            """,
            (now, actor, now),
        )
        resolved_count = cursor.rowcount
        add_audit_log(db, "alerts_bulk_resolved", actor=actor, resource_type="alert", details=f"Resolved {resolved_count} alert(s)")
        db.commit()
    return {"message": f"Resolved {resolved_count} alert(s)", "resolved_count": resolved_count}


@app.post("/alerts/{alert_id}/reopen")
def reopen_alert(alert_id: int):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        row = db.execute("SELECT id FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")
        db.execute(
            "UPDATE alerts SET status = 'open', updated_at = ? WHERE id = ?",
            (now, alert_id),
        )
        add_audit_log(db, "alert_reopened", resource_type="alert", resource_id=str(alert_id))
        db.commit()
    return {"message": "Alert reopened", "alert_id": alert_id, "status": "open"}


@app.post("/alerts/{alert_id}/create-incident", status_code=201)
def create_incident_from_alert(alert_id: int):
    """Automatically create an incident from a qualifying alert and link them."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        alert = db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found")
        alert = dict(alert)
        incident_key = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')}"
        title = f"Investigation: {alert.get('title') or alert.get('rule_name')}"
        severity_map = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
        sev = severity_map.get((alert.get("severity") or "medium").lower(), "Medium")
        cursor = db.execute(
            """
            INSERT INTO incidents
                (incident_key, title, description, severity, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'New', ?, ?)
            """,
            (
                incident_key,
                title,
                alert.get("description"),
                sev,
                now,
                now,
            ),
        )
        incident_id = cursor.lastrowid
        try:
            db.execute(
                "INSERT INTO incident_alerts (incident_id, alert_id, linked_at) VALUES (?, ?, ?)",
                (incident_id, alert_id, now),
            )
        except Exception:
            pass
        add_timeline_entry(
            db, incident_id, "Incident Created",
            f"Auto-created from alert #{alert_id}: {alert.get('rule_name')}",
            "SOC Sentinel",
        )
        # Mark alert as investigating
        db.execute(
            "UPDATE alerts SET status = 'acknowledged', acknowledged_at = ?, acknowledged_by = 'SOC Sentinel', updated_at = ? WHERE id = ?",
            (now, now, alert_id),
        )
        db.commit()
        row = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return dict(row)


# ---------------------------------------------------------------------------
# Endpoints & Network Watch
# ---------------------------------------------------------------------------

class EndpointIn(BaseModel):
    hostname: str = Field(min_length=1, max_length=128)
    ip_address: str | None = Field(default=None, max_length=45)
    os_type: str | None = Field(default=None, max_length=32)
    os_version: str | None = Field(default=None, max_length=64)
    tags: str | None = Field(default=None, max_length=256)


@app.get("/endpoints")
def list_endpoints():
    with closing(get_db()) as db:
        try:
            rows = db.execute("SELECT * FROM endpoints ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]
        except Exception:
            return []


@app.post("/endpoints", status_code=201)
def register_endpoint(body: EndpointIn):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        try:
            cursor = db.execute(
                """
                INSERT INTO endpoints (hostname, ip_address, os_type, os_version, status, last_seen, tags, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'online', ?, ?, ?, ?)
                """,
                (body.hostname, body.ip_address, body.os_type, body.os_version, now, body.tags, now, now),
            )
            add_audit_log(db, "endpoint_registered", resource_type="endpoint", resource_id=str(cursor.lastrowid), details=f"{body.hostname} ({body.ip_address or 'no IP'})")
            db.commit()
            row = db.execute("SELECT * FROM endpoints WHERE id = ?", (cursor.lastrowid,)).fetchone()
            return dict(row)
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))


class EndpointStatusIn(BaseModel):
    status: Literal["online", "offline", "unknown"]


@app.patch("/endpoints/{endpoint_id}/status")
def update_endpoint_status(endpoint_id: int, body: EndpointStatusIn):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        row = db.execute("SELECT id, hostname FROM endpoints WHERE id = ?", (endpoint_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        last_seen = now if body.status == "online" else None
        db.execute(
            "UPDATE endpoints SET status = ?, last_seen = COALESCE(?, last_seen), updated_at = ? WHERE id = ?",
            (body.status, last_seen, now, endpoint_id),
        )
        add_audit_log(db, "endpoint_status_updated", resource_type="endpoint", resource_id=str(endpoint_id), details=f"{row['hostname']} -> {body.status}")
        db.commit()
        return dict(db.execute("SELECT * FROM endpoints WHERE id = ?", (endpoint_id,)).fetchone())


@app.get("/network-events")
def list_network_events(limit: int = 100):
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
    with closing(get_db()) as db:
        # Prefer dedicated network_events table; also include network-like events from events table
        try:
            rows = db.execute(
                "SELECT * FROM network_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            result = [dict(r) for r in rows]
        except Exception:
            result = []
        # Supplement from events table
        extra = db.execute(
            """
            SELECT id, timestamp, source_ip, destination_ip, source_port, destination_port,
                   protocol, details, hostname, log_source, origin, event_type
            FROM events
            WHERE event_type IN ('network_connection', 'firewall_block', 'dns_query')
            ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        for r in extra:
            d = dict(r)
            d["action"] = "deny" if d.get("event_type") == "firewall_block" else "allow"
            result.append(d)
        return result[:limit]


@app.get("/detection-rules")
def list_detection_rules():
    with closing(get_db()) as db:
        try:
            rows = db.execute("SELECT * FROM detection_rules ORDER BY id").fetchall()
            return [dict(r) for r in rows]
        except Exception:
            return []


@app.patch("/detection-rules/{rule_id}/toggle")
def toggle_detection_rule(rule_id: int):
    with closing(get_db()) as db:
        row = db.execute("SELECT id, name, enabled FROM detection_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Rule not found")
        new_val = 0 if row["enabled"] else 1
        db.execute("UPDATE detection_rules SET enabled = ?, updated_at = ? WHERE id = ?",
                   (new_val, datetime.now(timezone.utc).isoformat(timespec="seconds"), rule_id))
        add_audit_log(db, "detection_rule_toggled", resource_type="detection_rule", resource_id=str(rule_id), details=f"{row['name']} -> {'enabled' if new_val else 'disabled'}")
        db.commit()
        return {"id": rule_id, "enabled": bool(new_val)}


class DetectionRuleUpdateIn(BaseModel):
    threshold: int | None = Field(default=None, ge=1, le=1000)
    time_window_minutes: int | None = Field(default=None, ge=1, le=1440)
    severity: Literal["low", "medium", "high", "critical"] | None = None
    enabled: bool | None = None


@app.patch("/detection-rules/{rule_id}")
def update_detection_rule(rule_id: int, body: DetectionRuleUpdateIn):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        row = db.execute("SELECT * FROM detection_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Rule not found")
        threshold = body.threshold if body.threshold is not None else row["threshold"]
        window = body.time_window_minutes if body.time_window_minutes is not None else row["time_window_minutes"]
        severity = body.severity if body.severity is not None else row["severity"]
        enabled = (1 if body.enabled else 0) if body.enabled is not None else row["enabled"]
        db.execute(
            """
            UPDATE detection_rules
            SET threshold = ?, time_window_minutes = ?, severity = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (threshold, window, severity, enabled, now, rule_id),
        )
        add_audit_log(
            db,
            "detection_rule_updated",
            resource_type="detection_rule",
            resource_id=str(rule_id),
            details=f"{row['name']}: threshold={threshold}, window={window}m, severity={severity}",
        )
        db.commit()
        return dict(db.execute("SELECT * FROM detection_rules WHERE id = ?", (rule_id,)).fetchone())


# ---------------------------------------------------------------------------
# Threat Intelligence
# ---------------------------------------------------------------------------

class ThreatIndicatorIn(BaseModel):
    indicator_type: str = Field(max_length=32)  # ip | domain | hash | url
    value: str = Field(min_length=1, max_length=512)
    threat_category: str | None = Field(default=None, max_length=64)
    confidence: str | None = Field(default="medium", max_length=16)
    source: str | None = Field(default="manual", max_length=128)
    description: str | None = Field(default=None, max_length=1000)


@app.get("/threat-indicators")
def list_threat_indicators():
    with closing(get_db()) as db:
        try:
            rows = db.execute(
                "SELECT * FROM threat_indicators WHERE is_active = 1 ORDER BY id DESC"
            ).fetchall()
            return [dict(r) for r in rows]
        except Exception:
            return []


@app.post("/threat-indicators", status_code=201)
def add_threat_indicator(body: ThreatIndicatorIn):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        try:
            cursor = db.execute(
                """
                INSERT INTO threat_indicators
                    (indicator_type, value, threat_category, confidence, source,
                     first_seen, last_seen, description, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    body.indicator_type, body.value, body.threat_category,
                    body.confidence or "medium", body.source or "manual",
                    now, now, body.description, now,
                ),
            )
            add_audit_log(db, "ioc_added", resource_type="threat_indicator", resource_id=str(cursor.lastrowid), details=f"{body.indicator_type}: {body.value}")
            db.commit()
            row = db.execute("SELECT * FROM threat_indicators WHERE id = ?", (cursor.lastrowid,)).fetchone()
            return dict(row)
        except Exception as e:
            if "UNIQUE" in str(e).upper():
                raise HTTPException(status_code=409, detail="Indicator already exists")
            raise HTTPException(status_code=400, detail=str(e))


@app.delete("/threat-indicators/{indicator_id}")
def deactivate_threat_indicator(indicator_id: int):
    with closing(get_db()) as db:
        row = db.execute("SELECT id, value FROM threat_indicators WHERE id = ?", (indicator_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Indicator not found")
        db.execute("UPDATE threat_indicators SET is_active = 0 WHERE id = ?", (indicator_id,))
        add_audit_log(db, "ioc_deactivated", resource_type="threat_indicator", resource_id=str(indicator_id), details=row["value"])
        db.commit()
    return {"message": "Indicator deactivated", "id": indicator_id}


@app.get("/threat-indicators/matches")
def threat_indicator_matches(limit: int = 50):
    """Match active IOCs against stored events (source_ip, details, hostname)."""
    with closing(get_db()) as db:
        try:
            indicators = db.execute(
                "SELECT * FROM threat_indicators WHERE is_active = 1"
            ).fetchall()
        except Exception:
            return []
        matches = []
        for ind in indicators:
            ind = dict(ind)
            val = ind["value"]
            # Match against events
            rows = db.execute(
                """
                SELECT id, timestamp, event_type, username, source_ip, hostname, details
                FROM events
                WHERE source_ip = ? OR details LIKE ? OR hostname = ?
                ORDER BY id DESC LIMIT 5
                """,
                (val, f"%{val}%", val),
            ).fetchall()
            for r in rows:
                matches.append({
                    "indicator": ind,
                    "event": dict(r),
                })
            if len(matches) >= limit:
                break
        return matches[:limit]


# ---------------------------------------------------------------------------
# Case Management
# ---------------------------------------------------------------------------

class CaseIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    severity: str | None = Field(default="medium", max_length=32)
    assigned_to: str | None = Field(default=None, max_length=100)


class CaseNoteIn(BaseModel):
    note: str = Field(min_length=1, max_length=5000)
    author: str | None = Field(default="SOC Analyst", max_length=100)


class CaseLinkIn(BaseModel):
    link_type: str = Field(max_length=32)  # alert | incident | event
    link_id: int


@app.get("/cases")
def list_cases():
    with closing(get_db()) as db:
        try:
            rows = db.execute("SELECT * FROM cases ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]
        except Exception:
            return []


@app.post("/cases", status_code=201)
def create_case(body: CaseIn):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    case_key = f"CASE-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    with closing(get_db()) as db:
        cursor = db.execute(
            """
            INSERT INTO cases (case_key, title, description, status, severity, assigned_to, created_by, created_at, updated_at)
            VALUES (?, ?, ?, 'open', ?, ?, 'SOC Analyst', ?, ?)
            """,
            (case_key, body.title, body.description, body.severity or "medium", body.assigned_to, now, now),
        )
        db.commit()
        row = db.execute("SELECT * FROM cases WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return dict(row)


@app.get("/cases/{case_id}")
def get_case(case_id: int):
    with closing(get_db()) as db:
        case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        notes = db.execute(
            "SELECT * FROM case_notes WHERE case_id = ? ORDER BY id DESC", (case_id,)
        ).fetchall()
        links = db.execute(
            "SELECT * FROM case_links WHERE case_id = ? ORDER BY id DESC", (case_id,)
        ).fetchall()
        return {
            "case": dict(case),
            "notes": [dict(n) for n in notes],
            "links": [dict(l) for l in links],
        }


@app.post("/cases/{case_id}/notes", status_code=201)
def add_case_note(case_id: int, body: CaseNoteIn):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        case = db.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        cursor = db.execute(
            "INSERT INTO case_notes (case_id, note, author, created_at) VALUES (?, ?, ?, ?)",
            (case_id, body.note, body.author or "SOC Analyst", now),
        )
        db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
        db.commit()
        row = db.execute("SELECT * FROM case_notes WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return dict(row)


@app.post("/cases/{case_id}/links", status_code=201)
def link_to_case(case_id: int, body: CaseLinkIn):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        case = db.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        cursor = db.execute(
            "INSERT INTO case_links (case_id, link_type, link_id, linked_at) VALUES (?, ?, ?, ?)",
            (case_id, body.link_type, body.link_id, now),
        )
        db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
        db.commit()
        return {"id": cursor.lastrowid, "case_id": case_id, "link_type": body.link_type, "link_id": body.link_id}


@app.patch("/cases/{case_id}/status")
def update_case_status(case_id: int, status: str = "open"):
    allowed = {"open", "investigating", "resolved", "closed"}
    if status not in allowed:
        raise HTTPException(status_code=400, detail=f"status must be one of {allowed}")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        case = db.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        closed_at = now if status in ("resolved", "closed") else None
        db.execute(
            "UPDATE cases SET status = ?, updated_at = ?, closed_at = ? WHERE id = ?",
            (status, now, closed_at, case_id),
        )
        db.commit()
        row = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        return dict(row)


# ---------------------------------------------------------------------------
# Playbooks
# ---------------------------------------------------------------------------

@app.get("/playbooks")
def list_playbooks():
    with closing(get_db()) as db:
        try:
            rows = db.execute(
                "SELECT * FROM playbooks WHERE is_active = 1 ORDER BY id"
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                try:
                    d["steps"] = json.loads(d.get("steps_json") or "[]")
                except Exception:
                    d["steps"] = []
                runs = db.execute(
                    "SELECT * FROM playbook_runs WHERE playbook_id = ? ORDER BY id DESC LIMIT 5",
                    (d["id"],),
                ).fetchall()
                d["recent_runs"] = [dict(run) for run in runs]
                result.append(d)
            return result
        except Exception:
            return []


@app.get("/playbooks/{playbook_id}")
def get_playbook(playbook_id: int):
    with closing(get_db()) as db:
        row = db.execute("SELECT * FROM playbooks WHERE id = ?", (playbook_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Playbook not found")
        d = dict(row)
        try:
            d["steps"] = json.loads(d.get("steps_json") or "[]")
        except Exception:
            d["steps"] = []
        runs = db.execute(
            "SELECT * FROM playbook_runs WHERE playbook_id = ? ORDER BY id DESC LIMIT 10",
            (playbook_id,),
        ).fetchall()
        d["recent_runs"] = [dict(r) for r in runs]
        return d


class PlaybookRunIn(BaseModel):
    related_alert_id: int | None = None
    related_incident_id: int | None = None
    executed_by: str | None = Field(default="SOC Analyst", max_length=100)


@app.post("/playbooks/{playbook_id}/run", status_code=201)
def run_playbook(playbook_id: int, body: PlaybookRunIn | None = None):
    """
    Start a playbook run (human-approved workflow).
    Does NOT automatically block accounts or IPs.
    """
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        pb = db.execute("SELECT * FROM playbooks WHERE id = ? AND is_active = 1", (playbook_id,)).fetchone()
        if not pb:
            raise HTTPException(status_code=404, detail="Playbook not found or inactive")
        body = body or PlaybookRunIn()
        cursor = db.execute(
            """
            INSERT INTO playbook_runs
                (playbook_id, related_alert_id, related_incident_id, status, started_at, executed_by, log_json)
            VALUES (?, ?, ?, 'running', ?, ?, ?)
            """,
            (
                playbook_id,
                body.related_alert_id,
                body.related_incident_id,
                now,
                body.executed_by or "SOC Analyst",
                json.dumps({"message": "Playbook started. Follow investigation steps manually. No automatic containment actions are taken."}),
            ),
        )
        db.commit()
        row = db.execute("SELECT * FROM playbook_runs WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return dict(row)


@app.post("/playbooks/runs/{run_id}/complete")
def complete_playbook_run(run_id: int):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        row = db.execute("SELECT id FROM playbook_runs WHERE id = ?", (run_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Playbook run not found")
        db.execute(
            "UPDATE playbook_runs SET status = 'completed', completed_at = ? WHERE id = ?",
            (now, run_id),
        )
        db.commit()
        return {"id": run_id, "status": "completed"}


# ---------------------------------------------------------------------------
# Vulnerability Management
# ---------------------------------------------------------------------------

class VulnerabilityIn(BaseModel):
    cve_id: str | None = Field(default=None, max_length=32)
    title: str = Field(min_length=3, max_length=300)
    description: str | None = Field(default=None, max_length=3000)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    severity: str | None = Field(default=None, max_length=32)
    affected_asset: str | None = Field(default=None, max_length=256)
    remediation: str | None = Field(default=None, max_length=2000)
    source: str | None = Field(default="manual", max_length=128)


@app.get("/vulnerabilities")
def list_vulnerabilities():
    with closing(get_db()) as db:
        try:
            rows = db.execute("SELECT * FROM vulnerabilities ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]
        except Exception:
            return []


@app.post("/vulnerabilities", status_code=201)
def add_vulnerability(body: VulnerabilityIn):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    # Auto severity from CVSS if not provided
    severity = body.severity
    if not severity and body.cvss_score is not None:
        s = body.cvss_score
        if s >= 9.0: severity = "critical"
        elif s >= 7.0: severity = "high"
        elif s >= 4.0: severity = "medium"
        else: severity = "low"
    severity = severity or "medium"
    with closing(get_db()) as db:
        cursor = db.execute(
            """
            INSERT INTO vulnerabilities
                (cve_id, title, description, cvss_score, severity, affected_asset,
                 status, remediation, discovered_at, updated_at, source)
            VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?)
            """,
            (
                body.cve_id, body.title, body.description, body.cvss_score,
                severity, body.affected_asset, body.remediation, now, now,
                body.source or "manual",
            ),
        )
        db.commit()
        row = db.execute("SELECT * FROM vulnerabilities WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return dict(row)


@app.patch("/vulnerabilities/{vuln_id}/status")
def update_vuln_status(vuln_id: int, status: str = "open"):
    allowed = {"open", "in_progress", "remediated", "accepted"}
    if status not in allowed:
        raise HTTPException(status_code=400, detail=f"status must be one of {allowed}")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        row = db.execute("SELECT id FROM vulnerabilities WHERE id = ?", (vuln_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Vulnerability not found")
        db.execute(
            "UPDATE vulnerabilities SET status = ?, updated_at = ? WHERE id = ?",
            (status, now, vuln_id),
        )
        db.commit()
        return dict(db.execute("SELECT * FROM vulnerabilities WHERE id = ?", (vuln_id,)).fetchone())


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

@app.get("/reports/summary")
def report_summary():
    """Aggregate security statistics from the database for reporting."""
    with closing(get_db()) as db:
        total_events = db.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
        total_alerts = db.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
        open_alerts = db.execute("SELECT COUNT(*) AS c FROM alerts WHERE status = 'open'").fetchone()["c"]
        total_incidents = db.execute("SELECT COUNT(*) AS c FROM incidents").fetchone()["c"]
        open_incidents = db.execute(
            "SELECT COUNT(*) AS c FROM incidents WHERE status NOT IN ('Resolved', 'Closed')"
        ).fetchone()["c"]
        events_by_type = {
            r["event_type"]: r["c"]
            for r in db.execute(
                "SELECT event_type, COUNT(*) AS c FROM events GROUP BY event_type"
            ).fetchall()
        }
        alerts_by_severity = {
            r["severity"]: r["c"]
            for r in db.execute(
                "SELECT severity, COUNT(*) AS c FROM alerts GROUP BY severity"
            ).fetchall()
        }
        simulated = db.execute(
            "SELECT COUNT(*) AS c FROM events WHERE origin = 'simulated'"
        ).fetchone()["c"]
        real_events = total_events - simulated
        try:
            endpoints = db.execute("SELECT COUNT(*) AS c FROM endpoints").fetchone()["c"]
        except Exception:
            endpoints = 0
        try:
            indicators = db.execute(
                "SELECT COUNT(*) AS c FROM threat_indicators WHERE is_active = 1"
            ).fetchone()["c"]
        except Exception:
            indicators = 0
        try:
            vulns = db.execute("SELECT COUNT(*) AS c FROM vulnerabilities").fetchone()["c"]
        except Exception:
            vulns = 0
        try:
            cases = db.execute("SELECT COUNT(*) AS c FROM cases").fetchone()["c"]
        except Exception:
            cases = 0

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "total_events": total_events,
        "real_events": real_events,
        "simulated_events": simulated,
        "total_alerts": total_alerts,
        "open_alerts": open_alerts,
        "total_incidents": total_incidents,
        "open_incidents": open_incidents,
        "events_by_type": events_by_type,
        "alerts_by_severity": alerts_by_severity,
        "endpoints": endpoints,
        "threat_indicators": indicators,
        "vulnerabilities": vulns,
        "cases": cases,
    }


@app.get("/reports/export/csv")
def export_alerts_csv():
    """Export alerts as CSV."""
    import csv
    import io
    with closing(get_db()) as db:
        rows = db.execute(
            "SELECT id, rule_name, title, severity, username, source_ip, created_at, status FROM alerts ORDER BY id"
        ).fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "rule_name", "title", "severity", "username", "source_ip", "created_at", "status"])
    for r in rows:
        writer.writerow([r["id"], r["rule_name"], r["title"], r["severity"], r["username"], r["source_ip"], r["created_at"], r["status"]])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="soc_sentinel_alerts.csv"'},
    )


# ---------------------------------------------------------------------------
# Advanced SOC Analytics, Audit Trail & NIELIT Lab Exercises
# ---------------------------------------------------------------------------

@app.get("/events/export/json")
def export_events_json(limit: int = 500):
    if not 1 <= limit <= 2000:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 2000")
    with closing(get_db()) as db:
        rows = db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        payload = json.dumps([dict(r) for r in rows], indent=2, default=str)
    return StreamingResponse(
        iter([payload]),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="soc_sentinel_events.json"'},
    )


@app.get("/analytics/overview")
def analytics_overview():
    """Return aggregated SOC analytics for charts and threat hunting widgets."""
    with closing(get_db()) as db:
        timeline_rows = db.execute(
            """
            SELECT substr(timestamp, 1, 10) AS day,
                   COUNT(*) AS events,
                   SUM(CASE WHEN origin = 'simulated' THEN 1 ELSE 0 END) AS simulated,
                   SUM(CASE WHEN COALESCE(origin, 'real') != 'simulated' THEN 1 ELSE 0 END) AS real
            FROM events
            GROUP BY day
            ORDER BY day DESC
            LIMIT 14
            """
        ).fetchall()
        timeline = [dict(r) for r in reversed(timeline_rows)]

        top_ips = [
            dict(r)
            for r in db.execute(
                """
                SELECT source_ip, COUNT(*) AS count
                FROM events
                WHERE source_ip IS NOT NULL AND source_ip != ''
                GROUP BY source_ip
                ORDER BY count DESC
                LIMIT 6
                """
            ).fetchall()
        ]

        top_users = [
            dict(r)
            for r in db.execute(
                """
                SELECT username, COUNT(*) AS count
                FROM events
                WHERE username IS NOT NULL AND username != ''
                GROUP BY username
                ORDER BY count DESC
                LIMIT 6
                """
            ).fetchall()
        ]

        top_rules = [
            dict(r)
            for r in db.execute(
                """
                SELECT rule_name, COUNT(*) AS count
                FROM alerts
                GROUP BY rule_name
                ORDER BY count DESC
                LIMIT 6
                """
            ).fetchall()
        ]

        top_ports = [
            dict(r)
            for r in db.execute(
                """
                SELECT destination_port AS port, COUNT(*) AS count
                FROM events
                WHERE destination_port IS NOT NULL
                GROUP BY destination_port
                ORDER BY count DESC
                LIMIT 8
                """
            ).fetchall()
        ]

        all_alert_rules = db.execute(
            "SELECT rule_name, COUNT(*) AS count FROM alerts GROUP BY rule_name ORDER BY count DESC"
        ).fetchall()
        mitre_hits = []
        for r in all_alert_rules:
            mapped = map_rule_to_mitre(r["rule_name"])
            if mapped:
                mitre_hits.append({**mapped, "count": r["count"]})

    return {
        "timeline": timeline,
        "top_source_ips": top_ips,
        "top_usernames": top_users,
        "top_alert_rules": top_rules,
        "top_ports": top_ports,
        "mitre_techniques": mitre_hits[:8],
    }


@app.get("/audit-logs")
def list_audit_logs(limit: int = 100):
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
    with closing(get_db()) as db:
        try:
            rows = db.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
        except Exception:
            return []


class LabProgressIn(BaseModel):
    status: Literal["not_started", "in_progress", "completed"]
    notes: str | None = Field(default=None, max_length=2000)


@app.get("/labs")
def list_labs():
    with closing(get_db()) as db:
        try:
            exercises = db.execute(
                "SELECT * FROM lab_exercises WHERE is_active = 1 ORDER BY id"
            ).fetchall()
            progress_rows = db.execute(
                "SELECT * FROM lab_progress ORDER BY id DESC"
            ).fetchall()
            latest_prog = {}
            for p in progress_rows:
                eid = p["exercise_id"]
                if eid not in latest_prog:
                    latest_prog[eid] = dict(p)
            result = []
            for ex in exercises:
                d = dict(ex)
                try:
                    d["steps"] = json.loads(d.get("steps_json") or "[]")
                except Exception:
                    d["steps"] = []
                d["progress"] = latest_prog.get(
                    d["id"],
                    {"status": "not_started", "notes": None, "completed_at": None},
                )
                result.append(d)
            return result
        except Exception:
            return []


@app.post("/labs/{exercise_id}/progress")
def update_lab_progress(exercise_id: int, body: LabProgressIn):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(get_db()) as db:
        ex = db.execute("SELECT id, title FROM lab_exercises WHERE id = ?", (exercise_id,)).fetchone()
        if not ex:
            raise HTTPException(status_code=404, detail="Lab exercise not found")
        existing = db.execute(
            "SELECT id, started_at FROM lab_progress WHERE exercise_id = ? ORDER BY id DESC LIMIT 1",
            (exercise_id,),
        ).fetchone()
        completed_at = now if body.status == "completed" else None
        if existing:
            started_at = existing["started_at"] or (now if body.status != "not_started" else None)
            db.execute(
                """
                UPDATE lab_progress
                SET status = ?, started_at = ?, completed_at = ?, notes = COALESCE(?, notes)
                WHERE id = ?
                """,
                (body.status, started_at, completed_at, body.notes, existing["id"]),
            )
        else:
            started_at = now if body.status != "not_started" else None
            db.execute(
                """
                INSERT INTO lab_progress (exercise_id, status, started_at, completed_at, notes)
                VALUES (?, ?, ?, ?, ?)
                """,
                (exercise_id, body.status, started_at, completed_at, body.notes),
            )
        add_audit_log(db, "lab_progress_updated", resource_type="lab_exercise", resource_id=str(exercise_id), details=f"{ex['title']} -> {body.status}")
        db.commit()
        return {"exercise_id": exercise_id, "status": body.status, "completed_at": completed_at}


