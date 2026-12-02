import tempfile
from pathlib import Path
import unittest

from fastapi.testclient import TestClient

from app.core import database
from app import main


class MiniSiemApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_db_path = Path(self.temp_dir.name) / "test_siem.db"
        self.orig_db_path = database.DB_PATH
        self.orig_main_db_path = main.DB_PATH
        database.DB_PATH = self.test_db_path
        main.DB_PATH = self.test_db_path
        database.init_db()
        self.client = TestClient(main.app)

    def tearDown(self):
        database.DB_PATH = self.orig_db_path
        main.DB_PATH = self.orig_main_db_path
        self.temp_dir.cleanup()

    def test_health_and_seeded_resources(self):
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "ok")

        sources = self.client.get("/log-sources")
        self.assertEqual(sources.status_code, 200)
        sources_data = sources.json()
        self.assertGreaterEqual(len(sources_data), 6)
        self.assertTrue(all(s["status"] == "connected" for s in sources_data))

        rules = self.client.get("/detection-rules")
        self.assertEqual(rules.status_code, 200)
        self.assertEqual(len(rules.json()), 11)

        playbooks = self.client.get("/playbooks")
        self.assertEqual(playbooks.status_code, 200)
        self.assertEqual(len(playbooks.json()), 5)

        labs = self.client.get("/labs")
        self.assertEqual(labs.status_code, 200)
        self.assertEqual(len(labs.json()), 5)

    def test_log_source_toggle_and_activity_tracking(self):
        sources = self.client.get("/log-sources").json()
        win = next(s for s in sources if s["source_type"] == "windows")

        tog = self.client.patch(f"/log-sources/{win['id']}/toggle")
        self.assertEqual(tog.status_code, 200)
        self.assertEqual(tog.json()["status"], "disconnected")

        conn_all = self.client.post("/log-sources/connect-all")
        self.assertEqual(conn_all.status_code, 200)
        self.assertTrue(all(s["status"] == "connected" for s in conn_all.json()))

        self.client.post("/simulator/run", json={"scenario": "port_scan"})
        updated = self.client.get("/log-sources").json()
        fw = next(s for s in updated if s["source_type"] == "firewall")
        self.assertGreaterEqual(fw["events_count"], 10)
        self.assertIsNotNone(fw["last_event_at"])

    def test_simulator_detection_alerts_incidents_and_notes(self):
        sim_res = self.client.post("/simulator/run", json={"scenario": "login_after_failures"})
        self.assertEqual(sim_res.status_code, 200)
        sim_data = sim_res.json()
        self.assertEqual(sim_data["events_created"], 6)
        self.assertGreaterEqual(sim_data["alerts_created"], 2)

        alerts_res = self.client.get("/alerts", params={"status": "open"})
        self.assertEqual(alerts_res.status_code, 200)
        alerts = alerts_res.json()
        self.assertGreaterEqual(len(alerts), 2)

        alert_id = alerts[0]["id"]
        ack_res = self.client.post(f"/alerts/{alert_id}/acknowledge")
        self.assertEqual(ack_res.status_code, 200)

        ack_list = self.client.get("/alerts", params={"status": "acknowledged"})
        self.assertEqual(ack_list.status_code, 200)
        self.assertTrue(any(a["id"] == alert_id for a in ack_list.json()))

        inc_res = self.client.post(f"/alerts/{alert_id}/create-incident")
        self.assertEqual(inc_res.status_code, 201)
        incident_id = inc_res.json()["id"]

        note_res = self.client.post(
            f"/incidents/{incident_id}/notes",
            json={"note": "Verified brute force from lab simulator", "author": "Analyst"},
        )
        self.assertEqual(note_res.status_code, 200)
        note_body = note_res.json()
        self.assertEqual(note_body["note"], "Verified brute force from lab simulator")
        self.assertEqual(note_body["incident_id"], incident_id)

    def test_no_duplicate_alerts_on_manual_ingest(self):
        for i in range(5):
            r = self.client.post(
                "/events",
                json={
                    "event_type": "failed_login",
                    "username": "alice",
                    "source_ip": "10.1.2.3",
                    "details": f"Attempt {i + 1}",
                },
            )
            self.assertEqual(r.status_code, 201)

        r_ok = self.client.post(
            "/events",
            json={
                "event_type": "successful_login",
                "username": "alice",
                "source_ip": "10.1.2.3",
                "details": "Success",
            },
        )
        self.assertEqual(r_ok.status_code, 201)

        alerts = self.client.get("/alerts").json()
        rule_names = [a["rule_name"] for a in alerts]
        self.assertEqual(rule_names.count("Repeated Failed Logins"), 1)
        self.assertEqual(rule_names.count("Successful Login After Failures"), 1)
        self.assertEqual(len(alerts), 2)

    def test_endpoints_ti_cases_vulns_and_reports(self):
        ep = self.client.post("/endpoints", json={"hostname": "WS-TEST-01", "ip_address": "10.0.0.5", "os_type": "windows"})
        self.assertEqual(ep.status_code, 201)

        ti = self.client.post("/threat-indicators", json={"indicator_type": "ip", "value": "10.0.0.5", "confidence": "high"})
        self.assertEqual(ti.status_code, 201)

        case = self.client.post("/cases", json={"title": "Test Case Investigation", "severity": "high"})
        self.assertEqual(case.status_code, 201)

        vuln = self.client.post("/vulnerabilities", json={"cve_id": "CVE-2025-0001", "title": "Sample Vuln", "cvss_score": 8.1})
        self.assertEqual(vuln.status_code, 201)
        self.assertEqual(vuln.json()["severity"], "high")

        summary = self.client.get("/reports/summary")
        self.assertEqual(summary.status_code, 200)
        self.assertEqual(summary.json()["endpoints"], 1)

        csv_res = self.client.get("/reports/export/csv")
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("text/csv", csv_res.headers["content-type"])

        # Case workflow: note, link, status
        cid = case.json()["id"]
        self.assertEqual(self.client.post(f"/cases/{cid}/notes", json={"note": "Checked IOC"}).status_code, 201)
        self.assertEqual(self.client.post(f"/cases/{cid}/links", json={"link_type": "event", "link_id": 1}).status_code, 201)
        self.assertEqual(self.client.patch(f"/cases/{cid}/status?status=investigating").status_code, 200)

        # Vulnerability status + TI removal + rule toggle + playbook run/complete
        vid = vuln.json()["id"]
        self.assertEqual(self.client.patch(f"/vulnerabilities/{vid}/status?status=remediated").json()["status"], "remediated")
        ti_id = ti.json()["id"]
        self.assertEqual(self.client.delete(f"/threat-indicators/{ti_id}").status_code, 200)

        rule_id = self.client.get("/detection-rules").json()[0]["id"]
        self.assertFalse(self.client.patch(f"/detection-rules/{rule_id}/toggle").json()["enabled"])
        self.assertTrue(self.client.patch(f"/detection-rules/{rule_id}/toggle").json()["enabled"])

        pb_id = self.client.get("/playbooks").json()[0]["id"]
        run_res = self.client.post(f"/playbooks/{pb_id}/run", json={"executed_by": "Tester"})
        self.assertEqual(run_res.status_code, 201)
        run_id = run_res.json()["id"]
        self.assertEqual(self.client.post(f"/playbooks/runs/{run_id}/complete").json()["status"], "completed")

    def test_advanced_ioc_correlation_search_analytics_audit_and_labs(self):
        # Add IOC and ingest matching event -> triggers Threat Intelligence IOC Match
        ti = self.client.post("/threat-indicators", json={"indicator_type": "ip", "value": "198.51.100.77", "confidence": "high"})
        self.assertEqual(ti.status_code, 201)

        ev = self.client.post("/events", json={
            "event_type": "network_connection",
            "source_ip": "198.51.100.77",
            "hostname": "WS-HUNT-01",
            "details": "Outbound C2 beacon",
        })
        self.assertEqual(ev.status_code, 201)

        alerts = self.client.get("/alerts").json()
        self.assertTrue(any(a["rule_name"] == "Threat Intelligence IOC Match" and a["severity"] == "critical" for a in alerts))

        # Server-side multi-filter search
        search_res = self.client.get("/events/search", params={"q": "198.51.100.77", "event_type": "network_connection"})
        self.assertEqual(search_res.status_code, 200)
        self.assertEqual(len(search_res.json()), 1)

        # Analytics overview + MITRE ATT&CK mapping
        anl = self.client.get("/analytics/overview")
        self.assertEqual(anl.status_code, 200)
        self.assertTrue(len(anl.json()["top_source_ips"]) >= 1)
        self.assertTrue(any(m["technique_id"] == "T1071" for m in anl.json()["mitre_techniques"]))

        # JSON event export
        exp_json = self.client.get("/events/export/json")
        self.assertEqual(exp_json.status_code, 200)
        self.assertIn("application/json", exp_json.headers["content-type"])

        # Rule threshold tuning
        rule_id = self.client.get("/detection-rules").json()[0]["id"]
        upd = self.client.patch(f"/detection-rules/{rule_id}", json={"threshold": 7, "time_window_minutes": 10})
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["threshold"], 7)

        # Endpoint status toggle
        ep = self.client.post("/endpoints", json={"hostname": "WS-HUNT-01", "ip_address": "10.0.0.9"}).json()
        ep_upd = self.client.patch(f"/endpoints/{ep['id']}/status", json={"status": "offline"})
        self.assertEqual(ep_upd.status_code, 200)
        self.assertEqual(ep_upd.json()["status"], "offline")

        # Lab progress
        lab_id = self.client.get("/labs").json()[0]["id"]
        prog = self.client.post(f"/labs/{lab_id}/progress", json={"status": "completed"})
        self.assertEqual(prog.status_code, 200)
        self.assertEqual(prog.json()["status"], "completed")

        # Audit logs recorded
        aud = self.client.get("/audit-logs").json()
        self.assertGreaterEqual(len(aud), 3)

        # Incident local MITRE triage analysis (zero API keys) + PDF export
        ioc_alert_id = next(a["id"] for a in alerts if a["rule_name"] == "Threat Intelligence IOC Match")
        inc = self.client.post(f"/alerts/{ioc_alert_id}/create-incident").json()
        ai_res = self.client.post(f"/incidents/{inc['id']}/ai-analysis")
        self.assertEqual(ai_res.status_code, 200)
        analysis = ai_res.json()["analysis"]
        self.assertIn("T1071", analysis["incident_summary"])
        self.assertGreaterEqual(analysis["risk_score"], 75)

        pdf_res = self.client.get(f"/incidents/{inc['id']}/report")
        self.assertEqual(pdf_res.status_code, 200)
        self.assertTrue(pdf_res.content.startswith(b"%PDF"))

        # Bulk resolve remaining open alerts
        bulk_res = self.client.post("/alerts/bulk-resolve")
        self.assertEqual(bulk_res.status_code, 200)
        self.assertEqual(len(self.client.get("/alerts", params={"status": "open"}).json()), 0)


if __name__ == "__main__":
    unittest.main()
