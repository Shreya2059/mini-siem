import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity, AlertTriangle, Bell, BookOpen, Briefcase, ChevronRight,
  FileText, LayoutDashboard, LoaderCircle, Network, Radio, RefreshCw,
  Search, Server, Settings, Shield, ShieldAlert, ShieldCheck, Siren,
  Target, Workflow, Zap,
} from "lucide-react";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import "./App.css";

const API = "http://127.0.0.1:8000";

function timeLabel(value) {
  if (!value) return "—";
  try {
    return new Date(value).toLocaleString([], {
      month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
    });
  } catch { return value; }
}

function severityClass(sev) {
  if (!sev) return "info";
  const s = sev.toLowerCase();
  if (s.includes("critical")) return "critical";
  if (s.includes("high")) return "high";
  if (s.includes("medium")) return "medium";
  if (s.includes("low")) return "low";
  return "info";
}

const MAIN_NAV = [
  { id: "Overview", label: "Overview", icon: LayoutDashboard },
  { id: "Real-time Monitor", label: "Real-time Monitor", icon: Radio },
  { id: "SIEM Search", label: "SIEM Search", icon: Search },
  { id: "Alerts", label: "Alerts", icon: Bell },
  { id: "Incidents", label: "Incidents", icon: Siren },
  { id: "Endpoint Security", label: "Endpoint Security", icon: Server },
  { id: "Network Watch", label: "Network Watch", icon: Network },
  { id: "Threat Intelligence", label: "Threat Intelligence", icon: Target },
  { id: "Vulnerability Management", label: "Vulnerability Management", icon: ShieldAlert },
  { id: "Case Management", label: "Case Management", icon: Briefcase },
  { id: "Reports", label: "Reports", icon: FileText },
  { id: "Playbooks", label: "Playbooks", icon: Workflow },
  { id: "Practical Lab", label: "Practical Lab", icon: BookOpen },
  { id: "Settings", label: "Settings", icon: Settings },
];

const TOP_NAV = ["Dashboard", "Alerts", "Incidents", "Threat Intelligence", "Reports", "Cases", "Playbooks"];

const SEVERITY_COLORS = {
  critical: "#ef4444", high: "#f97316", medium: "#eab308",
  low: "#22c55e", informational: "#38bdf8",
};

export default function App() {
  const [section, setSection] = useState("Overview");
  const [stats, setStats] = useState(null);
  const [events, setEvents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [logSources, setLogSources] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastRefresh, setLastRefresh] = useState(null);
  const [searchQ, setSearchQ] = useState("");
  const [simScenarios, setSimScenarios] = useState([]);
  const [simRunning, setSimRunning] = useState(null);
  const [simMessage, setSimMessage] = useState("");
  const [endpointsList, setEndpointsList] = useState([]);
  const [networkEvents, setNetworkEvents] = useState([]);
  const [detectionRules, setDetectionRules] = useState([]);
  const [actionBusy, setActionBusy] = useState(null);
  const [epForm, setEpForm] = useState({ hostname: "", ip_address: "", os_type: "windows" });
  const [threatIndicators, setThreatIndicators] = useState([]);
  const [tiMatches, setTiMatches] = useState([]);
  const [casesList, setCasesList] = useState([]);
  const [playbooksList, setPlaybooksList] = useState([]);
  const [tiForm, setTiForm] = useState({ indicator_type: "ip", value: "", threat_category: "", confidence: "medium", description: "" });
  const [caseForm, setCaseForm] = useState({ title: "", description: "", severity: "medium" });
  const [vulnList, setVulnList] = useState([]);
  const [reportSummary, setReportSummary] = useState(null);
  const [vulnForm, setVulnForm] = useState({ cve_id: "", title: "", cvss_score: "", severity: "medium", affected_asset: "" });
  const [monitorPaused, setMonitorPaused] = useState(false);
  const [alertFilter, setAlertFilter] = useState("all");
  const [incForm, setIncForm] = useState({ title: "", severity: "Medium", assigned_to: "", description: "" });
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [incDetail, setIncDetail] = useState({ incident: null, alerts: [], notes: [], timeline: [], aiHistory: [] });
  const [incNote, setIncNote] = useState("");
  const [incAssignee, setIncAssignee] = useState("");
  const [linkAlertId, setLinkAlertId] = useState("");
  const [aiBusy, setAiBusy] = useState(false);
  const [selectedCase, setSelectedCase] = useState(null);
  const [caseDetail, setCaseDetail] = useState({ case: null, notes: [], links: [] });
  const [caseNote, setCaseNote] = useState("");
  const [caseLinkForm, setCaseLinkForm] = useState({ link_type: "alert", link_id: "" });
  const [analytics, setAnalytics] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [labsList, setLabsList] = useState([]);
  const [searchFilters, setSearchFilters] = useState({ event_type: "", severity: "", origin: "" });
  const [serverSearchEvents, setServerSearchEvents] = useState(null);
  const [eventIngestForm, setEventIngestForm] = useState({
    event_type: "failed_login", username: "", source_ip: "", hostname: "", severity: "medium", details: "",
  });
  const [netActionFilter, setNetActionFilter] = useState("all");
  const [ruleEdits, setRuleEdits] = useState({});

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [statsRes, eventsRes, alertsRes, incidentsRes] = await Promise.all([
        fetch(`${API}/stats`).then((r) => r.json()),
        fetch(`${API}/events?limit=50`).then((r) => r.json()),
        fetch(`${API}/alerts`).then((r) => r.json()),
        fetch(`${API}/incidents`).then((r) => r.json()),
      ]);
      setStats(statsRes);
      setEvents(Array.isArray(eventsRes) ? eventsRes : []);
      setAlerts(Array.isArray(alertsRes) ? alertsRes : []);
      setIncidents(Array.isArray(incidentsRes) ? incidentsRes : []);
      setLastRefresh(new Date());
      try {
        const sc = await fetch(`${API}/simulator/scenarios`).then((r) => (r.ok ? r.json() : []));
        if (Array.isArray(sc)) setSimScenarios(sc);
      } catch { /* ignore */ }
      try {
        const [eps, net, rules] = await Promise.all([
          fetch(`${API}/endpoints`).then((r) => (r.ok ? r.json() : [])),
          fetch(`${API}/network-events?limit=50`).then((r) => (r.ok ? r.json() : [])),
          fetch(`${API}/detection-rules`).then((r) => (r.ok ? r.json() : [])),
        ]);
        if (Array.isArray(eps)) setEndpointsList(eps);
        if (Array.isArray(net)) setNetworkEvents(net);
        if (Array.isArray(rules)) setDetectionRules(rules);
      } catch { /* ignore */ }
      try {
        const [ti, tim, cases, pbs] = await Promise.all([
          fetch(`${API}/threat-indicators`).then((r) => (r.ok ? r.json() : [])),
          fetch(`${API}/threat-indicators/matches`).then((r) => (r.ok ? r.json() : [])),
          fetch(`${API}/cases`).then((r) => (r.ok ? r.json() : [])),
          fetch(`${API}/playbooks`).then((r) => (r.ok ? r.json() : [])),
        ]);
        if (Array.isArray(ti)) setThreatIndicators(ti);
        if (Array.isArray(tim)) setTiMatches(tim);
        if (Array.isArray(cases)) setCasesList(cases);
        if (Array.isArray(pbs)) setPlaybooksList(pbs);
      } catch { /* ignore */ }
      try {
        const [vulns, rpt, anl, aud, lbs] = await Promise.all([
          fetch(`${API}/vulnerabilities`).then((r) => (r.ok ? r.json() : [])),
          fetch(`${API}/reports/summary`).then((r) => (r.ok ? r.json() : null)),
          fetch(`${API}/analytics/overview`).then((r) => (r.ok ? r.json() : null)),
          fetch(`${API}/audit-logs?limit=50`).then((r) => (r.ok ? r.json() : [])),
          fetch(`${API}/labs`).then((r) => (r.ok ? r.json() : [])),
        ]);
        if (Array.isArray(vulns)) setVulnList(vulns);
        if (rpt) setReportSummary(rpt);
        if (anl) setAnalytics(anl);
        if (Array.isArray(aud)) setAuditLogs(aud);
        if (Array.isArray(lbs)) setLabsList(lbs);
      } catch { /* ignore */ }
      try {
        const ls = await fetch(`${API}/log-sources`).then((r) => (r.ok ? r.json() : null));
        if (Array.isArray(ls)) setLogSources(ls);
        else setLogSources([
          { name: "Windows Logs", source_type: "windows", status: "connected" },
          { name: "Firewall Logs", source_type: "firewall", status: "connected" },
          { name: "DNS Logs", source_type: "dns", status: "connected" },
          { name: "EDR", source_type: "edr", status: "connected" },
          { name: "CloudTrail", source_type: "cloudtrail", status: "connected" },
          { name: "Linux Auth Logs", source_type: "linux", status: "connected" },
        ]);
      } catch {
        setLogSources([
          { name: "Windows Logs", source_type: "windows", status: "not_configured" },
          { name: "Firewall Logs", source_type: "firewall", status: "not_configured" },
          { name: "DNS Logs", source_type: "dns", status: "not_configured" },
          { name: "EDR", source_type: "edr", status: "not_configured" },
          { name: "CloudTrail", source_type: "cloudtrail", status: "not_configured" },
        ]);
      }
    } catch {
      setError("Cannot reach backend. Is the API running on port 8000?");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
    if (monitorPaused) return undefined;
    const timer = setInterval(loadData, 30000);
    return () => clearInterval(timer);
  }, [loadData, monitorPaused]);

  const openAlerts = useMemo(() => alerts.filter((a) => a.status === "open"), [alerts]);
  const criticalAlerts = useMemo(
    () => alerts.filter((a) => {
      const s = (a.severity || "").toLowerCase();
      return s === "critical" || s === "high";
    }),
    [alerts]
  );
  const openIncidents = useMemo(
    () => incidents.filter((i) => !["Resolved", "Closed"].includes(i.status)),
    [incidents]
  );

  const severityDist = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
    alerts.forEach((a) => {
      const s = (a.severity || "informational").toLowerCase();
      if (s.includes("critical")) counts.critical++;
      else if (s.includes("high")) counts.high++;
      else if (s.includes("medium")) counts.medium++;
      else if (s.includes("low")) counts.low++;
      else counts.informational++;
    });
    return counts;
  }, [alerts]);

  const pieData = useMemo(
    () => Object.entries(severityDist)
      .filter(([, v]) => v > 0)
      .map(([k, v]) => ({ name: k, value: v, color: SEVERITY_COLORS[k] })),
    [severityDist]
  );
  const maxDist = Math.max(...Object.values(severityDist), 1);

  const filteredEvents = useMemo(() => {
    if (!searchQ.trim()) return events;
    const lower = searchQ.toLowerCase();
    return events.filter(
      (e) =>
        (e.username || "").toLowerCase().includes(lower) ||
        (e.source_ip || "").toLowerCase().includes(lower) ||
        (e.event_type || "").toLowerCase().includes(lower) ||
        (e.details || "").toLowerCase().includes(lower) ||
        (e.hostname || "").toLowerCase().includes(lower)
    );
  }, [searchQ, events]);

  
  
  async function alertAction(alertId, action) {
    setActionBusy(`${action}-${alertId}`);
    try {
      const res = await fetch(`${API}/alerts/${alertId}/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ performed_by: "SOC Analyst" }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Action failed");
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Action failed");
    } finally {
      setActionBusy(null);
    }
  }

  async function createIncidentFromAlert(alertId) {
    setActionBusy(`incident-${alertId}`);
    try {
      const res = await fetch(`${API}/alerts/${alertId}/create-incident`, { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to create incident");
      setSimMessage(`Incident ${data.incident_key} created from alert #${alertId}`);
      await loadData();
      setSection("Incidents");
    } catch (err) {
      setSimMessage(err.message || "Failed");
    } finally {
      setActionBusy(null);
    }
  }

  
  async function addThreatIndicator(e) {
    e.preventDefault();
    if (!tiForm.value.trim()) return;
    try {
      const res = await fetch(`${API}/threat-indicators`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(tiForm),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed");
      setTiForm({ indicator_type: "ip", value: "", threat_category: "", confidence: "medium", description: "" });
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to add indicator");
    }
  }

  
  async function addVulnerability(e) {
    e.preventDefault();
    if (!vulnForm.title.trim()) return;
    try {
      const payload = {
        ...vulnForm,
        cvss_score: vulnForm.cvss_score ? parseFloat(vulnForm.cvss_score) : null,
      };
      const res = await fetch(`${API}/vulnerabilities`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed");
      setVulnForm({ cve_id: "", title: "", cvss_score: "", severity: "medium", affected_asset: "" });
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to add vulnerability");
    }
  }

  async function createCase(e) {
    e.preventDefault();
    if (!caseForm.title.trim()) return;
    try {
      const res = await fetch(`${API}/cases`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(caseForm),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed");
      setCaseForm({ title: "", description: "", severity: "medium" });
      setSimMessage(`Case ${data.case_key} created`);
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to create case");
    }
  }

  async function startPlaybook(pbId) {
    try {
      const res = await fetch(`${API}/playbooks/${pbId}/run`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ executed_by: "SOC Analyst" }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed");
      setSimMessage(`Playbook run #${data.id} started (status: ${data.status})`);
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to start playbook");
    }
  }

  async function registerEndpoint(e) {
    e.preventDefault();
    if (!epForm.hostname.trim()) return;
    try {
      const res = await fetch(`${API}/endpoints`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(epForm),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed");
      setEpForm({ hostname: "", ip_address: "", os_type: "windows" });
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to register endpoint");
    }
  }

  async function runSimulator(scenarioId) {
    setSimRunning(scenarioId);
    setSimMessage("");
    try {
      const res = await fetch(`${API}/simulator/run`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario: scenarioId }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Simulation failed");
      setSimMessage(`Created ${data.events_created} events, ${data.alerts_created} new alerts`);
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Simulation failed");
    } finally {
      setSimRunning(null);
    }
  }

  async function toggleLogSource(sourceId) {
    try {
      const res = await fetch(`${API}/log-sources/${sourceId}/toggle`, { method: "PATCH" });
      if (!res.ok) throw new Error("Failed to toggle data source");
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to toggle data source");
    }
  }

  async function connectAllLogSources() {
    try {
      const res = await fetch(`${API}/log-sources/connect-all`, { method: "POST" });
      if (!res.ok) throw new Error("Failed to connect data sources");
      setSimMessage("All data sources connected");
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to connect data sources");
    }
  }

  async function toggleDetectionRule(ruleId) {
    try {
      const res = await fetch(`${API}/detection-rules/${ruleId}/toggle`, { method: "PATCH" });
      if (!res.ok) throw new Error("Failed to toggle rule");
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to toggle rule");
    }
  }

  async function deactivateThreatIndicator(indicatorId) {
    try {
      const res = await fetch(`${API}/threat-indicators/${indicatorId}`, { method: "DELETE" });
      if (!res.ok) throw new Error("Failed to remove indicator");
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to remove indicator");
    }
  }

  async function updateVulnStatus(vulnId, status) {
    try {
      const res = await fetch(`${API}/vulnerabilities/${vulnId}/status?status=${encodeURIComponent(status)}`, { method: "PATCH" });
      if (!res.ok) throw new Error("Failed to update vulnerability status");
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to update vulnerability status");
    }
  }

  async function completePlaybookRun(runId) {
    try {
      const res = await fetch(`${API}/playbooks/runs/${runId}/complete`, { method: "POST" });
      if (!res.ok) throw new Error("Failed to complete playbook run");
      setSimMessage(`Playbook run #${runId} marked completed`);
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to complete playbook run");
    }
  }

  const loadIncidentDetail = useCallback(async (incidentId) => {
    try {
      const [detailRes, notesRes, timelineRes, aiRes] = await Promise.all([
        fetch(`${API}/incidents/${incidentId}`).then((r) => (r.ok ? r.json() : null)),
        fetch(`${API}/incidents/${incidentId}/notes`).then((r) => (r.ok ? r.json() : [])),
        fetch(`${API}/incidents/${incidentId}/timeline`).then((r) => (r.ok ? r.json() : [])),
        fetch(`${API}/incidents/${incidentId}/ai-analysis-history`).then((r) => (r.ok ? r.json() : [])),
      ]);
      if (detailRes) {
        setSelectedIncident(incidentId);
        setIncAssignee(detailRes.incident?.assigned_to || "");
        setIncDetail({
          incident: detailRes.incident,
          alerts: Array.isArray(detailRes.alerts) ? detailRes.alerts : [],
          notes: Array.isArray(notesRes) ? notesRes : [],
          timeline: Array.isArray(timelineRes) ? timelineRes : [],
          aiHistory: Array.isArray(aiRes) ? aiRes : [],
        });
      }
    } catch (err) {
      setSimMessage(err.message || "Failed to load incident details");
    }
  }, []);

  async function createIncidentManual(e) {
    e.preventDefault();
    if (!incForm.title.trim()) return;
    try {
      const res = await fetch(`${API}/incidents`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: incForm.title,
          severity: incForm.severity,
          assigned_to: incForm.assigned_to || null,
          description: incForm.description || null,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to create incident");
      setIncForm({ title: "", severity: "Medium", assigned_to: "", description: "" });
      setSimMessage(`Incident ${data.incident_key} created`);
      await loadData();
      await loadIncidentDetail(data.id);
    } catch (err) {
      setSimMessage(err.message || "Failed to create incident");
    }
  }

  async function updateIncidentStatus(incidentId, status) {
    try {
      const res = await fetch(`${API}/incidents/${incidentId}/status`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to update status");
      await loadData();
      await loadIncidentDetail(incidentId);
    } catch (err) {
      setSimMessage(err.message || "Failed to update incident status");
    }
  }

  async function assignIncident(incidentId) {
    try {
      const res = await fetch(`${API}/incidents/${incidentId}/assign`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ assigned_to: incAssignee || null }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to assign incident");
      await loadData();
      await loadIncidentDetail(incidentId);
    } catch (err) {
      setSimMessage(err.message || "Failed to assign incident");
    }
  }

  async function addIncidentNote(e, incidentId) {
    e.preventDefault();
    if (!incNote.trim()) return;
    try {
      const res = await fetch(`${API}/incidents/${incidentId}/notes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ note: incNote, author: "SOC Analyst" }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to add note");
      setIncNote("");
      await loadIncidentDetail(incidentId);
    } catch (err) {
      setSimMessage(err.message || "Failed to add note");
    }
  }

  async function linkAlertToIncident(incidentId) {
    if (!linkAlertId) return;
    try {
      const res = await fetch(`${API}/incidents/${incidentId}/alerts/${linkAlertId}`, { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to link alert");
      setLinkAlertId("");
      await loadIncidentDetail(incidentId);
    } catch (err) {
      setSimMessage(err.message || "Failed to link alert");
    }
  }

  async function runIncidentAiAnalysis(incidentId) {
    setAiBusy(true);
    setSimMessage("");
    try {
      const res = await fetch(`${API}/incidents/${incidentId}/ai-analysis`, { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "AI analysis failed");
      setSimMessage("AI incident analysis completed");
      await loadIncidentDetail(incidentId);
    } catch (err) {
      setSimMessage(err.message || "AI analysis failed");
    } finally {
      setAiBusy(false);
    }
  }

  const loadCaseDetail = useCallback(async (caseId) => {
    try {
      const res = await fetch(`${API}/cases/${caseId}`);
      if (!res.ok) return;
      const data = await res.json();
      setSelectedCase(caseId);
      setCaseDetail({
        case: data.case,
        notes: Array.isArray(data.notes) ? data.notes : [],
        links: Array.isArray(data.links) ? data.links : [],
      });
    } catch (err) {
      setSimMessage(err.message || "Failed to load case");
    }
  }, []);

  async function updateCaseStatus(caseId, status) {
    try {
      const res = await fetch(`${API}/cases/${caseId}/status?status=${encodeURIComponent(status)}`, { method: "PATCH" });
      if (!res.ok) throw new Error("Failed to update case status");
      await loadData();
      await loadCaseDetail(caseId);
    } catch (err) {
      setSimMessage(err.message || "Failed to update case status");
    }
  }

  async function addCaseNote(e, caseId) {
    e.preventDefault();
    if (!caseNote.trim()) return;
    try {
      const res = await fetch(`${API}/cases/${caseId}/notes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ note: caseNote, author: "SOC Analyst" }),
      });
      if (!res.ok) throw new Error("Failed to add case note");
      setCaseNote("");
      await loadCaseDetail(caseId);
    } catch (err) {
      setSimMessage(err.message || "Failed to add case note");
    }
  }

  async function addCaseLink(e, caseId) {
    e.preventDefault();
    const idNum = parseInt(caseLinkForm.link_id, 10);
    if (!idNum) return;
    try {
      const res = await fetch(`${API}/cases/${caseId}/links`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ link_type: caseLinkForm.link_type, link_id: idNum }),
      });
      if (!res.ok) throw new Error("Failed to link item");
      setCaseLinkForm({ ...caseLinkForm, link_id: "" });
      await loadCaseDetail(caseId);
    } catch (err) {
      setSimMessage(err.message || "Failed to link item");
    }
  }

  async function runServerSearch(e) {
    if (e) e.preventDefault();
    const params = new URLSearchParams();
    if (searchQ.trim()) params.set("q", searchQ.trim());
    if (searchFilters.event_type) params.set("event_type", searchFilters.event_type);
    if (searchFilters.severity) params.set("severity", searchFilters.severity);
    if (searchFilters.origin) params.set("origin", searchFilters.origin);
    params.set("limit", "200");
    try {
      const res = await fetch(`${API}/events/search?${params.toString()}`);
      const data = await res.json();
      if (Array.isArray(data)) setServerSearchEvents(data);
    } catch (err) {
      setSimMessage(err.message || "Search failed");
    }
  }

  async function ingestManualEvent(e) {
    e.preventDefault();
    try {
      const res = await fetch(`${API}/events`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          event_type: eventIngestForm.event_type,
          username: eventIngestForm.username || null,
          source_ip: eventIngestForm.source_ip || null,
          hostname: eventIngestForm.hostname || null,
          severity: eventIngestForm.severity,
          details: eventIngestForm.details || null,
          log_source: "manual",
          origin: "real",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to record event");
      setSimMessage(`Recorded event #${data.event_id} and evaluated detection rules`);
      setEventIngestForm({ ...eventIngestForm, details: "" });
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to record event");
    }
  }

  async function toggleEndpointStatus(ep) {
    const next = ep.status === "online" ? "offline" : "online";
    try {
      const res = await fetch(`${API}/endpoints/${ep.id}/status`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: next }),
      });
      if (!res.ok) throw new Error("Failed to update endpoint status");
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to update endpoint");
    }
  }

  async function saveDetectionRuleConfig(rule) {
    const draft = ruleEdits[rule.id] || {};
    const payload = {
      threshold: draft.threshold !== undefined ? parseInt(draft.threshold, 10) : rule.threshold,
      time_window_minutes: draft.time_window_minutes !== undefined ? parseInt(draft.time_window_minutes, 10) : rule.time_window_minutes,
    };
    try {
      const res = await fetch(`${API}/detection-rules/${rule.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) throw new Error("Failed to update rule");
      setSimMessage(`Updated rule '${rule.name}'`);
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to update rule");
    }
  }

  async function updateLabStatus(exerciseId, status) {
    try {
      const res = await fetch(`${API}/labs/${exerciseId}/progress`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
      });
      if (!res.ok) throw new Error("Failed to update lab progress");
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to update lab progress");
    }
  }

  async function bulkResolveAlerts() {
    try {
      const res = await fetch(`${API}/alerts/bulk-resolve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ performed_by: "SOC Analyst" }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Bulk resolve failed");
      setSimMessage(data.message || "Resolved open alerts");
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Bulk resolve failed");
    }
  }

  async function flagIpAsIoc(ip) {
    if (!ip) return;
    try {
      const res = await fetch(`${API}/threat-indicators`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          indicator_type: "ip",
          value: ip,
          threat_category: "suspicious_activity",
          confidence: "high",
          source: "alert_triage",
          description: "Flagged directly from SOC Alerts",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to flag IOC");
      setSimMessage(`Flagged ${ip} as a High-Confidence IOC`);
      await loadData();
    } catch (err) {
      setSimMessage(err.message || "Failed to flag IOC");
    }
  }

  function handleTopNav(label) {
    const map = {
      Dashboard: "Overview", Alerts: "Alerts", Incidents: "Incidents",
      "Threat Intelligence": "Threat Intelligence", Reports: "Reports",
      Cases: "Case Management", Playbooks: "Playbooks",
    };
    setSection(map[label] || label);
  }

  function renderOverview() {
    return (
      <>
        <div className="page-header">
          <h1>Security Operations Overview</h1>
          <p>Live posture from your SIEM database · Last refresh {lastRefresh ? timeLabel(lastRefresh.toISOString()) : "—"}</p>
        </div>

        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-top"><div className="kpi-icon blue"><Bell size={18} /></div></div>
            <div className="kpi-label">Total Alerts</div>
            <div className="kpi-value">{alerts.length}</div>
            <div className="kpi-foot">{openAlerts.length} currently open</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-top"><div className="kpi-icon red"><AlertTriangle size={18} /></div></div>
            <div className="kpi-label">Critical / High</div>
            <div className="kpi-value">{criticalAlerts.length}</div>
            <div className="kpi-foot">Require immediate attention</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-top"><div className="kpi-icon orange"><Siren size={18} /></div></div>
            <div className="kpi-label">Open Incidents</div>
            <div className="kpi-value">{openIncidents.length}</div>
            <div className="kpi-foot">{incidents.length} total incidents</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-top"><div className="kpi-icon green"><Server size={18} /></div></div>
            <div className="kpi-label">Assets Monitored</div>
            <div className="kpi-value">{endpointsList.length}</div>
            <div className="kpi-foot">{endpointsList.length > 0 ? "Registered endpoints" : "Register endpoints to track"}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-top"><div className="kpi-icon cyan"><ShieldCheck size={18} /></div></div>
            <div className="kpi-label">Total Events</div>
            <div className="kpi-value">{stats?.total_events ?? events.length}</div>
            <div className="kpi-foot">Stored in SIEM database</div>
          </div>
        </div>

        <div className="dash-grid wide-left">
          <div className="panel">
            <div className="panel-header"><h3><Activity size={16} /> Alert Distribution</h3></div>
            <div className="panel-body">
              <div className="dist-bars">
                {Object.entries(severityDist).map(([sev, count]) => (
                  <div className="dist-row" key={sev}>
                    <span className="dist-label" style={{ textTransform: "capitalize" }}>{sev}</span>
                    <div className="dist-bar-bg">
                      <div className="dist-bar-fill" style={{ width: `${(count / maxDist) * 100}%`, background: SEVERITY_COLORS[sev] }} />
                    </div>
                    <span className="dist-count">{count}</span>
                  </div>
                ))}
              </div>
              {pieData.length > 0 && (
                <div style={{ height: 160, marginTop: 16 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={pieData} dataKey="value" nameKey="name" cx="50%" cy="50%" innerRadius={40} outerRadius={65} paddingAngle={3}>
                        {pieData.map((entry) => (<Cell key={entry.name} fill={entry.color} />))}
                      </Pie>
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header"><h3><Zap size={16} /> System Status</h3></div>
            <div className="panel-body">
              {(() => {
                const connectedSources = logSources.filter((ls) => ls.status === "connected");
                const endpointSourcesUp = logSources.some((ls) => ["windows", "edr", "linux"].includes(ls.source_type) && ls.status === "connected") || endpointsList.length > 0;
                const networkSensorsUp = logSources.some((ls) => ["firewall", "dns"].includes(ls.source_type) && ls.status === "connected") || networkEvents.length > 0;
                const tiUp = !error && (threatIndicators.length > 0 || connectedSources.length > 0);
                return (
                  <div className="sys-status">
                    {[
                      { name: "SIEM Engine", status: error ? "err" : "ok", label: error ? "Error" : "Running" },
                      {
                        name: "Endpoint Collectors",
                        status: error ? "err" : endpointSourcesUp ? "ok" : "off",
                        label: error ? "Offline" : endpointSourcesUp ? (endpointsList.length > 0 ? `Connected (${endpointsList.length} hosts)` : "Connected") : "Disconnected",
                      },
                      {
                        name: "Network Sensors",
                        status: error ? "err" : networkSensorsUp ? "ok" : "off",
                        label: error ? "Offline" : networkSensorsUp ? "Connected" : "Disconnected",
                      },
                      {
                        name: "Threat Intelligence Feeds",
                        status: error ? "err" : tiUp ? "ok" : "off",
                        label: error ? "Offline" : threatIndicators.length > 0 ? `Active (${threatIndicators.length} IOCs)` : tiUp ? "Connected" : "Disconnected",
                      },
                      { name: "Data Sources", status: error ? "err" : connectedSources.length > 0 ? "ok" : "off", label: `${connectedSources.length}/${logSources.length} Connected` },
                      { name: "Database", status: error ? "err" : "ok", label: error ? "Unreachable" : "SQLite Connected" },
                      { name: "Backend Services", status: error ? "err" : "ok", label: error ? "Unreachable" : "Healthy" },
                    ].map((s) => (
                      <div className="sys-row" key={s.name}>
                        <span><span className={`sys-dot ${s.status}`} />{s.name}</span>
                        <span style={{ fontSize: 12, color: "var(--text-dim)" }}>{s.label}</span>
                      </div>
                    ))}
                  </div>
                );
              })()}
            </div>
          </div>
        </div>

        <div className="dash-grid" style={{ marginBottom: 16 }}>
          <div className="panel">
            <div className="panel-header"><h3><Activity size={16} /> Event Activity Timeline</h3></div>
            <div className="panel-body">
              {analytics?.timeline?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={analytics.timeline}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis dataKey="day" tick={{ fontSize: 11, fill: "#94a3b8" }} />
                      <YAxis tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Area type="monotone" dataKey="real" stackId="1" stroke="#38bdf8" fill="rgba(56,189,248,0.28)" name="Real" />
                      <Area type="monotone" dataKey="simulated" stackId="1" stroke="#f97316" fill="rgba(249,115,22,0.25)" name="Simulated" />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No timeline data yet</div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header"><h3><Target size={16} /> Top Source IPs</h3></div>
            <div className="panel-body">
              {analytics?.top_source_ips?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={analytics.top_source_ips} layout="vertical" margin={{ left: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis type="number" tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <YAxis type="category" dataKey="source_ip" tick={{ fontSize: 11, fill: "#cbd5e1" }} width={105} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} name="Events" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No source IP telemetry yet</div>
              )}
            </div>
          </div>
        </div>

        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header"><h3><ShieldAlert size={16} /> MITRE ATT&amp;CK Detection Mapping</h3></div>
          <div className="panel-body" style={{ padding: 0 }}>
            {analytics?.mitre_techniques?.length > 0 ? (
              <table className="data-table">
                <thead><tr><th>Technique ID</th><th>Tactic</th><th>Technique</th><th>Detection Rule</th><th>Hits</th></tr></thead>
                <tbody>
                  {analytics.mitre_techniques.map((m) => (
                    <tr key={m.rule_name}>
                      <td className="mono">{m.technique_id}</td>
                      <td>{m.tactic}</td>
                      <td>{m.technique}</td>
                      <td>{m.rule_name}</td>
                      <td className="mono">{m.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="empty-state">No MITRE ATT&amp;CK technique hits recorded yet</div>
            )}
          </div>
        </div>

        <div className="dash-grid">
          <div className="panel">
            <div className="panel-header">
              <h3><Bell size={16} /> Recent Alerts</h3>
              <button className="btn btn-ghost btn-sm" onClick={() => setSection("Alerts")}>View all <ChevronRight size={14} /></button>
            </div>
            <div className="panel-body" style={{ padding: 0 }}>
              {alerts.length === 0 ? (
                <div className="empty-state">No alerts yet</div>
              ) : (
                <table className="data-table">
                  <thead><tr><th>Time</th><th>Alert</th><th>Severity</th><th>Source</th><th>Status</th></tr></thead>
                  <tbody>
                    {alerts.slice(0, 6).map((a) => (
                      <tr key={a.id}>
                        <td className="mono">{timeLabel(a.created_at)}</td>
                        <td>{a.title || a.rule_name}</td>
                        <td><span className={`sev ${severityClass(a.severity)}`}>{a.severity}</span></td>
                        <td className="mono">{a.source_ip || "—"}</td>
                        <td><span className={`status-badge ${a.status}`}>{a.status}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h3><Siren size={16} /> Recent Incidents</h3>
              <button className="btn btn-ghost btn-sm" onClick={() => setSection("Incidents")}>View all <ChevronRight size={14} /></button>
            </div>
            <div className="panel-body" style={{ padding: 0 }}>
              {incidents.length === 0 ? (
                <div className="empty-state">No incidents yet</div>
              ) : (
                <table className="data-table">
                  <thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th><th>Updated</th></tr></thead>
                  <tbody>
                    {incidents.slice(0, 6).map((i) => (
                      <tr key={i.id}>
                        <td className="mono">{i.incident_key?.slice(0, 16) || i.id}</td>
                        <td>{i.title}</td>
                        <td><span className={`sev ${severityClass(i.severity)}`}>{i.severity}</span></td>
                        <td><span className={`status-badge ${i.status}`}>{i.status}</span></td>
                        <td className="mono">{timeLabel(i.updated_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>

        <div className="panel" style={{ marginTop: 16 }}>
          <div className="panel-header">
            <h3><Activity size={16} /> Recent Security Events</h3>
            <button className="btn btn-ghost btn-sm" onClick={() => setSection("SIEM Search")}>Search events <ChevronRight size={14} /></button>
          </div>
          <div className="panel-body" style={{ padding: 0 }}>
            {events.length === 0 ? (
              <div className="empty-state">No events collected yet</div>
            ) : (
              <table className="data-table">
                <thead><tr><th>Time</th><th>Type</th><th>Username</th><th>Source IP</th><th>Details</th></tr></thead>
                <tbody>
                  {events.slice(0, 8).map((e) => (
                    <tr key={e.id}>
                      <td className="mono">{timeLabel(e.timestamp)}</td>
                      <td>{e.event_type}</td>
                      <td>{e.username || "—"}</td>
                      <td className="mono">{e.source_ip || "—"}</td>
                      <td style={{ maxWidth: 280, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{e.details || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </>
    );
  }

  function renderAlerts() {
    const visibleAlerts = alertFilter === "all" ? alerts : alerts.filter((a) => a.status === alertFilter);
    return (
      <>
        <div className="page-header">
          <h1>Alerts</h1>
          <p>{alerts.length} total · {openAlerts.length} open</p>
        </div>
        <div className="toolbar">
          <select className="filter-select" value={alertFilter} onChange={(e) => setAlertFilter(e.target.value)}>
            <option value="all">All statuses ({alerts.length})</option>
            <option value="open">Open ({alerts.filter((a) => a.status === "open").length})</option>
            <option value="acknowledged">Acknowledged ({alerts.filter((a) => a.status === "acknowledged").length})</option>
            <option value="resolved">Resolved ({alerts.filter((a) => a.status === "resolved").length})</option>
            <option value="closed">Closed ({alerts.filter((a) => a.status === "closed").length})</option>
          </select>
          {openAlerts.length > 0 && (
            <button className="btn btn-ghost btn-sm" onClick={bulkResolveAlerts}>
              Resolve All Open ({openAlerts.length})
            </button>
          )}
        </div>
        {simMessage && (
          <div style={{ marginBottom: 14, padding: "10px 16px", borderRadius: 8, background: "rgba(59,130,246,0.12)", border: "1px solid rgba(59,130,246,0.3)", fontSize: 13, color: "#93c5fd" }}>
            {simMessage}
          </div>
        )}
        <div className="panel">
          <div className="panel-body" style={{ padding: 0 }}>
            {visibleAlerts.length === 0 ? (
              <div className="empty-state">No alerts match this filter. Run a simulation from Practical Lab.</div>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>ID</th><th>Time</th><th>Alert</th><th>Severity</th>
                    <th>Username</th><th>Source IP</th><th>Status</th><th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleAlerts.map((a) => (
                    <tr key={a.id}>
                      <td className="mono">{a.id}</td>
                      <td className="mono">{timeLabel(a.created_at)}</td>
                      <td>{a.title || a.rule_name}</td>
                      <td><span className={`sev ${severityClass(a.severity)}`}>{a.severity}</span></td>
                      <td>{a.username || "—"}</td>
                      <td className="mono">{a.source_ip || "—"}</td>
                      <td><span className={`status-badge ${a.status}`}>{a.status}</span></td>
                      <td>
                        <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                          {a.status === "open" && (
                            <button className="btn btn-ghost btn-sm" disabled={actionBusy === `acknowledge-${a.id}`}
                              onClick={() => alertAction(a.id, "acknowledge")}>Ack</button>
                          )}
                          {a.status !== "resolved" && a.status !== "closed" && (
                            <button className="btn btn-ghost btn-sm" disabled={actionBusy === `resolve-${a.id}`}
                              onClick={() => alertAction(a.id, "resolve")}>Resolve</button>
                          )}
                          {a.status === "open" && (
                            <button className="btn btn-ghost btn-sm" disabled={actionBusy === `close-${a.id}`}
                              onClick={() => alertAction(a.id, "close")}>Close</button>
                          )}
                          {(a.status === "resolved" || a.status === "closed" || a.status === "acknowledged") && (
                            <button className="btn btn-ghost btn-sm" disabled={actionBusy === `reopen-${a.id}`}
                              onClick={() => alertAction(a.id, "reopen")}>Reopen</button>
                          )}
                          <button className="btn btn-primary btn-sm" disabled={actionBusy === `incident-${a.id}`}
                            onClick={() => createIncidentFromAlert(a.id)}>Create Incident</button>
                          {a.source_ip && (
                            <button className="btn btn-ghost btn-sm" onClick={() => flagIpAsIoc(a.source_ip)}>Flag IOC</button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </>
    );
  }

  function renderIncidents() {
    const activeInc = incDetail.incident;
    return (
      <>
        <div className="page-header">
          <h1>Incidents</h1>
          <p>{incidents.length} total · {openIncidents.length} open</p>
        </div>
        {simMessage && (
          <div style={{ marginBottom: 14, padding: "10px 16px", borderRadius: 8, background: "rgba(59,130,246,0.12)", border: "1px solid rgba(59,130,246,0.3)", fontSize: 13, color: "#93c5fd" }}>
            {simMessage}
          </div>
        )}
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header"><h3>Create Incident</h3></div>
          <div className="panel-body">
            <form onSubmit={createIncidentManual} style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "end" }}>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Title *</label>
                <input className="search-input" style={{ width: 240, paddingLeft: 12 }} placeholder="Suspicious login investigation"
                  value={incForm.title} onChange={(e) => setIncForm({ ...incForm, title: e.target.value })} />
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Severity</label>
                <select className="filter-select" value={incForm.severity}
                  onChange={(e) => setIncForm({ ...incForm, severity: e.target.value })}>
                  <option value="Low">Low</option>
                  <option value="Medium">Medium</option>
                  <option value="High">High</option>
                  <option value="Critical">Critical</option>
                </select>
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Assignee</label>
                <input className="search-input" style={{ width: 160, paddingLeft: 12 }} placeholder="SOC Analyst"
                  value={incForm.assigned_to} onChange={(e) => setIncForm({ ...incForm, assigned_to: e.target.value })} />
              </div>
              <button type="submit" className="btn btn-primary btn-sm">Create Incident</button>
            </form>
          </div>
        </div>
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-body" style={{ padding: 0 }}>
            {incidents.length === 0 ? (
              <div className="empty-state">No incidents created yet.</div>
            ) : (
              <table className="data-table">
                <thead><tr><th>Key</th><th>Title</th><th>Severity</th><th>Status</th><th>Assigned</th><th>Created</th><th>Updated</th><th>Action</th></tr></thead>
                <tbody>
                  {incidents.map((i) => (
                    <tr key={i.id}>
                      <td className="mono">{i.incident_key}</td>
                      <td>{i.title}</td>
                      <td><span className={`sev ${severityClass(i.severity)}`}>{i.severity}</span></td>
                      <td><span className={`status-badge ${i.status}`}>{i.status}</span></td>
                      <td>{i.assigned_to || "Unassigned"}</td>
                      <td className="mono">{timeLabel(i.created_at)}</td>
                      <td className="mono">{timeLabel(i.updated_at)}</td>
                      <td>
                        <button className="btn btn-ghost btn-sm" onClick={() => loadIncidentDetail(i.id)}>
                          {selectedIncident === i.id ? "Refreshing..." : "Inspect"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
        {activeInc && (
          <div className="panel">
            <div className="panel-header">
              <h3>{activeInc.incident_key} — {activeInc.title}</h3>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="btn btn-primary btn-sm" disabled={aiBusy} onClick={() => runIncidentAiAnalysis(activeInc.id)}>
                  {aiBusy ? "Analyzing..." : "Run Smart Triage Analysis"}
                </button>
                {incDetail.aiHistory.length > 0 && (
                  <a className="btn btn-ghost btn-sm" href={`${API}/incidents/${activeInc.id}/report`} download>
                    Download PDF Report
                  </a>
                )}
              </div>
            </div>
            <div className="panel-body">
              <div style={{ display: "flex", gap: 14, flexWrap: "wrap", alignItems: "end", marginBottom: 16 }}>
                <div>
                  <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Status</label>
                  <select className="filter-select" value={activeInc.status} onChange={(e) => updateIncidentStatus(activeInc.id, e.target.value)}>
                    <option value="New">New</option>
                    <option value="In Progress">In Progress</option>
                    <option value="Resolved">Resolved</option>
                    <option value="Closed">Closed</option>
                  </select>
                </div>
                <div style={{ display: "flex", gap: 6, alignItems: "end" }}>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Assigned To</label>
                    <input className="search-input" style={{ width: 180, paddingLeft: 12 }} value={incAssignee}
                      onChange={(e) => setIncAssignee(e.target.value)} placeholder="SOC Analyst" />
                  </div>
                  <button className="btn btn-ghost btn-sm" onClick={() => assignIncident(activeInc.id)}>Save Assignee</button>
                </div>
                <div style={{ display: "flex", gap: 6, alignItems: "end" }}>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Link Alert</label>
                    <select className="filter-select" value={linkAlertId} onChange={(e) => setLinkAlertId(e.target.value)}>
                      <option value="">Select alert...</option>
                      {alerts.map((a) => (
                        <option key={a.id} value={a.id}>#{a.id} {a.rule_name} ({a.source_ip || "—"})</option>
                      ))}
                    </select>
                  </div>
                  <button className="btn btn-ghost btn-sm" onClick={() => linkAlertToIncident(activeInc.id)}>Link</button>
                </div>
              </div>

              <div className="dash-grid" style={{ marginBottom: 16 }}>
          <div className="panel">
            <div className="panel-header"><h3><Activity size={16} /> Event Activity Timeline</h3></div>
            <div className="panel-body">
              {analytics?.timeline?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={analytics.timeline}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis dataKey="day" tick={{ fontSize: 11, fill: "#94a3b8" }} />
                      <YAxis tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Area type="monotone" dataKey="real" stackId="1" stroke="#38bdf8" fill="rgba(56,189,248,0.28)" name="Real" />
                      <Area type="monotone" dataKey="simulated" stackId="1" stroke="#f97316" fill="rgba(249,115,22,0.25)" name="Simulated" />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No timeline data yet</div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header"><h3><Target size={16} /> Top Source IPs</h3></div>
            <div className="panel-body">
              {analytics?.top_source_ips?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={analytics.top_source_ips} layout="vertical" margin={{ left: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis type="number" tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <YAxis type="category" dataKey="source_ip" tick={{ fontSize: 11, fill: "#cbd5e1" }} width={105} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} name="Events" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No source IP telemetry yet</div>
              )}
            </div>
          </div>
        </div>

        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header"><h3><ShieldAlert size={16} /> MITRE ATT&amp;CK Detection Mapping</h3></div>
          <div className="panel-body" style={{ padding: 0 }}>
            {analytics?.mitre_techniques?.length > 0 ? (
              <table className="data-table">
                <thead><tr><th>Technique ID</th><th>Tactic</th><th>Technique</th><th>Detection Rule</th><th>Hits</th></tr></thead>
                <tbody>
                  {analytics.mitre_techniques.map((m) => (
                    <tr key={m.rule_name}>
                      <td className="mono">{m.technique_id}</td>
                      <td>{m.tactic}</td>
                      <td>{m.technique}</td>
                      <td>{m.rule_name}</td>
                      <td className="mono">{m.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="empty-state">No MITRE ATT&amp;CK technique hits recorded yet</div>
            )}
          </div>
        </div>

        <div className="dash-grid">
                <div>
                  <h4 style={{ fontSize: 13, marginBottom: 8, color: "#e2e8f0" }}>Investigation Notes ({incDetail.notes.length})</h4>
                  <form onSubmit={(e) => addIncidentNote(e, activeInc.id)} style={{ display: "flex", gap: 8, marginBottom: 10 }}>
                    <input className="search-input" style={{ flex: 1, paddingLeft: 12 }} placeholder="Add investigation note..."
                      value={incNote} onChange={(e) => setIncNote(e.target.value)} />
                    <button type="submit" className="btn btn-primary btn-sm">Add Note</button>
                  </form>
                  {incDetail.notes.map((n) => (
                    <div key={n.id} style={{ padding: "8px 10px", borderBottom: "1px solid var(--border)", fontSize: 12.5 }}>
                      <div style={{ color: "var(--text)" }}>{n.note}</div>
                      <div style={{ color: "var(--text-dim)", fontSize: 11, marginTop: 2 }}>{n.author} · {timeLabel(n.created_at)}</div>
                    </div>
                  ))}
                </div>
                <div>
                  <h4 style={{ fontSize: 13, marginBottom: 8, color: "#e2e8f0" }}>Linked Alerts ({incDetail.alerts.length}) & Timeline ({incDetail.timeline.length})</h4>
                  {incDetail.alerts.map((a) => (
                    <div key={a.id} style={{ padding: "6px 0", fontSize: 12.5, color: "var(--text-muted)" }}>
                      Alert #{a.id}: {a.rule_name} ({a.severity}) — {a.source_ip || "—"}
                    </div>
                  ))}
                  <div style={{ marginTop: 10 }}>
                    {incDetail.timeline.slice(0, 8).map((t) => (
                      <div key={t.id} style={{ padding: "6px 0", borderBottom: "1px solid var(--border)", fontSize: 12 }}>
                        <strong>{t.action}</strong> — <span style={{ color: "var(--text-muted)" }}>{t.details}</span>
                        <div style={{ color: "var(--text-dim)", fontSize: 11 }}>{t.performed_by} · {timeLabel(t.created_at)}</div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {incDetail.aiHistory.length > 0 && (
                <div style={{ marginTop: 16, padding: 14, borderRadius: 8, background: "rgba(59,130,246,0.08)", border: "1px solid var(--border)" }}>
                  <h4 style={{ fontSize: 13, marginBottom: 6, color: "#93c5fd" }}>
                    Local SOC Triage Analysis (Risk Score: {incDetail.aiHistory[0].risk_score}/100 · Confidence: {incDetail.aiHistory[0].confidence})
                  </h4>
                  <p style={{ fontSize: 13, marginBottom: 6 }}>{incDetail.aiHistory[0].incident_summary}</p>
                  <p style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 8 }}>{incDetail.aiHistory[0].severity_explanation}</p>
                  {incDetail.aiHistory[0].investigation_steps?.length > 0 && (
                    <div style={{ fontSize: 12, marginBottom: 6 }}>
                      <strong>Investigation Steps:</strong>
                      <ul style={{ paddingLeft: 18, marginTop: 4, color: "var(--text-muted)" }}>
                        {incDetail.aiHistory[0].investigation_steps.map((st, idx) => <li key={idx}>{st}</li>)}
                      </ul>
                    </div>
                  )}
                  {incDetail.aiHistory[0].recommended_actions?.length > 0 && (
                    <div style={{ fontSize: 12 }}>
                      <strong>Recommended Actions:</strong>
                      <ul style={{ paddingLeft: 18, marginTop: 4, color: "var(--text-muted)" }}>
                        {incDetail.aiHistory[0].recommended_actions.map((act, idx) => <li key={idx}>{act}</li>)}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </>
    );
  }

  function renderSearch() {
    const displayedEvents = serverSearchEvents !== null ? serverSearchEvents : filteredEvents;
    return (
      <>
        <div className="page-header">
          <h1>SIEM Search &amp; Log Ingestion</h1>
          <p>Query across all stored SIEM events or ingest a custom security event to test live correlation</p>
        </div>
        {simMessage && (
          <div style={{ marginBottom: 14, padding: "10px 16px", borderRadius: 8, background: "rgba(59,130,246,0.12)", border: "1px solid rgba(59,130,246,0.3)", fontSize: 13, color: "#93c5fd" }}>
            {simMessage}
          </div>
        )}
        <form onSubmit={runServerSearch} className="toolbar">
          <div className="search-wrap">
            <Search size={15} />
            <input className="search-input" placeholder="Search username, IP, event type, host..." value={searchQ} onChange={(e) => setSearchQ(e.target.value)} />
          </div>
          <select className="filter-select" value={searchFilters.event_type}
            onChange={(e) => setSearchFilters({ ...searchFilters, event_type: e.target.value })}>
            <option value="">All event types</option>
            <option value="failed_login">failed_login</option>
            <option value="successful_login">successful_login</option>
            <option value="process_started">process_started</option>
            <option value="file_modified">file_modified</option>
            <option value="network_connection">network_connection</option>
            <option value="firewall_block">firewall_block</option>
            <option value="dns_query">dns_query</option>
          </select>
          <select className="filter-select" value={searchFilters.origin}
            onChange={(e) => setSearchFilters({ ...searchFilters, origin: e.target.value })}>
            <option value="">All origins</option>
            <option value="real">real</option>
            <option value="simulated">simulated</option>
          </select>
          <button type="submit" className="btn btn-primary btn-sm">Query Database</button>
          <a className="btn btn-ghost btn-sm" href={`${API}/events/export/json`} download>Export JSON</a>
          {serverSearchEvents !== null && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => { setServerSearchEvents(null); setSearchQ(""); setSearchFilters({ event_type: "", severity: "", origin: "" }); }}>
              Reset
            </button>
          )}
          <span style={{ fontSize: 13, color: "var(--text-dim)" }}>{displayedEvents.length} results</span>
        </form>

        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header"><h3>Ingest Custom Security Event</h3></div>
          <div className="panel-body">
            <form onSubmit={ingestManualEvent} style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "end" }}>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Event Type</label>
                <select className="filter-select" value={eventIngestForm.event_type}
                  onChange={(e) => setEventIngestForm({ ...eventIngestForm, event_type: e.target.value })}>
                  <option value="failed_login">failed_login</option>
                  <option value="successful_login">successful_login</option>
                  <option value="process_started">process_started</option>
                  <option value="file_modified">file_modified</option>
                  <option value="network_connection">network_connection</option>
                  <option value="firewall_block">firewall_block</option>
                  <option value="dns_query">dns_query</option>
                </select>
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Username</label>
                <input className="search-input" style={{ width: 130, paddingLeft: 12 }} placeholder="alice"
                  value={eventIngestForm.username} onChange={(e) => setEventIngestForm({ ...eventIngestForm, username: e.target.value })} />
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Source IP</label>
                <input className="search-input" style={{ width: 140, paddingLeft: 12 }} placeholder="203.0.113.45"
                  value={eventIngestForm.source_ip} onChange={(e) => setEventIngestForm({ ...eventIngestForm, source_ip: e.target.value })} />
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Hostname</label>
                <input className="search-input" style={{ width: 130, paddingLeft: 12 }} placeholder="WS-LAB-01"
                  value={eventIngestForm.hostname} onChange={(e) => setEventIngestForm({ ...eventIngestForm, hostname: e.target.value })} />
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Details</label>
                <input className="search-input" style={{ width: 220, paddingLeft: 12 }} placeholder="Event details or path..."
                  value={eventIngestForm.details} onChange={(e) => setEventIngestForm({ ...eventIngestForm, details: e.target.value })} />
              </div>
              <button type="submit" className="btn btn-primary btn-sm">Send Event</button>
            </form>
          </div>
        </div>

        <div className="panel">
          <div className="panel-body" style={{ padding: 0 }}>
            {displayedEvents.length === 0 ? (
              <div className="empty-state">No matching events</div>
            ) : (
              <table className="data-table">
                <thead><tr><th>Time</th><th>Type</th><th>Username</th><th>Source IP</th><th>Hostname</th><th>Origin</th><th>Details</th></tr></thead>
                <tbody>
                  {displayedEvents.slice(0, 150).map((e) => (
                    <tr key={e.id}>
                      <td className="mono">{timeLabel(e.timestamp)}</td>
                      <td>{e.event_type}</td>
                      <td>{e.username || "—"}</td>
                      <td className="mono">{e.source_ip || "—"}</td>
                      <td>{e.hostname || "—"}</td>
                      <td><span className={`sev ${e.origin === "simulated" ? "medium" : "info"}`}>{e.origin || "real"}</span></td>
                      <td style={{ maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{e.details || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </>
    );
  }

  function renderContent() {
    if (loading && !stats) {
      return (
        <div className="loading-spinner">
          <LoaderCircle size={22} className="spin" /> Loading SOC data...
        </div>
      );
    }
    if (error && !stats) {
      return (
        <div className="empty-state">
          <p style={{ color: "#f87171", marginBottom: 12 }}>{error}</p>
          <button className="btn btn-primary" onClick={loadData}><RefreshCw size={14} /> Retry</button>
        </div>
      );
    }
    switch (section) {
      case "Overview": return renderOverview();
      case "Alerts": return renderAlerts();
      case "Incidents": return renderIncidents();
      case "SIEM Search": return renderSearch();
      case "Real-time Monitor":
        return (
          <>
            <div className="page-header">
              <h1>Real-time Monitor</h1>
              <p>Live security event stream (auto-refresh every 30s{monitorPaused ? " — paused" : ""})</p>
            </div>
            <div className="toolbar">
              <button className="btn btn-primary btn-sm" onClick={() => setMonitorPaused(!monitorPaused)}>
                {monitorPaused ? "Resume" : "Pause"} Monitoring
              </button>
              <button className="btn btn-ghost btn-sm" onClick={loadData}><RefreshCw size={14} /> Refresh Now</button>
              <span style={{ fontSize: 13, color: "var(--text-dim)" }}>{events.length} recent events</span>
            </div>
            <div className="panel">
              <div className="panel-body" style={{ padding: 0 }}>
                {events.length === 0 ? (
                  <div className="empty-state">No events yet. Run a simulation from Practical Lab.</div>
                ) : (
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Time</th><th>Type</th><th>User</th><th>Source IP</th>
                        <th>Host</th><th>Origin</th><th>Details</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.slice(0, 40).map((e) => (
                        <tr key={e.id}>
                          <td className="mono">{timeLabel(e.timestamp)}</td>
                          <td>{e.event_type}</td>
                          <td>{e.username || "—"}</td>
                          <td className="mono">{e.source_ip || "—"}</td>
                          <td>{e.hostname || "—"}</td>
                          <td>
                            <span className={`sev ${e.origin === "simulated" ? "medium" : "info"}`}>
                              {e.origin || "real"}
                            </span>
                          </td>
                          <td style={{ maxWidth: 240, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {e.details || "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </>
        );
      case "Endpoint Security":
        return (
          <>
            <div className="page-header">
              <h1>Endpoint Security</h1>
              <p>Registered endpoints and their status. Register lab machines for monitoring.</p>
            </div>
            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-header"><h3>Register Endpoint</h3></div>
              <div className="panel-body">
                <form onSubmit={registerEndpoint} style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "end" }}>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Hostname *</label>
                    <input className="search-input" style={{ width: 180, paddingLeft: 12 }} placeholder="WS-LAB-01"
                      value={epForm.hostname} onChange={(e) => setEpForm({ ...epForm, hostname: e.target.value })} />
                  </div>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>IP Address</label>
                    <input className="search-input" style={{ width: 150, paddingLeft: 12 }} placeholder="192.168.1.50"
                      value={epForm.ip_address} onChange={(e) => setEpForm({ ...epForm, ip_address: e.target.value })} />
                  </div>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>OS</label>
                    <select className="filter-select" value={epForm.os_type}
                      onChange={(e) => setEpForm({ ...epForm, os_type: e.target.value })}>
                      <option value="windows">Windows</option>
                      <option value="linux">Linux</option>
                      <option value="other">Other</option>
                    </select>
                  </div>
                  <button type="submit" className="btn btn-primary btn-sm">Register</button>
                </form>
              </div>
            </div>
            <div className="panel">
              <div className="panel-body" style={{ padding: 0 }}>
                {endpointsList.length === 0 ? (
                  <div className="empty-state">No endpoints registered yet. Add a lab machine above.</div>
                ) : (
                  <table className="data-table">
                    <thead>
                      <tr><th>Hostname</th><th>IP</th><th>OS</th><th>Status</th><th>Last Seen</th><th>Registered</th><th>Action</th></tr>
                    </thead>
                    <tbody>
                      {endpointsList.map((ep) => (
                        <tr key={ep.id}>
                          <td>{ep.hostname}</td>
                          <td className="mono">{ep.ip_address || "—"}</td>
                          <td style={{ textTransform: "capitalize" }}>{ep.os_type || "—"}</td>
                          <td><span className={`status-badge ${ep.status === "online" ? "resolved" : "open"}`}>{ep.status}</span></td>
                          <td className="mono">{timeLabel(ep.last_seen)}</td>
                          <td className="mono">{timeLabel(ep.created_at)}</td>
                          <td>
                            <button className="btn btn-ghost btn-sm" onClick={() => toggleEndpointStatus(ep)}>
                              {ep.status === "online" ? "Set Offline" : "Set Online"}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </>
        );
      case "Network Watch":
        return (
          <>
            <div className="page-header">
              <h1>Network Watch</h1>
              <p>Network connection and firewall activity. No ping tools — security-focused monitoring only.</p>
            </div>
            <div className="kpi-grid" style={{ gridTemplateColumns: "repeat(3, 1fr)" }}>
              <div className="kpi-card">
                <div className="kpi-label">Network Events</div>
                <div className="kpi-value">{networkEvents.length}</div>
                <div className="kpi-foot">From collectors and simulations</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Blocked / Denied</div>
                <div className="kpi-value">{networkEvents.filter((e) => e.action === "deny" || e.event_type === "firewall_block").length}</div>
                <div className="kpi-foot">Firewall blocks</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Unique Source IPs</div>
                <div className="kpi-value">{new Set(networkEvents.map((e) => e.source_ip).filter(Boolean)).size}</div>
                <div className="kpi-foot">Observed sources</div>
              </div>
            </div>
            <div className="panel">
              <div className="panel-header">
                <h3>Network Activity</h3>
                <select className="filter-select" value={netActionFilter} onChange={(e) => setNetActionFilter(e.target.value)}>
                  <option value="all">All Actions</option>
                  <option value="allow">Allowed / Connections</option>
                  <option value="deny">Denied / Blocked</option>
                </select>
              </div>
              <div className="panel-body" style={{ padding: 0 }}>
                {networkEvents.length === 0 ? (
                  <div className="empty-state">
                    No network events yet. Run Port Scan or Firewall Block simulations from Practical Lab.
                  </div>
                ) : (
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Time</th><th>Source IP</th><th>Dest IP</th><th>Port</th>
                        <th>Protocol</th><th>Action / Type</th><th>Details</th>
                      </tr>
                    </thead>
                    <tbody>
                      {networkEvents
                        .filter((e) => netActionFilter === "all" || (netActionFilter === "deny" ? (e.action === "deny" || e.event_type === "firewall_block") : (e.action !== "deny" && e.event_type !== "firewall_block")))
                        .slice(0, 50)
                        .map((e, idx) => (
                        <tr key={e.id || idx}>
                          <td className="mono">{timeLabel(e.timestamp)}</td>
                          <td className="mono">{e.source_ip || "—"}</td>
                          <td className="mono">{e.destination_ip || "—"}</td>
                          <td className="mono">{e.destination_port || "—"}</td>
                          <td>{e.protocol || "—"}</td>
                          <td>
                            <span className={`sev ${e.action === "deny" || e.event_type === "firewall_block" ? "high" : "info"}`}>
                              {e.action || e.event_type || "—"}
                            </span>
                          </td>
                          <td style={{ maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {e.details || "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </>
        );
      case "Threat Intelligence":
        return (
          <>
            <div className="page-header">
              <h1>Threat Intelligence</h1>
              <p>Manage indicators of compromise (IOCs) and view matches against events</p>
            </div>
            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-header"><h3>Add Indicator</h3></div>
              <div className="panel-body">
                <form onSubmit={addThreatIndicator} style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "end" }}>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Type</label>
                    <select className="filter-select" value={tiForm.indicator_type}
                      onChange={(e) => setTiForm({ ...tiForm, indicator_type: e.target.value })}>
                      <option value="ip">IP</option>
                      <option value="domain">Domain</option>
                      <option value="hash">Hash</option>
                      <option value="url">URL</option>
                    </select>
                  </div>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Value *</label>
                    <input className="search-input" style={{ width: 200, paddingLeft: 12 }} placeholder="192.168.1.50 or evil.com"
                      value={tiForm.value} onChange={(e) => setTiForm({ ...tiForm, value: e.target.value })} />
                  </div>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Category</label>
                    <input className="search-input" style={{ width: 140, paddingLeft: 12 }} placeholder="malware, c2..."
                      value={tiForm.threat_category} onChange={(e) => setTiForm({ ...tiForm, threat_category: e.target.value })} />
                  </div>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Confidence</label>
                    <select className="filter-select" value={tiForm.confidence}
                      onChange={(e) => setTiForm({ ...tiForm, confidence: e.target.value })}>
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                    </select>
                  </div>
                  <button type="submit" className="btn btn-primary btn-sm">Add IOC</button>
                </form>
              </div>
            </div>
            <div className="dash-grid" style={{ marginBottom: 16 }}>
          <div className="panel">
            <div className="panel-header"><h3><Activity size={16} /> Event Activity Timeline</h3></div>
            <div className="panel-body">
              {analytics?.timeline?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={analytics.timeline}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis dataKey="day" tick={{ fontSize: 11, fill: "#94a3b8" }} />
                      <YAxis tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Area type="monotone" dataKey="real" stackId="1" stroke="#38bdf8" fill="rgba(56,189,248,0.28)" name="Real" />
                      <Area type="monotone" dataKey="simulated" stackId="1" stroke="#f97316" fill="rgba(249,115,22,0.25)" name="Simulated" />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No timeline data yet</div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header"><h3><Target size={16} /> Top Source IPs</h3></div>
            <div className="panel-body">
              {analytics?.top_source_ips?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={analytics.top_source_ips} layout="vertical" margin={{ left: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis type="number" tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <YAxis type="category" dataKey="source_ip" tick={{ fontSize: 11, fill: "#cbd5e1" }} width={105} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} name="Events" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No source IP telemetry yet</div>
              )}
            </div>
          </div>
        </div>

        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header"><h3><ShieldAlert size={16} /> MITRE ATT&amp;CK Detection Mapping</h3></div>
          <div className="panel-body" style={{ padding: 0 }}>
            {analytics?.mitre_techniques?.length > 0 ? (
              <table className="data-table">
                <thead><tr><th>Technique ID</th><th>Tactic</th><th>Technique</th><th>Detection Rule</th><th>Hits</th></tr></thead>
                <tbody>
                  {analytics.mitre_techniques.map((m) => (
                    <tr key={m.rule_name}>
                      <td className="mono">{m.technique_id}</td>
                      <td>{m.tactic}</td>
                      <td>{m.technique}</td>
                      <td>{m.rule_name}</td>
                      <td className="mono">{m.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="empty-state">No MITRE ATT&amp;CK technique hits recorded yet</div>
            )}
          </div>
        </div>

        <div className="dash-grid">
              <div className="panel">
                <div className="panel-header"><h3>Active Indicators ({threatIndicators.length})</h3></div>
                <div className="panel-body" style={{ padding: 0 }}>
                  {threatIndicators.length === 0 ? (
                    <div className="empty-state">No indicators yet. Add an IP or domain above.</div>
                  ) : (
                    <table className="data-table">
                      <thead><tr><th>Type</th><th>Value</th><th>Category</th><th>Confidence</th><th>Source</th><th>Action</th></tr></thead>
                      <tbody>
                        {threatIndicators.map((i) => (
                          <tr key={i.id}>
                            <td>{i.indicator_type}</td>
                            <td className="mono">{i.value}</td>
                            <td>{i.threat_category || "—"}</td>
                            <td><span className={`sev ${i.confidence === "high" ? "high" : i.confidence === "low" ? "low" : "medium"}`}>{i.confidence}</span></td>
                            <td>{i.source || "—"}</td>
                            <td>
                              <button className="btn btn-danger btn-sm" onClick={() => deactivateThreatIndicator(i.id)}>Remove</button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
              <div className="panel">
                <div className="panel-header"><h3>IOC Matches ({tiMatches.length})</h3></div>
                <div className="panel-body" style={{ padding: 0 }}>
                  {tiMatches.length === 0 ? (
                    <div className="empty-state">No matches against current events. Add IOCs that appear in your event data.</div>
                  ) : (
                    <table className="data-table">
                      <thead><tr><th>IOC</th><th>Event Type</th><th>Source IP</th><th>Time</th></tr></thead>
                      <tbody>
                        {tiMatches.slice(0, 20).map((m, idx) => (
                          <tr key={idx}>
                            <td className="mono">{m.indicator?.value}</td>
                            <td>{m.event?.event_type}</td>
                            <td className="mono">{m.event?.source_ip || "—"}</td>
                            <td className="mono">{timeLabel(m.event?.timestamp)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
            </div>
          </>
        );
      case "Vulnerability Management":
        return (
          <>
            <div className="page-header">
              <h1>Vulnerability Management</h1>
              <p>Track CVEs and asset vulnerabilities. Import or add manually — scanning is not performed unless configured.</p>
            </div>
            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-header"><h3>Add Vulnerability</h3></div>
              <div className="panel-body">
                <form onSubmit={addVulnerability} style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "end" }}>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>CVE ID</label>
                    <input className="search-input" style={{ width: 140, paddingLeft: 12 }} placeholder="CVE-2024-1234"
                      value={vulnForm.cve_id} onChange={(e) => setVulnForm({ ...vulnForm, cve_id: e.target.value })} />
                  </div>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Title *</label>
                    <input className="search-input" style={{ width: 220, paddingLeft: 12 }} placeholder="Remote code execution in ..."
                      value={vulnForm.title} onChange={(e) => setVulnForm({ ...vulnForm, title: e.target.value })} />
                  </div>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>CVSS</label>
                    <input className="search-input" style={{ width: 80, paddingLeft: 12 }} placeholder="7.5"
                      value={vulnForm.cvss_score} onChange={(e) => setVulnForm({ ...vulnForm, cvss_score: e.target.value })} />
                  </div>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Asset</label>
                    <input className="search-input" style={{ width: 140, paddingLeft: 12 }} placeholder="SRV-WEB-01"
                      value={vulnForm.affected_asset} onChange={(e) => setVulnForm({ ...vulnForm, affected_asset: e.target.value })} />
                  </div>
                  <button type="submit" className="btn btn-primary btn-sm">Add</button>
                </form>
              </div>
            </div>
            <div className="panel">
              <div className="panel-body" style={{ padding: 0 }}>
                {vulnList.length === 0 ? (
                  <div className="empty-state">No vulnerabilities recorded. Add one above for lab tracking.</div>
                ) : (
                  <table className="data-table">
                    <thead>
                      <tr><th>CVE</th><th>Title</th><th>CVSS</th><th>Severity</th><th>Asset</th><th>Status</th><th>Discovered</th></tr>
                    </thead>
                    <tbody>
                      {vulnList.map((v) => (
                        <tr key={v.id}>
                          <td className="mono">{v.cve_id || "—"}</td>
                          <td>{v.title}</td>
                          <td className="mono">{v.cvss_score ?? "—"}</td>
                          <td><span className={`sev ${severityClass(v.severity)}`}>{v.severity}</span></td>
                          <td>{v.affected_asset || "—"}</td>
                          <td>
                            <select className="filter-select" style={{ padding: "4px 8px", fontSize: 12 }}
                              value={v.status} onChange={(e) => updateVulnStatus(v.id, e.target.value)}>
                              <option value="open">open</option>
                              <option value="in_progress">in_progress</option>
                              <option value="remediated">remediated</option>
                              <option value="accepted">accepted</option>
                            </select>
                          </td>
                          <td className="mono">{timeLabel(v.discovered_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </>
        );
      case "Case Management":
        return (
          <>
            <div className="page-header">
              <h1>Case Management</h1>
              <p>Investigation workspace for grouping alerts, incidents, and evidence</p>
            </div>
            {simMessage && (
              <div style={{ marginBottom: 14, padding: "10px 16px", borderRadius: 8, background: "rgba(59,130,246,0.12)", border: "1px solid rgba(59,130,246,0.3)", fontSize: 13, color: "#93c5fd" }}>
                {simMessage}
              </div>
            )}
            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-header"><h3>Create Case</h3></div>
              <div className="panel-body">
                <form onSubmit={createCase} style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "end" }}>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Title *</label>
                    <input className="search-input" style={{ width: 260, paddingLeft: 12 }} placeholder="Investigate password spray from 10.0.0.5"
                      value={caseForm.title} onChange={(e) => setCaseForm({ ...caseForm, title: e.target.value })} />
                  </div>
                  <div>
                    <label style={{ fontSize: 12, color: "var(--text-dim)", display: "block", marginBottom: 4 }}>Severity</label>
                    <select className="filter-select" value={caseForm.severity}
                      onChange={(e) => setCaseForm({ ...caseForm, severity: e.target.value })}>
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                      <option value="critical">Critical</option>
                    </select>
                  </div>
                  <button type="submit" className="btn btn-primary btn-sm">Create Case</button>
                </form>
              </div>
            </div>
            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-body" style={{ padding: 0 }}>
                {casesList.length === 0 ? (
                  <div className="empty-state">No cases yet. Create one to start an investigation workspace.</div>
                ) : (
                  <table className="data-table">
                    <thead>
                      <tr><th>Key</th><th>Title</th><th>Severity</th><th>Status</th><th>Assigned</th><th>Created</th><th>Updated</th><th>Action</th></tr>
                    </thead>
                    <tbody>
                      {casesList.map((c) => (
                        <tr key={c.id}>
                          <td className="mono">{c.case_key}</td>
                          <td>{c.title}</td>
                          <td><span className={`sev ${severityClass(c.severity)}`}>{c.severity}</span></td>
                          <td><span className={`status-badge ${c.status}`}>{c.status}</span></td>
                          <td>{c.assigned_to || "Unassigned"}</td>
                          <td className="mono">{timeLabel(c.created_at)}</td>
                          <td className="mono">{timeLabel(c.updated_at)}</td>
                          <td>
                            <button className="btn btn-ghost btn-sm" onClick={() => loadCaseDetail(c.id)}>
                              {selectedCase === c.id ? "Open" : "Inspect"}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
            {caseDetail.case && (
              <div className="panel">
                <div className="panel-header">
                  <h3>{caseDetail.case.case_key} — {caseDetail.case.title}</h3>
                  <select className="filter-select" value={caseDetail.case.status}
                    onChange={(e) => updateCaseStatus(caseDetail.case.id, e.target.value)}>
                    <option value="open">open</option>
                    <option value="investigating">investigating</option>
                    <option value="resolved">resolved</option>
                    <option value="closed">closed</option>
                  </select>
                </div>
                <div className="panel-body">
                  <div className="dash-grid" style={{ marginBottom: 16 }}>
          <div className="panel">
            <div className="panel-header"><h3><Activity size={16} /> Event Activity Timeline</h3></div>
            <div className="panel-body">
              {analytics?.timeline?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={analytics.timeline}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis dataKey="day" tick={{ fontSize: 11, fill: "#94a3b8" }} />
                      <YAxis tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Area type="monotone" dataKey="real" stackId="1" stroke="#38bdf8" fill="rgba(56,189,248,0.28)" name="Real" />
                      <Area type="monotone" dataKey="simulated" stackId="1" stroke="#f97316" fill="rgba(249,115,22,0.25)" name="Simulated" />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No timeline data yet</div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header"><h3><Target size={16} /> Top Source IPs</h3></div>
            <div className="panel-body">
              {analytics?.top_source_ips?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={analytics.top_source_ips} layout="vertical" margin={{ left: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis type="number" tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <YAxis type="category" dataKey="source_ip" tick={{ fontSize: 11, fill: "#cbd5e1" }} width={105} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} name="Events" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No source IP telemetry yet</div>
              )}
            </div>
          </div>
        </div>

        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header"><h3><ShieldAlert size={16} /> MITRE ATT&amp;CK Detection Mapping</h3></div>
          <div className="panel-body" style={{ padding: 0 }}>
            {analytics?.mitre_techniques?.length > 0 ? (
              <table className="data-table">
                <thead><tr><th>Technique ID</th><th>Tactic</th><th>Technique</th><th>Detection Rule</th><th>Hits</th></tr></thead>
                <tbody>
                  {analytics.mitre_techniques.map((m) => (
                    <tr key={m.rule_name}>
                      <td className="mono">{m.technique_id}</td>
                      <td>{m.tactic}</td>
                      <td>{m.technique}</td>
                      <td>{m.rule_name}</td>
                      <td className="mono">{m.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="empty-state">No MITRE ATT&amp;CK technique hits recorded yet</div>
            )}
          </div>
        </div>

        <div className="dash-grid">
                    <div>
                      <h4 style={{ fontSize: 13, marginBottom: 8, color: "#e2e8f0" }}>Case Notes ({caseDetail.notes.length})</h4>
                      <form onSubmit={(e) => addCaseNote(e, caseDetail.case.id)} style={{ display: "flex", gap: 8, marginBottom: 10 }}>
                        <input className="search-input" style={{ flex: 1, paddingLeft: 12 }} placeholder="Add case note..."
                          value={caseNote} onChange={(e) => setCaseNote(e.target.value)} />
                        <button type="submit" className="btn btn-primary btn-sm">Add Note</button>
                      </form>
                      {caseDetail.notes.map((n) => (
                        <div key={n.id} style={{ padding: "6px 0", borderBottom: "1px solid var(--border)", fontSize: 12.5 }}>
                          <div>{n.note}</div>
                          <div style={{ color: "var(--text-dim)", fontSize: 11 }}>{n.author} · {timeLabel(n.created_at)}</div>
                        </div>
                      ))}
                    </div>
                    <div>
                      <h4 style={{ fontSize: 13, marginBottom: 8, color: "#e2e8f0" }}>Linked Evidence ({caseDetail.links.length})</h4>
                      <form onSubmit={(e) => addCaseLink(e, caseDetail.case.id)} style={{ display: "flex", gap: 8, marginBottom: 10 }}>
                        <select className="filter-select" value={caseLinkForm.link_type}
                          onChange={(e) => setCaseLinkForm({ ...caseLinkForm, link_type: e.target.value })}>
                          <option value="alert">alert</option>
                          <option value="incident">incident</option>
                          <option value="event">event</option>
                        </select>
                        <input className="search-input" style={{ width: 90, paddingLeft: 12 }} placeholder="ID"
                          value={caseLinkForm.link_id} onChange={(e) => setCaseLinkForm({ ...caseLinkForm, link_id: e.target.value })} />
                        <button type="submit" className="btn btn-ghost btn-sm">Link</button>
                      </form>
                      {caseDetail.links.map((l) => (
                        <div key={l.id} style={{ padding: "6px 0", borderBottom: "1px solid var(--border)", fontSize: 12.5 }}>
                          {l.link_type} #{l.link_id} · <span style={{ color: "var(--text-dim)" }}>{timeLabel(l.linked_at)}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </>
        );
      case "Reports":
        return (
          <>
            <div className="page-header">
              <h1>Reports</h1>
              <p>Security statistics and exports from live database data</p>
            </div>
            {reportSummary ? (
              <>
                <div className="kpi-grid">
                  <div className="kpi-card">
                    <div className="kpi-label">Total Events</div>
                    <div className="kpi-value">{reportSummary.total_events}</div>
                    <div className="kpi-foot">{reportSummary.simulated_events} simulated · {reportSummary.real_events} real</div>
                  </div>
                  <div className="kpi-card">
                    <div className="kpi-label">Alerts</div>
                    <div className="kpi-value">{reportSummary.total_alerts}</div>
                    <div className="kpi-foot">{reportSummary.open_alerts} open</div>
                  </div>
                  <div className="kpi-card">
                    <div className="kpi-label">Incidents</div>
                    <div className="kpi-value">{reportSummary.total_incidents}</div>
                    <div className="kpi-foot">{reportSummary.open_incidents} open</div>
                  </div>
                  <div className="kpi-card">
                    <div className="kpi-label">Endpoints</div>
                    <div className="kpi-value">{reportSummary.endpoints}</div>
                    <div className="kpi-foot">Registered assets</div>
                  </div>
                  <div className="kpi-card">
                    <div className="kpi-label">Threat Indicators</div>
                    <div className="kpi-value">{reportSummary.threat_indicators}</div>
                    <div className="kpi-foot">Active IOCs</div>
                  </div>
                </div>
                <div className="dash-grid" style={{ marginBottom: 16 }}>
          <div className="panel">
            <div className="panel-header"><h3><Activity size={16} /> Event Activity Timeline</h3></div>
            <div className="panel-body">
              {analytics?.timeline?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={analytics.timeline}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis dataKey="day" tick={{ fontSize: 11, fill: "#94a3b8" }} />
                      <YAxis tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Area type="monotone" dataKey="real" stackId="1" stroke="#38bdf8" fill="rgba(56,189,248,0.28)" name="Real" />
                      <Area type="monotone" dataKey="simulated" stackId="1" stroke="#f97316" fill="rgba(249,115,22,0.25)" name="Simulated" />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No timeline data yet</div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header"><h3><Target size={16} /> Top Source IPs</h3></div>
            <div className="panel-body">
              {analytics?.top_source_ips?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={analytics.top_source_ips} layout="vertical" margin={{ left: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis type="number" tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <YAxis type="category" dataKey="source_ip" tick={{ fontSize: 11, fill: "#cbd5e1" }} width={105} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} name="Events" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No source IP telemetry yet</div>
              )}
            </div>
          </div>
        </div>

        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header"><h3><ShieldAlert size={16} /> MITRE ATT&amp;CK Detection Mapping</h3></div>
          <div className="panel-body" style={{ padding: 0 }}>
            {analytics?.mitre_techniques?.length > 0 ? (
              <table className="data-table">
                <thead><tr><th>Technique ID</th><th>Tactic</th><th>Technique</th><th>Detection Rule</th><th>Hits</th></tr></thead>
                <tbody>
                  {analytics.mitre_techniques.map((m) => (
                    <tr key={m.rule_name}>
                      <td className="mono">{m.technique_id}</td>
                      <td>{m.tactic}</td>
                      <td>{m.technique}</td>
                      <td>{m.rule_name}</td>
                      <td className="mono">{m.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="empty-state">No MITRE ATT&amp;CK technique hits recorded yet</div>
            )}
          </div>
        </div>

        <div className="dash-grid">
                  <div className="panel">
                    <div className="panel-header"><h3>Events by Type</h3></div>
                    <div className="panel-body">
                      {Object.keys(reportSummary.events_by_type || {}).length === 0 ? (
                        <div className="empty-state">No data</div>
                      ) : (
                        <table className="data-table">
                          <thead><tr><th>Event Type</th><th>Count</th></tr></thead>
                          <tbody>
                            {Object.entries(reportSummary.events_by_type || {}).map(([k, v]) => (
                              <tr key={k}><td>{k}</td><td className="mono">{v}</td></tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  </div>
                  <div className="panel">
                    <div className="panel-header"><h3>Alerts by Severity</h3></div>
                    <div className="panel-body">
                      {Object.keys(reportSummary.alerts_by_severity || {}).length === 0 ? (
                        <div className="empty-state">No data</div>
                      ) : (
                        <table className="data-table">
                          <thead><tr><th>Severity</th><th>Count</th></tr></thead>
                          <tbody>
                            {Object.entries(reportSummary.alerts_by_severity || {}).map(([k, v]) => (
                              <tr key={k}>
                                <td><span className={`sev ${severityClass(k)}`}>{k}</span></td>
                                <td className="mono">{v}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  </div>
                </div>
                <div style={{ marginTop: 16, display: "flex", gap: 10 }}>
                  <a className="btn btn-primary" href={`${API}/reports/export/csv`} download>
                    Export Alerts CSV
                  </a>
                  <button className="btn btn-ghost" onClick={loadData}>Refresh Report</button>
                </div>
                <p style={{ marginTop: 10, fontSize: 12, color: "var(--text-dim)" }}>
                  Generated at {timeLabel(reportSummary.generated_at)} · Incident PDF reports available from incident detail (existing report service)
                </p>
              </>
            ) : (
              <div className="empty-state">Loading report data...</div>
            )}
          </>
        );
      case "Playbooks":
        return (
          <>
            <div className="page-header">
              <h1>Playbooks</h1>
              <p>Guided investigation workflows. No automatic blocking — human approval required for containment.</p>
            </div>
            {simMessage && (
              <div style={{ marginBottom: 14, padding: "10px 16px", borderRadius: 8, background: "rgba(59,130,246,0.12)", border: "1px solid rgba(59,130,246,0.3)", fontSize: 13, color: "#93c5fd" }}>
                {simMessage}
              </div>
            )}
            <div className="dash-grid" style={{ marginBottom: 16 }}>
          <div className="panel">
            <div className="panel-header"><h3><Activity size={16} /> Event Activity Timeline</h3></div>
            <div className="panel-body">
              {analytics?.timeline?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={analytics.timeline}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis dataKey="day" tick={{ fontSize: 11, fill: "#94a3b8" }} />
                      <YAxis tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Area type="monotone" dataKey="real" stackId="1" stroke="#38bdf8" fill="rgba(56,189,248,0.28)" name="Real" />
                      <Area type="monotone" dataKey="simulated" stackId="1" stroke="#f97316" fill="rgba(249,115,22,0.25)" name="Simulated" />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No timeline data yet</div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header"><h3><Target size={16} /> Top Source IPs</h3></div>
            <div className="panel-body">
              {analytics?.top_source_ips?.length > 0 ? (
                <div style={{ height: 190 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={analytics.top_source_ips} layout="vertical" margin={{ left: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#243044" />
                      <XAxis type="number" tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <YAxis type="category" dataKey="source_ip" tick={{ fontSize: 11, fill: "#cbd5e1" }} width={105} />
                      <Tooltip contentStyle={{ background: "#1a2332", border: "1px solid #2a3a4f", borderRadius: 8, fontSize: 12 }} />
                      <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} name="Events" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="empty-state">No source IP telemetry yet</div>
              )}
            </div>
          </div>
        </div>

        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header"><h3><ShieldAlert size={16} /> MITRE ATT&amp;CK Detection Mapping</h3></div>
          <div className="panel-body" style={{ padding: 0 }}>
            {analytics?.mitre_techniques?.length > 0 ? (
              <table className="data-table">
                <thead><tr><th>Technique ID</th><th>Tactic</th><th>Technique</th><th>Detection Rule</th><th>Hits</th></tr></thead>
                <tbody>
                  {analytics.mitre_techniques.map((m) => (
                    <tr key={m.rule_name}>
                      <td className="mono">{m.technique_id}</td>
                      <td>{m.tactic}</td>
                      <td>{m.technique}</td>
                      <td>{m.rule_name}</td>
                      <td className="mono">{m.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="empty-state">No MITRE ATT&amp;CK technique hits recorded yet</div>
            )}
          </div>
        </div>

        <div className="dash-grid">
              {(playbooksList.length ? playbooksList : []).map((pb) => (
                <div className="panel" key={pb.id}>
                  <div className="panel-header">
                    <h3>{pb.name}</h3>
                  </div>
                  <div className="panel-body">
                    <p style={{ fontSize: 13, color: "var(--text-muted)", marginBottom: 8 }}>{pb.description}</p>
                    <p style={{ fontSize: 12, color: "var(--text-dim)", marginBottom: 12 }}>
                      Trigger: {pb.trigger_condition || "Manual"}
                    </p>
                    {pb.steps && pb.steps.length > 0 && (
                      <ol style={{ fontSize: 12.5, color: "var(--text-muted)", paddingLeft: 18, marginBottom: 14, lineHeight: 1.6 }}>
                        {pb.steps.map((step, i) => (
                          <li key={i}>{step}</li>
                        ))}
                      </ol>
                    )}
                    <button className="btn btn-primary btn-sm" onClick={() => startPlaybook(pb.id)}>
                      Start Playbook Run
                    </button>
                    {pb.recent_runs && pb.recent_runs.length > 0 && (
                      <div style={{ marginTop: 12, borderTop: "1px solid var(--border)", paddingTop: 10 }}>
                        <div style={{ fontSize: 11.5, color: "var(--text-dim)", marginBottom: 6 }}>Recent Runs</div>
                        {pb.recent_runs.map((run) => (
                          <div key={run.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12, padding: "4px 0" }}>
                            <span>Run #{run.id} · <span className={`status-badge ${run.status === "completed" ? "resolved" : "investigating"}`}>{run.status}</span></span>
                            {run.status !== "completed" && (
                              <button className="btn btn-ghost btn-sm" onClick={() => completePlaybookRun(run.id)}>Complete</button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              ))}
              {playbooksList.length === 0 && (
                <div className="empty-state">No playbooks loaded. Ensure the backend seeded default playbooks.</div>
              )}
            </div>
          </>
        );
      case "Practical Lab":
        return (
          <>
            <div className="page-header">
              <h1>NIELIT Practical Lab</h1>
              <p>Simulate security events for hands-on detection and investigation practice. All events are marked as simulated.</p>
            </div>
            {simMessage && (
              <div style={{ marginBottom: 16, padding: "10px 16px", borderRadius: 8, background: "rgba(59,130,246,0.12)", border: "1px solid rgba(59,130,246,0.3)", fontSize: 13, color: "#93c5fd" }}>
                {simMessage}
              </div>
            )}
            <div className="dash-grid three">
              {(simScenarios.length ? simScenarios : [
                { id: "failed_logins", name: "Failed Login Attempts", description: "Multiple failed logins for one user" },
                { id: "password_spray", name: "Password Spraying", description: "Failed logins against many usernames from one IP" },
                { id: "login_after_failures", name: "Successful Login After Failures", description: "Failed logins followed by success" },
                { id: "privilege_escalation", name: "Privilege Escalation", description: "Process with elevated privileges" },
                { id: "suspicious_process", name: "Suspicious Process Execution", description: "Known suspicious binary" },
                { id: "port_scan", name: "Port Scan Activity", description: "Connections to many ports" },
                { id: "firewall_blocks", name: "Firewall Blocked Traffic", description: "Series of blocked connections" },
                { id: "suspicious_dns", name: "Suspicious DNS Activity", description: "Queries to suspicious domains" },
                { id: "malware_indicator", name: "Malware Indicator", description: "Behavioral malware indicator" },
                { id: "file_modification", name: "Sensitive File Modification", description: "Critical system path change" },
              ]).map((sc) => (
                <div className="panel" key={sc.id}>
                  <div className="panel-body">
                    <h3 style={{ fontSize: 14, marginBottom: 6, color: "#e2e8f0" }}>{sc.name}</h3>
                    <p style={{ fontSize: 12.5, color: "var(--text-dim)", marginBottom: 14, minHeight: 36 }}>{sc.description}</p>
                    <button
                      className="btn btn-primary btn-sm"
                      disabled={simRunning === sc.id}
                      onClick={() => runSimulator(sc.id)}
                    >
                      {simRunning === sc.id ? "Running..." : "Run Simulation"}
                    </button>
                  </div>
                </div>
              ))}
            </div>
            <div className="panel" style={{ marginTop: 20 }}>
              <div className="panel-header"><h3>NIELIT Guided Lab Exercises ({labsList.filter((l) => l.progress?.status === "completed").length}/{labsList.length} completed)</h3></div>
              <div className="panel-body">
                {labsList.length === 0 ? (
                  <div className="empty-state">No guided lab exercises loaded</div>
                ) : (
                  <div className="dash-grid">
                    {labsList.map((lab) => {
                      const progStatus = lab.progress?.status || "not_started";
                      return (
                        <div key={lab.id} style={{ padding: 14, borderRadius: 10, border: "1px solid var(--border)", background: "var(--bg-panel)" }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                            <strong style={{ fontSize: 13.5, color: "#f1f5f9" }}>{lab.title}</strong>
                            <span className={`status-badge ${progStatus === "completed" ? "resolved" : progStatus === "in_progress" ? "investigating" : "closed"}`}>
                              {progStatus.replace("_", " ")}
                            </span>
                          </div>
                          <p style={{ fontSize: 12.5, color: "var(--text-muted)", marginBottom: 8 }}>{lab.objective}</p>
                          {lab.steps && lab.steps.length > 0 && (
                            <ol style={{ fontSize: 12, color: "var(--text-dim)", paddingLeft: 18, marginBottom: 10, lineHeight: 1.5 }}>
                              {lab.steps.map((st, idx) => <li key={idx}>{st}</li>)}
                            </ol>
                          )}
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                            <button className="btn btn-ghost btn-sm" onClick={() => updateLabStatus(lab.id, "in_progress")}>In Progress</button>
                            <button className="btn btn-primary btn-sm" onClick={() => updateLabStatus(lab.id, "completed")}>Mark Completed</button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
            <div className="panel" style={{ marginTop: 20 }}>
              <div className="panel-header"><h3>How to use for NIELIT practicals</h3></div>
              <div className="panel-body" style={{ fontSize: 13.5, color: "var(--text-muted)", lineHeight: 1.7 }}>
                <ol style={{ paddingLeft: 20 }}>
                  <li>Pick a scenario above and click <strong>Run Simulation</strong>.</li>
                  <li>Events are stored with origin = <code>simulated</code> and appear under SIEM Search / Overview.</li>
                  <li>Detection rules automatically evaluate the new events and may create alerts.</li>
                  <li>Open <strong>Alerts</strong> and <strong>Incidents</strong> to practice investigation.</li>
                  <li>Use SIEM Search to filter by username, IP, or event type.</li>
                </ol>
              </div>
            </div>
          </>
        );
      case "Settings":
        return (
          <>
            <div className="page-header">
              <h1>Settings</h1>
              <p>Detection rules, data sources, and system configuration</p>
            </div>
            {simMessage && (
              <div style={{ marginBottom: 14, padding: "10px 16px", borderRadius: 8, background: "rgba(59,130,246,0.12)", border: "1px solid rgba(59,130,246,0.3)", fontSize: 13, color: "#93c5fd" }}>
                {simMessage}
              </div>
            )}
            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-header"><h3>Detection Rules</h3></div>
              <div className="panel-body" style={{ padding: 0 }}>
                {detectionRules.length === 0 ? (
                  <div className="empty-state">No detection rules loaded</div>
                ) : (
                  <table className="data-table">
                    <thead>
                      <tr><th>Rule</th><th>Category</th><th>Severity</th><th>Threshold</th><th>Window</th><th>Triggers</th><th>Status</th><th>Action</th></tr>
                    </thead>
                    <tbody>
                      {detectionRules.map((r) => {
                        const draft = ruleEdits[r.id] || {};
                        return (
                          <tr key={r.id}>
                            <td>{r.name}</td>
                            <td style={{ textTransform: "capitalize" }}>{r.category || "—"}</td>
                            <td><span className={`sev ${severityClass(r.severity)}`}>{r.severity}</span></td>
                            <td>
                              <input type="number" min="1" max="1000" className="search-input" style={{ width: 68, padding: "4px 8px" }}
                                value={draft.threshold ?? r.threshold}
                                onChange={(e) => setRuleEdits({ ...ruleEdits, [r.id]: { ...draft, threshold: e.target.value } })} />
                            </td>
                            <td>
                              <input type="number" min="1" max="1440" className="search-input" style={{ width: 68, padding: "4px 8px" }}
                                value={draft.time_window_minutes ?? r.time_window_minutes}
                                onChange={(e) => setRuleEdits({ ...ruleEdits, [r.id]: { ...draft, time_window_minutes: e.target.value } })} />
                            </td>
                            <td className="mono">{r.trigger_count || 0}</td>
                            <td>
                              <span className={`status-badge ${r.enabled ? "resolved" : "closed"}`}>
                                {r.enabled ? "Enabled" : "Disabled"}
                              </span>
                            </td>
                            <td>
                              <div style={{ display: "flex", gap: 6 }}>
                                <button className="btn btn-primary btn-sm" onClick={() => saveDetectionRuleConfig(r)}>Save</button>
                                <button className="btn btn-ghost btn-sm" onClick={() => toggleDetectionRule(r.id)}>
                                  {r.enabled ? "Disable" : "Enable"}
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-header">
                <h3>Data Sources</h3>
                <button className="btn btn-primary btn-sm" onClick={connectAllLogSources}>Connect All</button>
              </div>
              <div className="panel-body" style={{ padding: 0 }}>
                <table className="data-table">
                  <thead><tr><th>Source</th><th>Type</th><th>Events</th><th>Last Event</th><th>Status</th><th>Action</th></tr></thead>
                  <tbody>
                    {(logSources.length ? logSources : [
                      { name: "Windows Logs", source_type: "windows", status: "connected" },
                      { name: "Firewall Logs", source_type: "firewall", status: "connected" },
                      { name: "DNS Logs", source_type: "dns", status: "connected" },
                      { name: "EDR", source_type: "edr", status: "connected" },
                      { name: "CloudTrail", source_type: "cloudtrail", status: "connected" },
                      { name: "Linux Auth Logs", source_type: "linux", status: "connected" },
                    ]).map((ds) => (
                      <tr key={ds.name}>
                        <td>{ds.name}</td>
                        <td>{ds.source_type || "—"}</td>
                        <td className="mono">{ds.events_count ?? 0}</td>
                        <td className="mono">{timeLabel(ds.last_event_at)}</td>
                        <td><span className={`ds-status ${ds.status}`}>{ds.status?.replace("_", " ")}</span></td>
                        <td>
                          {ds.id && (
                            <button className="btn btn-ghost btn-sm" onClick={() => toggleLogSource(ds.id)}>
                              {ds.status === "connected" ? "Disconnect" : "Connect"}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="panel">
              <div className="panel-header"><h3>SOC Audit Trail ({auditLogs.length})</h3></div>
              <div className="panel-body" style={{ padding: 0 }}>
                {auditLogs.length === 0 ? (
                  <div className="empty-state">No audit trail events recorded yet. Actions like rule edits, IOC updates, and alert triage will appear here.</div>
                ) : (
                  <table className="data-table">
                    <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Details</th></tr></thead>
                    <tbody>
                      {auditLogs.slice(0, 25).map((log) => (
                        <tr key={log.id}>
                          <td className="mono">{timeLabel(log.timestamp)}</td>
                          <td>{log.actor || "system"}</td>
                          <td className="mono">{log.action}</td>
                          <td>{log.resource_type ? `${log.resource_type}${log.resource_id ? ` #${log.resource_id}` : ""}` : "—"}</td>
                          <td>{log.details || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </>
        );
      default: return renderOverview();
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Shield size={22} /></div>
          <div className="brand-text">
            <strong>SOC <span>Sentinel</span></strong>
            <small>NIELIT Platform</small>
          </div>
        </div>

        <div className="nav-section">
          <div className="nav-caption">Main Navigation</div>
          <nav className="side-nav">
            {MAIN_NAV.map((item) => {
              const Icon = item.icon;
              return (
                <button key={item.id} className={`nav-item ${section === item.id ? "active" : ""}`} onClick={() => setSection(item.id)}>
                  <Icon size={17} />{item.label}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="data-sources-panel">
          <h4>Data Sources</h4>
          {(logSources.length ? logSources : [
            { name: "Windows Logs", status: "connected" },
            { name: "Firewall Logs", status: "connected" },
            { name: "DNS Logs", status: "connected" },
            { name: "EDR", status: "connected" },
            { name: "CloudTrail", status: "connected" },
            { name: "Linux Auth Logs", status: "connected" },
          ]).slice(0, 6).map((ds) => (
            <div className="ds-item" key={ds.name}>
              <span>{ds.name}</span>
              <span className={`ds-status ${ds.status}`}>{ds.status.replace("_", " ")}</span>
            </div>
          ))}
          <button className="view-all-sources" onClick={() => setSection("Settings")}>View All Sources</button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <nav className="topbar-nav">
              {TOP_NAV.map((label) => {
                const active =
                  (label === "Dashboard" && section === "Overview") ||
                  (label === "Cases" && section === "Case Management") ||
                  section === label;
                return (
                  <button key={label} className={active ? "active" : ""} onClick={() => handleTopNav(label)}>{label}</button>
                );
              })}
            </nav>
          </div>
          <div className="topbar-right">
            <div className="live-indicator"><span className="live-dot" />Live</div>
            <button className="refresh-btn" onClick={loadData} disabled={loading}>
              <RefreshCw size={14} className={loading ? "spin" : ""} />Refresh
            </button>
          </div>
        </header>
        <main className="content">{renderContent()}</main>
      </div>

      <style>{`.spin{animation:spin .8s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}`}</style>
    </div>
  );
}
