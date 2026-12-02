# SOC Sentinel – Advanced SIEM & Cybersecurity Operations Platform

Professional Security Operations Center (SOC) platform for **NIELIT cybersecurity education**, practical laboratory training, and security monitoring.

Built on top of the original Mini SIEM project. Existing features and data are preserved.

## Features

- **Overview Dashboard** – Live KPIs, alert distribution, system status, recent alerts/incidents/events
- **Practical Lab Simulator** – 10 attack scenarios (brute force, password spray, port scan, malware, DNS, etc.)
- **Detection Engine** – 10 configurable rules with thresholds and time windows
- **Alert Management** – Acknowledge, resolve, reopen, create incident from alert
- **Incident Management** – Create, assign, notes, timeline, AI analysis, PDF reports
- **SIEM Search** – Filter events by username, IP, type, details
- **Endpoint Security** – Register and track Windows/Linux endpoints
- **Network Watch** – Connection and firewall activity (no ping tools)
- **Threat Intelligence** – IOC management (IP/domain/hash/url) with event matching
- **Vulnerability Management** – CVE tracking with CVSS
- **Case Management** – Investigation workspaces
- **Playbooks** – Guided investigation workflows (human-approved, no auto-blocking)
- **Reports** – Summary statistics and CSV export
- **Settings** – Detection rules and data source status
- **Real-time Monitor** – Live event stream with pause/resume

## Technology Stack

| Layer    | Technology        |
|----------|-------------------|
| Backend  | Python, FastAPI   |
| Database | SQLite            |
| Frontend | React 19, Vite, Recharts, Lucide |

## Project Structure

```
mini-siem/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI application
│   │   ├── core/database.py     # DB layer & migrations
│   │   ├── collectors/
│   │   │   └── lab_simulator.py # NIELIT lab event simulator
│   │   ├── detection/
│   │   │   └── engine.py        # Modular detection engine
│   │   ├── services/            # AI analysis, PDF reports
│   │   └── windows_collector.py # Windows Event Log collector
│   ├── siem.db                  # SQLite database
│   └── requirements.txt         # Local Python dependencies (no API keys needed)
└── frontend/
    └── src/
        ├── App.jsx              # SOC Sentinel UI
        └── App.css              # Dark navy theme
```

## Quick Start (Windows 11 / PowerShell)

### Backend

```powershell
cd "C:\Users\HP\Downloads\ssss (2)\ssss\mini-siem\backend"


# Create venv if needed
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Start API
python -m uvicorn app.main:app --reload
```

API: http://127.0.0.1:8000  
Docs: http://127.0.0.1:8000/docs

### Frontend

```powershell
cd "C:\Users\HP\Downloads\ssss (2)\ssss\mini-siem\frontend"

npm.cmd install
npm.cmd run dev
```

UI: http://localhost:5173

## NIELIT Demonstration Flow

1. Open **Practical Lab** → Run **Password Spraying**
2. Open **Alerts** → Click **Create Incident**
3. Open **Threat Intelligence** → Add the source IP as an IOC
4. Open **Case Management** → Create a case for the investigation
5. Open **Playbooks** → Start **Brute Force Investigation**
6. Open **Reports** → Review statistics and export CSV
7. Open **Network Watch** after running a Port Scan simulation
8. Open **Endpoint Security** → Register a lab machine

All simulated events are marked `origin = simulated`.

## Important Notes

- **No Ping tools** are included anywhere in the project.
- Data source statuses reflect real configuration (default: not_configured).
- Dashboard statistics come from the database, not hardcoded values.
- Playbooks do not automatically block accounts or IPs.
- Windows collector (`windows_collector.py`) requires `pywin32` and runs on Windows only.

## License

Educational use – NIELIT cybersecurity training.
