# CyberGuard SOC V3.0

A dark-mode **Security Operations Center (SOC) Dashboard & Authentication Log Analyzer** built with Python, Streamlit, Pandas, Plotly, SQLite3, PowerShell (`Get-WinEvent`), `fpdf2`, and Pytest.

---

## Architecture

```text
  Windows Security Log (Get-WinEvent) / --simulate
                   │
                   ▼
           collector.py (5s polling daemon)
                   │
                   ▼
        data/cyberguard.db (SQLite3 WAL)
          ├── events
          ├── alerts      ◄── utils/alert_engine.py
          ├── incidents
          └── collector_status
                   │
                   ▼
     app.py (11-Page Streamlit SOC Console)
```

### Project Structure
- `app.py` — Main 11-page Streamlit SOC dashboard (`Overview`, `Log Analyzer`, `Suspicious IPs`, `Analytics`, `Live Monitor`, `Alert Center`, `Windows Events`, `Incident History`, `Reports`, `Settings`, `About`).
- `collector.py` — Standalone background Windows Security Event Log collector using PowerShell `Get-WinEvent` with `--simulate` and automatic non-Admin fallback.
- `utils/database.py` — SQLite3 schema, WAL mode, indexes, migrations, and CRUD helpers.
- `utils/alert_engine.py` — Automated High/Medium/Low severity detection engine with 15-minute incident deduplication.
- `utils/analyzer.py` — Strict CSV validation (`ipaddress`), KPIs, 10-minute rolling burst detection, and username-spraying analysis.
- `utils/report_generator.py` — Scoped report builder (Daily, Weekly, Failed Logins, Suspicious Alerts) with CSV and PDF (`fpdf2`) exports.
- `utils/sample_data.py` — Realistic sample login CSV generator.
- `tests/` — Pytest unit and Streamlit `AppTest` UI smoke tests.

---

## Windows Event ID Reference

| Event ID | Event Type | Severity / SOC Role |
| :--- | :--- | :--- |
| `4624` | Successful Logon | Baseline logon tracking & off-hours activity (`Low` if repeated `22:00–05:59`) |
| `4625` | Failed Logon | Brute-force bursts (`5–9` in 10m = `Medium`, `>= 10` in 10m = `High`) & password spraying (`Medium`) |
| `4740` | Account Lockout | `High` severity alert |
| `1102` | Audit Log Cleared | `High` severity critical tamper alert |
| `4719` | System Audit Policy Changed | `High` severity policy modification alert |

---

## Running CyberGuard SOC V3.0

### 1. Install Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Launch the Dashboard
```powershell
.\.venv\Scripts\streamlit.exe run app.py
```

### 3. Administrator Privileges vs. Simulation Mode
- **Real Windows Security Logs:** Windows restricts the `Security` event log to Administrators. To collect live `4624`/`4625`/`4740`/`1102`/`4719` events from your machine, launch PowerShell **Run as Administrator** before starting Streamlit or `collector.py`.
- **Simulation Mode (`--simulate`):** When running without Administrator privileges (or by checking **Simulate Mode** on the **Live Monitor** page), `collector.py` safely generates realistic simulated Windows Security events:
  ```powershell
  .\.venv\Scripts\python.exe collector.py --simulate --interval 5
  ```

### 4. Run Automated Tests
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
