# Project Overview: AI-Powered Automated SOC Cyber Range & Realistic L1 Shift Simulator

## 1. Executive Summary
The **AI SOC Cyber Range & L1 Shift Simulator** is an end-to-end autonomous cybersecurity training platform designed to simulate a real-world enterprise Security Operations Center (SOC) on a local Windows 11 workstation. It merges an **AI Red Team Simulator** (safe, allowlisted threat behavior generation) with a **Human Blue Team SOC Analyst Workbench** (incident investigation, Splunk SIEM integration, and triage evaluation).

The platform captures live Windows operating system telemetry, kernel-level process and network monitoring via **Microsoft Sysmon**, and streams events through the **Splunk Universal Forwarder** into **Splunk Enterprise** (`index=windows`). Over 140,000+ live events are actively indexed, queryable in real-time, and mapped to the **MITRE ATT&CK framework**.

---

## 2. High-Level Architecture & Data Flow

```
[ AI Red Team Simulator ] ──> Executes benign, allowlisted action (Auth spray, LOLBin, File drop)
           │
           ▼
[ Windows 11 Host Sensors ] ──> Windows Event Logs (4624, 4625, 4688, 4799) + Sysmon v15.22 (1, 3, 11)
           │
           ▼
[ Splunk Universal Forwarder ] ──> Transport pipeline over TCP port 9997 (mgmt port 8091)
           │
           ▼
[ Splunk Enterprise (SIEM) ] ──> Ingests into index=windows; props.conf extracts XML fields
           │
           ▼ (Splunk REST API - https://localhost:8089)
[ SOC Shift Engine & Workbench ]
    ├── Alert Queue (Open, In Progress, Escalated, Closed)
    ├── Live SPL Search Bar (Embedded Splunk querying)
    ├── Analyst Disposition (True Positive, False Positive, Benign True Positive)
    ├── Metrics Engine (MTTD, MTTR, Accuracy %, Evidence Quality, Score / 100)
    └── Shift Handover Engine (Automated Markdown & JSON reports)
```

---

## 3. Core Modules & Engineering Details

### A. AI Red Team Simulator (`simulations/`)
- **Safety First:** Operates strictly on `localhost` (`127.0.0.1`) and isolated temporary directories (`C:\SOC-AI-Lab\temp\`).
- **No Arbitrary LLM Execution:** An allowlisted catalog (`scenarios/catalog.json`) defines static, parameterized Python and PowerShell scripts.
- **Two-Phase Approval Gate:** Requires explicit human confirmation before executing any scenario.
- **Atomic Global Emergency Stop:** Instant kill switch (`controller/emergency_stop.py`) that terminates any running simulation subprocesses.
- **Implemented Attack Levels:**
  - **Level 1 (Authentication):** Single failed logon (4625), password spray / brute force (6 attempts in 5s).
  - **Level 2 (Process Monitoring):** LOLBin abuse (`certutil.exe` file hashing), Base64 obfuscated PowerShell execution.
  - **Level 3 (File Monitoring):** Canary executable dropped in `C:\SOC-AI-Lab\temp` (Sysmon Event ID 11).
  - **Level 4 (Network Monitoring):** Local port probe / socket callback (Sysmon Event ID 3).
  - **Level 5 (Privilege & Recon):** Local group enumeration (`net localgroup Administrators` - Event ID 4799).
  - **Level 6 (Multi-Stage APT):** End-to-end kill chain combining recon, auth spray, LOLBin, file drop, and callback.

### B. Enterprise SIEM & Telemetry Pipeline (`splunk/`)
- **Splunk Enterprise 10.4.0:** Ingestion server listening on TCP `9997`, web UI at `http://localhost:8000`, management API at `https://localhost:8089`.
- **Splunk Universal Forwarder 10.6.1.1:** Runs as `LocalSystem` to read low-level security channels without permission errors. Management port set to `8091` to avoid conflicts with Splunk Enterprise (8089).
- **Microsoft Sysmon v15.22:** Deployed with a dedicated SOC profile XML capturing SHA256/MD5 hashes, network connections on critical ports, file drops in Temp/Downloads, and registry Run keys.
- **Field Extraction (`props.conf`):** Custom XML extraction on Search Head automatically exposes `EventCode`, `Image`, `CommandLine`, `ParentImage`, `User`, `DestinationIp`, and `DestinationPort`.

### C. Realistic SOC Shift Simulation Mode (`shift/`)
- **Dynamic Alert Queue (`shift/queue.py`):** Simulates an enterprise L1 shift ticket queue (`INC-2026-001` to `INC-2026-005`) with a realistic mix of:
  - **True Positives (TP):** Password spraying, Base64 PowerShell execution.
  - **False Positives (FP):** Internal database optimizer runs (`splunk-optimize.exe`).
  - **Benign True Positives (B-TP):** Authorized administrative audit queries (`net.exe localgroup Administrators`).
- **Analyst Investigation Workbench (`shift/workbench.py`):**
  - Allows the analyst to claim tickets, review initial indicators, and formulate SPL searches.
  - Submits case notes, evidence artifacts (Event IDs, Image paths, user accounts), and selects final disposition (`Close as FP`, `Close as Benign`, `Escalate to Tier 2 / Incident Response`).
  - Strict Blind Evaluation: Does not reveal ground truth until the verdict is officially submitted.
- **SOC KPI & Performance Tracking (`shift/metrics.py`):**
  - **Mean Time to Detect (MTTD):** Measures time from alert generation to analyst ticket claim.
  - **Mean Time to Respond (MTTR):** Measures time from claim to verdict submission.
  - **Classification Accuracy (%):** Percentage of correct verdicts against ground truth.
  - **Evidence Quality (0–100):** Validates presence of key EventCodes, process names, and thorough case notes.
  - **Composite Shift Score (0–100):** Weighted score (45% Accuracy, 30% Evidence, 25% Pacing) generating an industry grade (`A+ Senior L1 Ready`, `A Competent`, etc.).
- **Shift Handover Reporting (`shift/handover.py`):**
  - Automatically compiles markdown and JSON shift handover logs into `reports/archive/`.
  - Details shift metrics, closed cases, open tickets, Tier 2 escalations, and actionable watchpoints for the oncoming shift analyst.

### D. User Interfaces (`controller/` & `dashboard/`)
- **FastAPI Web Dashboard (`dashboard/app.py`):** Dark-mode responsive web GUI running on `http://127.0.0.1:5050`. Features real-time KPI scorecards, interactive ticket claim/submit workflow, live Splunk search terminal, one-click Red Team triggers, and emergency stop.
- **Interactive Terminal CLI (`controller/cli.py`):** Rich console application supporting natural language queries (e.g. *"simulate brute force"*, *"shift status"*, *"generate handover"*).

---

## 4. Key Technologies Used
- **OS:** Windows 11 (64-bit)
- **SIEM:** Splunk Enterprise 10.4.0 (SPL, REST API, REST search jobs)
- **Log Transport:** Splunk Universal Forwarder 10.6.1.1
- **Host Sensors:** Microsoft Sysmon v15.22, Windows Security Auditing (auditpol, EventID 4688 command-line auditing)
- **Backend & Core:** Python 3.10, FastAPI, Uvicorn, Pydantic, Requests, Rich
- **Scripting:** PowerShell 5.1, Batch

---

## 5. Sample Real-World Investigation Flow

1. **Alert Ingestion:** Alert `INC-2026-001` pops up in the SOC Queue: *"Multiple Failed Logons Detected from Local IP"* (Severity: High).
2. **Triage:** The L1 analyst claims the ticket (starting the MTTR timer).
3. **Splunk SPL Query:** The analyst runs:
   ```spl
   index=windows EventCode=4625 | stats count as failures, values(user) as targeted_users by src_ip | where failures > 4
   ```
4. **Analysis:** The analyst identifies 6 rapid failed attempts from `127.0.0.1` targeting accounts `admin`, `root`, `sqladmin`.
5. **Verdict Submission:**
   - Classification: `True Positive`
   - Action: `Escalate to Tier 2 / Incident Response`
   - Case Notes: *"Brute-force password spray observed targeting built-in admin accounts. Recommended IP quarantine and user account audit."*
   - Evidence: `EventCode: 4625`, `User: admin, root, sqladmin`.
6. **Scoring & Handover:** System evaluates accuracy, updates MTTD/MTTR, awards 100/100 score, and writes the incident into the Shift Handover Report.
