# 🛡️ AI-Powered Automated SOC Cyber Range & Realistic L1 Shift Simulator

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Splunk](https://img.shields.io/badge/SIEM-Splunk%20Enterprise-000000?logo=splunk&logoColor=white)](https://www.splunk.com/)
[![Sysmon](https://img.shields.io/badge/Telemetry-Microsoft%20Sysmon-0078D6?logo=windows&logoColor=white)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)](https://attack.mitre.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

An end-to-end **Security Operations Center (SOC) Tier 1 Cyber Range & Shift Simulator** built for Windows workstations. It pairs a **safe, allowlisted AI Red Team Simulator** with a **live Splunk Enterprise + Microsoft Sysmon SIEM pipeline** and an interactive **Cyber Hacker HUD Web Dashboard** featuring a **3-tier Beginner-to-Advanced SOC Training System**.

---

## 🎯 Why This Project?

Most cybersecurity labs rely on static, pre-recorded log files. This platform generates **real-time, authentic Windows Security & Sysmon telemetry** on your local machine, streams it via **Splunk Universal Forwarder** into **Splunk Enterprise**, and challenges the analyst to investigate, query with SPL, and triage live incidents—just like a real Tier 1 SOC shift.

---

## 🏗️ System Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│                 AI RED TEAM ADVERSARY BOT (simulations/)                 │
│  Safe, allowlisted, localhost-only attack emulation + Two-Phase Approval │
└────────────────────────────────────┬─────────────────────────────────────┘
                                     │ Generates Live Host Activity
                                     ▼
┌──────────────────────────────────────────────────────────────────────────┐
│               WINDOWS HOST SENSORS & MICROSOFT SYSMON                    │
│  Windows Event Logs (4624, 4625, 4688, 4720, 4732, 4799) + Sysmon (1,3,11,22) │
└────────────────────────────────────┬─────────────────────────────────────┘
                                     │ Splunk Universal Forwarder (TCP 9997)
                                     ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                 SPLUNK ENTERPRISE SIEM (index=windows)                   │
│       Real-time ingestion, custom props.conf field extractions, SPL      │
└────────────────────────────────────┬─────────────────────────────────────┘
                                     │ Splunk REST API (https://localhost:8089)
                                     ▼
┌──────────────────────────────────────────────────────────────────────────┐
│           SOC CYBER RANGE WEB DASHBOARD (http://127.0.0.1:5050)          │
│  • Collapsible 3-Pane Cyber Hacker HUD                                   │
│  • Difficulty Filter [ALL | Beginner | Intermediate | Advanced]          │
│  • Dedicated SOC Learning Mode & In-Workbench SPL Tutor                  │
│  • Live Splunk SPL Query Terminal                                        │
│  • Blind Evaluation, MTTD/MTTR Scoring & Shift Handover Reports          │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## 📸 Screenshots

### 1. Cyber Hacker HUD — 3-Pane SOC Analyst Workbench
![Cyber Hacker HUD Dashboard](docs/screenshots/01_cyber_hud_dashboard.png)

### 2. In-Workbench SPL Learning Tutor & Live Splunk Query Results
![SPL Learning Tutor and Splunk Search](docs/screenshots/02_spl_tutor_and_search.png)

### 3. Dedicated SOC Learning Mode (30 Progressive Scenarios)
![SOC Learning Mode](docs/screenshots/03_learning_mode.png)

### 4. Transit Infrastructure SOC Monitor (Mumbai Metro Operations View)
![Mumbai Metro Transit SOC](docs/screenshots/04_mumbai_metro_soc.png)

---

## ✨ Key Features

### 1. 🎓 Beginner-to-Advanced SOC Learning Mode (30 Scenarios)
- **Level 1 — Beginner (10 Scenarios):** Successful Logon (`4624`), Single Failed Logon (`4625`), Process Creation (`4688`), Basic PowerShell, Temp File Creation (`Sysmon 11`), Local User Created (`4720`), Group Membership Change (`4732`), DNS Queries (`Sysmon 22`), Basic Network Connection (`Sysmon 3`).
- **Level 2 — Intermediate (10 Scenarios):** Brute-Force / Password Spraying, Local Admin Group Enumeration (`4799`), LOLBin Abuse (`certutil.exe`), Parent-Child Process Lineage (`powershell.exe -> cmd.exe`), Executable Drops in Temp, Scheduled Task Creation.
- **Level 3 — Advanced (10 Scenarios):** Base64 Encoded PowerShell (`-EncodedCommand`), Password Spray Followed by Successful Logon, Multi-Stage APT Kill-Chain Correlation, Privilege Escalation & Persistence Indicators.
- **Difficulty Selector Filter:** Filter the live alert queue instantly (`ALL`, `BEG (L1)`, `INT (L2)`, `ADV (L3)`).

### 2. 🧑‍🏫 In-Workbench SPL Learning Assistance (Tutor)
- Explains what each alert and Windows/Sysmon Event ID means in plain language.
- Provides step-by-step investigation guidance and highlights expected evidence fields (`user`, `FailureReason`, `CommandLine`, `ParentImage`, `DestinationIp`).
- Explains SPL commands (`index=`, `table`, `stats`, `where`, `transaction`) **without spoiling the ground-truth verdict**.

### 3. 📈 Progressive Unlocking & Blind Evaluation
- **Strict Blind Evaluation:** Ground truth is hidden until the analyst submits their verdict (`True Positive`, `False Positive`, `Benign True Positive`), action, evidence, and case notes.
- **Performance-Based Progression:** Intermediate unlocks after completing ≥3 Beginner investigations with ≥70% accuracy; Advanced unlocks after ≥3 Intermediate investigations with ≥75% accuracy.
- **Admin Override:** Includes an `🔓 Admin Unlock` toggle for testing and instructor demos.

### 4. 🤖 Autonomous AI Red Team Adversary Bot
- Emulates a multi-stage adversary (`APT-Phantom`) at selectable speeds (`25s`, `60s`, `120s`), injecting real telemetry into Splunk and generating live tickets in the SOC queue.

### 5. 📊 SOC KPI Metrics & Shift Handover Reporting
- Tracks **MTTD** (Mean Time to Detect), **MTTR** (Mean Time to Respond), **Classification Accuracy (%)**, and **Composite Shift Score (0–100)**.
- Generates automated Markdown & JSON **Shift Handover Reports** in `reports/archive/`.

### 6. 🔒 Safety-First Architecture
- **Allowlisted Scenarios Only:** No arbitrary shell execution or LLM-generated commands.
- **Localhost Isolation:** All simulations target `127.0.0.1` and `C:\SOC-AI-Lab\temp`.
- **Two-Phase Approval Gate** & **Atomic Global Emergency Kill Switch** (`controller/emergency_stop.py`).

---

## 📂 Project Structure

```text
SOC-AI-Lab/
├── agent/                  # Autonomous AI Red Team bot & dialog manager
├── config/                 # Configuration templates (settings.example.json)
├── controller/             # Main entrypoint, CLI, & global emergency stop
├── dashboard/              # FastAPI Cyber Hacker HUD web server (port 5050)
├── detections/             # Detection rules & engine
├── documentation/          # Architecture specs & guides
├── scenarios/              # Allowlisted scenario catalog & manager
├── shift/                  # 30-scenario queue, progression, metrics, & handover
├── simulations/            # Safe Python/PowerShell telemetry generators
├── splunk/                 # Splunk REST API client
├── tests/                  # Automated verification & learning mode test suites
├── requirements.txt        # Python dependencies
├── start_range.bat         # Windows quick-launch script
└── README.md
```

---

## 🚀 Quickstart & Setup

### Prerequisites
- **OS:** Windows 10 / 11 (64-bit)
- **Python:** 3.10+
- **SIEM:** [Splunk Enterprise](https://www.splunk.com/) (Management API on port `8089`, Web on `8000`, `windows` index created) + Splunk Universal Forwarder
- **Telemetry:** [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) logging to `Microsoft-Windows-Sysmon/Operational`

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/<your-username>/AI-SOC-Cyber-Range.git
   cd AI-SOC-Cyber-Range
   ```

2. **Install Python dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure Splunk credentials:**
   Copy `config/settings.example.json` to `config/settings.json` and update your Splunk password:
   ```bash
   copy config\settings.example.json config\settings.json
   ```
   Edit `config/settings.json` with your local Splunk username/password.

4. **Run the Web Dashboard:**
   ```bash
   python -m uvicorn dashboard.app:app --host 127.0.0.1 --port 5050
   ```
   Or double-click `start_range.bat`.

5. **Open in Browser:**
   - **SOC Cyber Range Dashboard:** `http://127.0.0.1:5050`
   - **Splunk Web UI:** `http://localhost:8000`

6. **Run Automated Tests:**
   ```bash
   set PYTHONPATH=.
   python tests/test_learning_mode.py
   ```

---

## ⚠️ Disclaimer

This project is designed strictly for **educational purposes, SOC analyst training, and authorized isolated lab environments**. All attack simulations are benign, non-destructive, and restricted to `localhost` (`127.0.0.1`).

---

## 📄 License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for more information.
