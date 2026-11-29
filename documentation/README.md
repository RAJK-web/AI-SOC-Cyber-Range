# AI SOC Cyber Range & Realistic L1 Shift Simulator

An autonomous Red Team simulation and Blue Team SOC Analyst workplace simulation platform running natively on Windows 11 with Splunk Enterprise and Microsoft Sysmon telemetry.

---

## 🚀 Quickstart: Launch in One Click

Double-click `C:\SOC-AI-Lab\start_range.bat` or run from PowerShell:

```powershell
python C:\SOC-AI-Lab\controller\main.py --web
```
- **Web Dashboard URL:** [http://127.0.0.1:5050](http://127.0.0.1:5050)
- **Splunk Web UI:** [http://localhost:8000](http://localhost:8000)

Or launch the interactive terminal AI assistant:
```powershell
python C:\SOC-AI-Lab\controller\main.py --cli
```

---

## 🛠️ System Modules & Features

### 1. Realistic SOC Shift Mode
- **Alert Queue:** Live incident tickets (`INC-2026-001` through `INC-2026-005`) with realistic classifications:
  - True Positive (TP): Genuine attacks (Brute Force, Encoded PowerShell, Canary file drop)
  - False Positive (FP): Legitimate background noise (`splunk-optimize.exe`, DB workers)
  - Benign True Positive (B-TP): Authorized administrative queries (`net localgroup Administrators`)
- **Analyst Workbench:**
  - Integrated Splunk REST search bar querying `index=windows` in real time.
  - Case notes, evidence submission, and MITRE ATT&CK tagging.
  - Verdict submission and escalation to Tier 2.

### 2. Autonomous AI Red Team Simulator
- Allowlisted benign simulations executing harmless local actions:
  - `SCN-AUTH-01`: Single Failed Logon (Event ID 4625)
  - `SCN-AUTH-02`: Password Spray / Brute Force (Event ID 4625)
  - `SCN-PROC-01`: LOLBin Execution (`certutil.exe` hash check) (Event 4688 / Sysmon 1)
  - `SCN-PROC-02`: Obfuscated Base64 PowerShell (Sysmon 1)
  - `SCN-FILE-01`: Canary Executable Dropped in Temp (Sysmon 11)
  - `SCN-NET-01`: Localhost Outbound Socket Probe (Sysmon 3)
  - `SCN-PRIV-01`: Local Admin Group Enumeration (Event 4799)
  - `SCN-CHAIN-01`: Multi-Stage APT Intrusion Chain (Levels 1–5 combined)

### 3. SOC Metrics & Performance Evaluation
- **Mean Time to Detect (MTTD)**
- **Mean Time to Respond (MTTR)**
- **Alert Classification Accuracy (%)**
- **Evidence Quality Score (0–100)**
- **Overall Shift Score (0–100)** with industry grading:
  - `A+`: Senior L1 Ready (≥ 90)
  - `A`: Competent L1 Analyst (80–89)
  - `B`: Passing L1 Level (70–79)
  - `C`: Needs Review (60–69)

### 4. Shift Handover Reports
- Professional Markdown and JSON handover logs automatically saved in `C:\SOC-AI-Lab\reports\archive\`.
- Details open incidents, closed cases, Tier 2 escalations, and actionable recommendations for the oncoming shift analyst.

### 5. Safety & Sandboxing
- Two-phase approval required before every simulation run.
- Zero arbitrary command execution by the LLM.
- Atomic Global Emergency Stop button to immediately halt all simulation activity.
