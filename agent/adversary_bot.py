import time
import threading
from typing import List, Dict, Any, Optional
import simulations.auth_sim as auth_sim
import simulations.process_sim as process_sim
import simulations.file_sim as file_sim
import simulations.network_sim as network_sim
from shift.queue import ShiftQueue
from controller.emergency_stop import EmergencyStopController

class AdversaryBot:
    """
    Autonomous AI Red Team Adversary.
    Periodically launches realistic, allowlisted, benign attacks against the local lab,
    injects live telemetry into Splunk, and generates real-time SOC alerts for the human analyst to defend.
    """
    def __init__(self, shift_queue: ShiftQueue):
        self.shift_queue = shift_queue
        self.is_running = False
        self._thread: Optional[threading.Thread] = None
        self.interval_seconds = 30  # Default 30s between attack stages
        self.current_stage = 0
        self.campaign_name = "APT-Phantom (Emulated Financial Threat Actor)"
        self.logs: List[Dict[str, Any]] = []
        self.attacks_launched = 0
        self.attacks_defended = 0

        # Pre-defined realistic attack progression (MITRE ATT&CK kill-chain)
        self.attack_stages = [
            {
                "stage_id": 1,
                "name": "Initial Access - Password Spraying",
                "mitre": "T1110.003",
                "hacker_narrative": "Recon complete. Launching rapid credential spray against administrative accounts (admin, root, sqladmin)...",
                "runner": auth_sim.simulate_brute_force,
                "alert_title": "Active Password Spray Surge on Localhost",
                "difficulty_level": "Intermediate",
                "severity": "High",
                "expected_event": 4625,
                "telemetry_source": "WinEventLog:Security (EventCode 4625)",
                "ground_truth": "True Positive",
                "suggested_spl": "index=windows EventCode=4625 | table _time, EventCode, user, FailureReason"
            },
            {
                "stage_id": 2,
                "name": "Discovery - Local Administrators Enumeration",
                "mitre": "T1069.001",
                "hacker_narrative": "Authentication spray completed. Now probing local administrator group membership via net.exe...",
                "runner": process_sim.simulate_group_enumeration,
                "alert_title": "Suspicious Security Group Enumeration (Local Admins)",
                "difficulty_level": "Intermediate",
                "severity": "Low",
                "expected_event": 4799,
                "telemetry_source": "WinEventLog:Security (EventCode 4799)",
                "ground_truth": "Benign True Positive",
                "suggested_spl": "index=windows (EventCode=4799 OR (EventCode=4688 CommandLine=\"*localgroup*\")) | table _time, EventCode, TargetUserName, CallerProcessName, CommandLine"
            },
            {
                "stage_id": 3,
                "name": "Execution - Living-off-the-Land Binary (CertUtil)",
                "mitre": "T1105",
                "hacker_narrative": "Attempting file integrity check and payload hashing via built-in certutil.exe LOLBin...",
                "runner": process_sim.simulate_lolbin_certutil,
                "alert_title": "LOLBin Tool Execution Detected (CertUtil Hash)",
                "difficulty_level": "Intermediate",
                "severity": "Medium",
                "expected_event": 1,
                "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 1)",
                "ground_truth": "True Positive",
                "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=1 Image=\"*certutil*\" | table _time, EventCode, Image, CommandLine, User"
            },
            {
                "stage_id": 4,
                "name": "Persistence / Dropper - Script Dropped in Temp",
                "mitre": "T1105",
                "hacker_narrative": "Dropping a staged payload script into local Temp folder (canary_payload.bat)...",
                "runner": file_sim.simulate_temp_drop,
                "alert_title": "Executable File Dropped in Temp Directory",
                "difficulty_level": "Intermediate",
                "severity": "Medium",
                "expected_event": 11,
                "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 11)",
                "ground_truth": "True Positive",
                "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=11 TargetFilename=\"*temp*\" | table _time, EventCode, TargetFilename, Image"
            },
            {
                "stage_id": 5,
                "name": "Command & Control (C2) - Socket Beacon Simulation",
                "mitre": "T1049",
                "hacker_narrative": "Establishing local socket callback to test egress / listener channel on port 9997...",
                "runner": network_sim.simulate_port_probe,
                "alert_title": "Unusual Outbound Socket Connection (Local Callback)",
                "difficulty_level": "Intermediate",
                "severity": "Low",
                "expected_event": 3,
                "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 3)",
                "ground_truth": "True Positive",
                "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=3 DestinationIp=\"127.0.0.1\" | table _time, Image, DestinationIp, DestinationPort"
            },
            {
                "stage_id": 6,
                "name": "Defense Evasion - Obfuscated Encoded PowerShell",
                "mitre": "T1059.001",
                "hacker_narrative": "Executing encoded PowerShell command to evade standard command-line keyword filters...",
                "runner": process_sim.simulate_encoded_powershell,
                "alert_title": "Base64 Encoded PowerShell Process Spawned",
                "difficulty_level": "Advanced",
                "severity": "High",
                "expected_event": 1,
                "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 1)",
                "ground_truth": "True Positive",
                "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=1 (CommandLine=\"*-EncodedCommand*\" OR CommandLine=\"*-enc*\") | table _time, Image, CommandLine, User"
            }
        ]

    def log(self, sender: str, message: str, event_type: str = "info"):
        entry = {
            "time": time.strftime("%H:%M:%S"),
            "sender": sender,
            "message": message,
            "type": event_type
        }
        self.logs.append(entry)
        if len(self.logs) > 50:
            self.logs.pop(0)

    def start_campaign(self, speed_seconds: int = 30) -> Dict[str, Any]:
        if self.is_running:
            return {"status": "already_running", "message": "Adversary AI is already actively attacking!"}

        if EmergencyStopController.is_triggered():
            return {"status": "error", "message": "Emergency Stop is active! Reset it first."}

        self.interval_seconds = speed_seconds
        self.is_running = True
        self.current_stage = 0
        self.log("SYSTEM", f"Adversary AI Campaign started: '{self.campaign_name}' (Pace: every {speed_seconds}s)", "warning")

        self._thread = threading.Thread(target=self._run_campaign_loop, daemon=True)
        self._thread.start()

        return {
            "status": "started",
            "campaign": self.campaign_name,
            "interval_sec": self.interval_seconds
        }

    def stop_campaign(self) -> Dict[str, Any]:
        self.is_running = False
        self.log("SYSTEM", "Adversary AI Campaign halted by analyst.", "info")
        return {"status": "stopped"}

    def _run_campaign_loop(self):
        while self.is_running:
            if EmergencyStopController.is_triggered():
                self.is_running = False
                self.log("EMERGENCY", "Emergency stop triggered! Adversary aborted.", "danger")
                break

            # Pick next stage in the kill chain
            idx = self.current_stage % len(self.attack_stages)
            stage = self.attack_stages[idx]
            self.current_stage += 1
            self.attacks_launched += 1

            # 1. Log Hacker Narrative
            self.log("ADVERSARY_AI", f"[Stage {stage['stage_id']}: {stage['name']}] {stage['hacker_narrative']}", "attack")

            # 2. Execute safe local simulation
            try:
                res = stage["runner"]()
                self.log("ADVERSARY_AI", f"Fired payload. Result: {res.get('action', 'Success')}", "attack_done")
            except Exception as e:
                self.log("ERROR", f"Execution error in stage {stage['stage_id']}: {e}", "danger")

            # 3. Inject new live alert into SOC ticket queue
            ticket_id = f"ALERT-{int(time.time()) % 10000}"
            live_ticket = {
                "ticket_id": ticket_id,
                "title": f"LIVE INCIDENT: {stage['alert_title']}",
                "difficulty_level": stage.get("difficulty_level", "Intermediate"),
                "severity": stage["severity"],
                "mitre_attack": f"{stage['mitre']} - {stage['name']}",
                "telemetry_source": stage["telemetry_source"],
                "host": "LAPTOP-D2SFR42S",
                "user": "Dynamic Host User",
                "artifact_summary": f"Active threat emulation step {stage['stage_id']}. Expected EventID: {stage['expected_event']}.",
                "ground_truth_classification": stage["ground_truth"],
                "status": "Open",
                "generated_at": time.time(),
                "claimed_at": None,
                "closed_at": None,
                "analyst_verdict": None,
                "analyst_notes": None,
                "analyst_evidence": {},
                "analyst_action": None,
                "suggested_spl": stage["suggested_spl"]
            }
            self.shift_queue.tickets.insert(0, live_ticket)
            self.shift_queue.save()

            self.log("SIEM_ALERT", f"New SOC Alert generated: {ticket_id} ({stage['alert_title']}) -> Check your Queue!", "alert")

            # Wait for next interval
            for _ in range(self.interval_seconds):
                if not self.is_running:
                    break
                time.sleep(1)

    def get_status(self) -> Dict[str, Any]:
        return {
            "is_running": self.is_running,
            "campaign_name": self.campaign_name,
            "current_stage": self.current_stage,
            "interval_seconds": self.interval_seconds,
            "attacks_launched": self.attacks_launched,
            "logs": self.logs[-20:]
        }
