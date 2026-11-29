from typing import Dict, Any, Optional
from agent.intent_parser import IntentParser
from scenarios.manager import ScenarioManager
from simulations.runner import SimulationRunner
from controller.emergency_stop import EmergencyStopController
from shift.queue import ShiftQueue
from shift.handover import HandoverReportGenerator

class DialogManager:
    def __init__(self):
        self.scenario_mgr = ScenarioManager()
        self.runner = SimulationRunner()
        self.shift_queue = ShiftQueue()
        self.pending_scenario: Optional[Dict[str, Any]] = None

    def process_message(self, user_text: str) -> Dict[str, Any]:
        parsed = IntentParser.parse(user_text)
        intent = parsed["intent"]

        # 1. Approval Gate
        if intent == "APPROVE_EXECUTION":
            if not self.pending_scenario:
                return {"reply": "There is no pending simulation waiting for approval. Request a scenario first."}
            
            sc = self.pending_scenario
            self.pending_scenario = None
            
            sim_output = self.runner.execute_scenario(sc["id"], auto_verify=True)
            v = sim_output.get("verification", {})
            
            reply_lines = [
                f"✅ **Simulation Completed:** {sc['title']} ({sc['id']})",
                f"- **Execution Time:** {sim_output['execution_duration_sec']}s",
                f"- **Splunk Verification:** {'✅ Verified in index=windows' if v.get('verified') else '⚠️ Pending / Ingest delay'}",
                f"- **Events Matched:** {v.get('events_detected', 0)}",
                f"- **MITRE ATT&CK:** {sc['mitre_technique']}",
                "",
                f"🔍 **Try This SPL Query in Splunk:**",
                f"```spl\n{sc['detection_spl']}\n```",
                "",
                f"🛡️ **L1 Blue Team Investigation Challenge:**",
                f"- Inspect the event fields (`user`, `CommandLine`, `src_ip`, `EventCode`).",
                f"- Determine if this is a True Positive, False Positive, or Benign True Positive.",
                f"- Formulate your remediation notes before checking the answer!"
            ]
            return {"reply": "\n".join(reply_lines), "result": sim_output}

        elif intent == "DENY_EXECUTION":
            self.pending_scenario = None
            return {"reply": "🚫 Simulation cancelled by user request. Standing by."}

        # 2. Emergency Stop
        elif intent == "EMERGENCY_STOP":
            EmergencyStopController.trigger()
            self.pending_scenario = None
            return {"reply": "🚨 **EMERGENCY STOP TRIGGERED!** All active simulations halted. Type 'reset stop' to clear."}

        elif intent == "RESET_STOP":
            EmergencyStopController.reset()
            return {"reply": "🟢 Emergency Stop cleared. System returned to NORMAL."}

        # 3. Simulate Scenario (Identifies scenario & requests explicit approval)
        elif intent == "SIMULATE_SCENARIO":
            sc_id = parsed["target_id"]
            sc = self.scenario_mgr.get_scenario(sc_id)
            if not sc:
                return {"reply": f"Unknown scenario: {sc_id}"}

            self.pending_scenario = sc
            reply_lines = [
                f"🤖 **Scenario Identified:** {sc['title']} (`{sc['id']}`)",
                f"🎯 **Target:** Authorized Local Lab (`{sc['target']}`)",
                f"📡 **Expected Telemetry:** {sc['expected_sourcetype']} (Event IDs: {sc['expected_event_ids']})",
                f"🏷️ **MITRE Technique:** {sc['mitre_technique']}",
                f"⚠️ **Safety Check:** Harmless benign test file / socket action. No destructive operations.",
                "",
                f"❓ **Do you approve execution?** (Reply **'Approve'** or **'Cancel'**)"
            ]
            return {"reply": "\n".join(reply_lines), "pending_scenario": sc}

        # 4. Shift Queue Management
        elif intent == "LIST_TICKETS":
            tickets = self.shift_queue.list_tickets()
            lines = ["📋 **Current SOC Shift Alert Queue:**", ""]
            for t in tickets:
                st = "🔴" if t["status"] == "Escalated" else ("🟢" if t["status"] == "Closed" else ("🟡" if t["status"] == "In Progress" else "⚪"))
                lines.append(f"{st} **{t['ticket_id']}** [{t['severity']}] {t['title']} (Status: `{t['status']}`)")
            lines.append("\nType 'handover' to generate a full shift handover report.")
            return {"reply": "\n".join(lines)}

        elif intent == "GENERATE_HANDOVER":
            tickets = self.shift_queue.list_tickets()
            res = HandoverReportGenerator.generate(tickets)
            m = res["metrics"]
            reply_lines = [
                f"📝 **Shift Handover Report Generated!**",
                f"- **Overall Shift Score:** {m['shift_score']}/100 ({m['grade']})",
                f"- **Classification Accuracy:** {m['accuracy_percent']}%",
                f"- **Mean Time to Detect (MTTD):** {m['avg_mttd_formatted']}",
                f"- **Mean Time to Respond (MTTR):** {m['avg_mttr_formatted']}",
                f"- **Markdown Report Path:** `{res['markdown_report']}`",
                f"- **JSON Report Path:** `{res['json_report']}`"
            ]
            return {"reply": "\n".join(reply_lines), "handover": res}

        elif intent == "LIST_SCENARIOS":
            scs = self.scenario_mgr.list_scenarios()
            lines = ["🛡️ **Approved Scenario Catalog:**", ""]
            for s in scs:
                lines.append(f"- **{s['id']}**: {s['title']} (Level {s['level']} - {s['category']})")
            return {"reply": "\n".join(lines)}

        else:
            return {
                "reply": "I didn't recognize that command. Try asking:\n"
                         "- *'Simulate failed login activity'*\n"
                         "- *'Simulate brute force'* \n"
                         "- *'Simulate LOLBin certutil'* \n"
                         "- *'Simulate file drop'* \n"
                         "- *'Show shift status'* \n"
                         "- *'Generate handover report'* \n"
                         "- *'Emergency stop'*"
            }
