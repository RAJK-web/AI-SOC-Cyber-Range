import os
import time
import json
from typing import Dict, Any, List
from shift.metrics import ShiftMetrics

HANDOVER_DIR = r"C:\SOC-AI-Lab\reports\archive"

class HandoverReportGenerator:
    @staticmethod
    def generate(tickets: List[Dict[str, Any]], analyst_name: str = "Sai (SOC L1)") -> Dict[str, Any]:
        os.makedirs(HANDOVER_DIR, exist_ok=True)
        metrics = ShiftMetrics.calculate(tickets)
        ts_str = time.strftime("%Y%m%d_%H%M%S")
        date_readable = time.strftime("%Y-%m-%d %H:%M:%S")

        md_path = os.path.join(HANDOVER_DIR, f"shift_handover_{ts_str}.md")
        json_path = os.path.join(HANDOVER_DIR, f"shift_handover_{ts_str}.json")

        open_tickets = [t for t in tickets if t["status"] == "Open"]
        in_prog_tickets = [t for t in tickets if t["status"] == "In Progress"]
        escalated_tickets = [t for t in tickets if t["status"] == "Escalated"]
        closed_tickets = [t for t in tickets if t["status"] == "Closed"]

        # Build Markdown
        md = []
        md.append(f"# SOC Analyst L1 Shift Handover Report")
        md.append(f"**Date & Time:** {date_readable}  ")
        md.append(f"**Outgoing Analyst:** {analyst_name}  ")
        md.append(f"**Shift Assignment:** Tier 1 Security Operations Center  ")
        md.append(f"**Environment:** Windows 11 Enterprise Lab | Splunk Enterprise 10.4.0 (`windows` index)\n")
        md.append(f"---\n")

        md.append(f"## 1. Shift Performance Scorecard\n")
        md.append(f"| Metric | Simulated Shift Result | Target Benchmark | Status |")
        md.append(f"| :--- | :---: | :---: | :---: |")
        md.append(f"| **Overall Shift Score** | **{metrics['shift_score']} / 100** | ≥ 70.0 | **{metrics['grade']}** |")
        md.append(f"| **Classification Accuracy** | **{metrics['accuracy_percent']}%** | ≥ 80.0% | {'✅ Met' if metrics['accuracy_percent'] >= 80 else '⚠️ Needs Review'} |")
        md.append(f"| **Mean Time to Detect (MTTD)** | **{metrics['avg_mttd_formatted']}** | < 2m 00s | {'✅ Met' if metrics['avg_mttd_seconds'] <= 120 else '⚠️ High'} |")
        md.append(f"| **Mean Time to Respond (MTTR)** | **{metrics['avg_mttr_formatted']}** | < 5m 00s | {'✅ Met' if metrics['avg_mttr_seconds'] <= 300 else '⚠️ High'} |")
        md.append(f"| **Evidence Quality Score** | **{metrics['evidence_quality_score']} / 100** | ≥ 75.0 | {'✅ Strong' if metrics['evidence_quality_score'] >= 75 else '⚠️ Incomplete'} |\n")
        md.append(f"> *{metrics['benchmark_note']}*\n")

        md.append(f"## 2. Ticket Queue Status Summary\n")
        md.append(f"- **Total Alerts in Shift:** {len(tickets)}")
        md.append(f"- **Closed Incidents:** {len(closed_tickets)}")
        md.append(f"- **Escalated Incidents (Tier 2):** {len(escalated_tickets)}")
        md.append(f"- **In-Progress Tickets:** {len(in_prog_tickets)}")
        md.append(f"- **Unclaimed / Open Tickets:** {len(open_tickets)}\n")

        md.append(f"## 3. Incident Investigation Log\n")
        for t in tickets:
            status_emoji = "🔴" if t["status"] == "Escalated" else ("🟢" if t["status"] == "Closed" else "🟡")
            md.append(f"### {status_emoji} {t['ticket_id']}: {t['title']}")
            md.append(f"- **Severity:** `{t['severity']}` | **Status:** `{t['status']}`")
            md.append(f"- **MITRE ATT&CK:** {t.get('mitre_attack', 'N/A')}")
            md.append(f"- **Host / User:** `{t.get('host')}` / `{t.get('user')}`")
            md.append(f"- **Telemetry Source:** `{t.get('telemetry_source')}`")
            md.append(f"- **Analyst Verdict:** `{t.get('analyst_verdict') or 'Pending'}` (Ground Truth: `{t.get('ground_truth_classification')}`)")
            if t.get("analyst_notes"):
                md.append(f"- **Analyst Case Notes:** {t.get('analyst_notes')}")
            if t.get("analyst_evidence"):
                ev = t.get("analyst_evidence")
                md.append(f"- **Evidence Submitted:** EventCode: `{ev.get('event_code')}`, Process/User: `{ev.get('process_or_user')}`, SPL: `{ev.get('spl_query_used')}`")
            md.append("")

        md.append(f"## 4. Recommendations for Oncoming Shift Analyst\n")
        if escalated_tickets:
            md.append(f"> [!WARNING]")
            md.append(f"> **Priority Follow-Ups on Escalated Tickets:**")
            for esc in escalated_tickets:
                md.append(f"> - **{esc['ticket_id']} ({esc['title']})**: Follow up with Tier 2 Incident Response regarding host `{esc.get('host')}`.")
            md.append("")
        else:
            md.append(f"No active escalated high-priority incidents at shift boundary.\n")

        md.append(f"1. Continuously monitor `index=windows` for unusual Event ID 4625 spikes from internal subnets.")
        md.append(f"2. Validate any newly created `.bat` or `.exe` files in Temp directories via Sysmon Event ID 11.")
        md.append(f"3. Ensure Universal Forwarder on `LAPTOP-D2SFR42S` remains connected to TCP 9997.\n")

        md_content = "\n".join(md)

        with open(md_path, "w", encoding="utf-8") as f:
            f.write(md_content)

        report_data = {
            "metadata": {
                "analyst": analyst_name,
                "timestamp": date_readable,
                "report_id": f"HANDOVER-{ts_str}"
            },
            "metrics": metrics,
            "tickets": tickets
        }

        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2)

        return {
            "status": "success",
            "markdown_report": md_path,
            "json_report": json_path,
            "metrics": metrics
        }
