import sys
import os
import time

sys.path.append(r"C:\SOC-AI-Lab")

from splunk.client import SplunkClient
from scenarios.manager import ScenarioManager
from simulations.runner import SimulationRunner
from detections.engine import DetectionEngine
from shift.queue import ShiftQueue
from shift.metrics import ShiftMetrics
from shift.handover import HandoverReportGenerator

def test_all():
    print("=" * 60)
    print("AI SOC CYBER RANGE - FULL SYSTEM VERIFICATION SUITE")
    print("=" * 60)

    # 1. Splunk Connection
    print("\n[1/6] Testing Splunk REST API Client...")
    splunk = SplunkClient()
    conn = splunk.test_connection()
    assert conn["status"] == "connected", f"Splunk failed: {conn}"
    print(f"  ✓ Connected to index '{conn['index']}'. Total events: {conn['total_events']}")

    # 2. Scenario Manager
    print("\n[2/6] Testing Scenario Catalog & Allowlist...")
    mgr = ScenarioManager()
    scenarios = mgr.list_scenarios()
    assert len(scenarios) >= 6, "Expected at least 6 scenarios"
    print(f"  ✓ Loaded {len(scenarios)} allowlisted scenarios.")

    # 3. Simulation & Live Telemetry Ingestion
    print("\n[3/6] Testing Simulation Runner with SCN-PROC-01 (CertUtil LOLBin)...")
    runner = SimulationRunner()
    res = runner.execute_scenario("SCN-PROC-01", auto_verify=True)
    assert res["status"] == "completed", f"Simulation failed: {res}"
    print(f"  ✓ Simulation finished in {res['execution_duration_sec']}s. Splunk Matched: {res['verification']['verified']}")

    # 4. Detection Engine
    print("\n[4/6] Testing Detection Rules Engine...")
    det = DetectionEngine()
    rule_res = det.evaluate_rule("SOC-DET-002")
    print(f"  ✓ Rule 'SOC-DET-002' executed in {rule_res['query_time_sec']}s. Triggered: {rule_res['alert_triggered']}")

    # 5. Shift Queue & Investigation Workflow
    print("\n[5/6] Testing SOC Shift Queue & Verdict Submission...")
    queue = ShiftQueue()
    queue.load_or_initialize(force_reset=True)
    tickets = queue.list_tickets()
    assert len(tickets) > 0, "No tickets found in shift queue"
    
    t1 = tickets[0]
    claimed = queue.claim_ticket(t1["ticket_id"])
    assert claimed["status"] == "In Progress", "Failed to claim ticket"
    
    sub = queue.submit_investigation(
        ticket_id=t1["ticket_id"],
        verdict=t1["ground_truth_classification"],
        action="Escalate to Tier 2",
        notes="Multiple failed login spikes from 127.0.0.1 targeting administrative accounts. Verified Event 4625.",
        evidence={"event_code": "4625", "process_or_user": "admin", "spl_query_used": "index=windows EventCode=4625"}
    )
    assert sub["status"] == "recorded", f"Failed to record investigation: {sub}"
    print(f"  ✓ Ticket {t1['ticket_id']} successfully processed: {sub['feedback']}")

    # 6. Handover Report & Metrics
    print("\n[6/6] Testing Handover Report & Metrics Engine...")
    all_tickets = queue.list_tickets()
    rep = HandoverReportGenerator.generate(all_tickets, analyst_name="Test L1 Analyst")
    assert rep["status"] == "success", "Failed to generate handover"
    m = rep["metrics"]
    print(f"  ✓ Shift Score: {m['shift_score']}/100 ({m['grade']})")
    print(f"  ✓ Handover report generated at: {rep['markdown_report']}")

    print("\n" + "=" * 60)
    print("ALL 6 MODULES PASSED SYSTEM VERIFICATION!")
    print("=" * 60)

if __name__ == "__main__":
    test_all()
