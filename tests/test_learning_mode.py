import sys
import os
import time

sys.path.append(r"C:\SOC-AI-Lab")

from scenarios.manager import ScenarioManager
from shift.queue import ShiftQueue
from shift.progression import ProgressionManager
from controller.emergency_stop import EmergencyStopController
from simulations.runner import SimulationRunner
from splunk.client import SplunkClient

def run_all_tests():
    print("=================================================================")
    print(">>> RUNNING SOC LEARNING MODE & DIFFICULTY UPGRADE TESTS")
    print("=================================================================")

    # 1. Test Master Catalog Scenarios
    print("\n[TEST 1] Verifying Scenario Catalog and Queue Distribution...")
    mgr = ScenarioManager()
    scenarios = mgr.list_scenarios()
    print(f"[*] Scenario Manager loaded: {len(scenarios)} allowlisted scenarios")
    assert len(scenarios) >= 12, "Allowlisted scenarios should be at least 12"

    queue = ShiftQueue()
    queue.load_or_initialize(force_reset=True)
    assert len(queue.tickets) == 30, f"Expected 30 master training tickets, got {len(queue.tickets)}"
    
    beg_tickets = queue.list_tickets(difficulty_filter="Beginner")
    int_tickets = queue.list_tickets(difficulty_filter="Intermediate")
    adv_tickets = queue.list_tickets(difficulty_filter="Advanced")
    
    print(f"[*] Beginner tickets: {len(beg_tickets)} / 10")
    print(f"[*] Intermediate tickets: {len(int_tickets)} / 10")
    print(f"[*] Advanced tickets: {len(adv_tickets)} / 10")
    assert len(beg_tickets) == 10, "Beginner level must have exactly 10 scenarios"
    assert len(int_tickets) == 10, "Intermediate level must have exactly 10 scenarios"
    assert len(adv_tickets) == 10, "Advanced level must have exactly 10 scenarios"
    print("[PASS] Test 1: Master Catalog and 30-Scenario Distribution Verified.")

    # 2. Test Educational Metadata
    print("\n[TEST 2] Verifying Educational Metadata on Tickets...")
    sample = beg_tickets[0]
    required_fields = [
        "learning_objective", "event_ids", "telemetry_source", 
        "expected_fields", "spl_concepts", "tutor_explanation", "investigation_steps"
    ]
    for rf in required_fields:
        assert rf in sample, f"Missing educational field '{rf}' in {sample['ticket_id']}"
    print(f"[*] Sample Ticket: {sample['ticket_id']} - {sample['title']}")
    print(f"    Objective: {sample['learning_objective']}")
    print(f"    Event IDs: {sample['event_ids']}")
    print(f"    Expected Fields: {sample['expected_fields']}")
    print("[PASS] Test 2: Educational Metadata Verified.")

    # 3. Test Progression Logic & Level Unlocking
    print("\n[TEST 3] Testing Progressive Learning System & Locking...")
    test_prog_file = r"C:\SOC-AI-Lab\temp\test_progression.json"
    if os.path.exists(test_prog_file):
        os.remove(test_prog_file)

    prog = ProgressionManager(file_path=test_prog_file)
    summary = prog.get_summary()
    assert summary["current_level"] == "Beginner"
    assert summary["unlocked_levels"] == ["Beginner"]
    print(f"[*] Initial Level: {summary['current_level']}, Unlocked: {summary['unlocked_levels']}")

    # Simulate 3 correct beginner investigations
    sim_tickets = [
        {"difficulty_level": "Beginner", "status": "Closed", "ground_truth_classification": "True Positive", "analyst_verdict": "True Positive"},
        {"difficulty_level": "Beginner", "status": "Closed", "ground_truth_classification": "Benign True Positive", "analyst_verdict": "Benign True Positive"},
        {"difficulty_level": "Beginner", "status": "Closed", "ground_truth_classification": "False Positive", "analyst_verdict": "False Positive"},
    ]
    res = prog.evaluate_progression(sim_tickets)
    print(f"[*] After 3 Beginner successes -> Unlocked: {res['unlocked_levels']}, Accuracy: {res['accuracy_by_level']['Beginner']}%")
    assert "Intermediate" in res["unlocked_levels"], "Intermediate should unlock after 3 correct beginner cases"
    print("[PASS] Test 3: Progressive Learning Unlock Verified.")

    # 4. Test Admin Override Toggle
    print("\n[TEST 4] Testing Admin Manual Override Toggle...")
    prog.toggle_admin_override()
    assert prog.state["admin_override"] is True
    assert "Advanced" in prog.state["unlocked_levels"]
    print(f"[*] Admin Override Active: {prog.state['admin_override']}, Unlocked: {prog.state['unlocked_levels']}")
    prog.toggle_admin_override() # toggle back
    assert prog.state["admin_override"] is False
    print("[PASS] Test 4: Admin Override Toggle Verified.")

    # 5. Test Live Telemetry Simulation & Splunk Ingestion
    print("\n[TEST 5] Testing Live Simulation Execution & Splunk Verification...")
    sim_runner = SimulationRunner()
    
    # Test Beginner scenario: SCN-AUTH-01
    res_auth = sim_runner.execute_scenario("SCN-AUTH-01", auto_verify=True)
    print(f"[*] SCN-AUTH-01 (Single Failed Login) status: {res_auth['status']}")
    print(f"    Splunk Verified: {res_auth['verification']['verified']}, Events: {res_auth['verification']['events_detected']}")
    assert res_auth["status"] == "completed"
    assert res_auth["verification"]["verified"] is True
    assert res_auth["verification"]["events_detected"] > 0

    # Test Beginner process scenario: SCN-PROC-03
    res_proc = sim_runner.execute_scenario("SCN-PROC-03", auto_verify=True)
    print(f"[*] SCN-PROC-03 (cmd.exe process creation) status: {res_proc['status']}")
    print(f"    Splunk Verified: {res_proc['verification']['verified']}, Events: {res_proc['verification']['events_detected']}")
    assert res_proc["status"] == "completed"
    assert res_proc["verification"]["verified"] is True

    print("[PASS] Test 5: Live Telemetry Ingestion Verified in Splunk.")

    # 6. Test Blind Evaluation
    print("\n[TEST 6] Testing Blind Evaluation & Scoring...")
    sample_ticket = queue.get_ticket("TRN-BEG-002")
    assert sample_ticket is not None
    # Analyst submits verdict
    eval_result = queue.submit_investigation(
        ticket_id="TRN-BEG-002",
        verdict="True Positive",
        action="Close as Low Risk Probe",
        notes="Single bad password failure recorded. Verified EventCode 4625 in Splunk.",
        evidence={"event_code": "4625", "user": "SOC_TestUser_1"}
    )
    print(f"[*] Submission result: {eval_result['status']}")
    print(f"    Classification correct: {eval_result['correct_classification']}")
    print(f"    Analyst verdict: {eval_result['analyst_verdict']}")
    print(f"    Ground truth: {eval_result['ground_truth']}")
    assert eval_result["correct_classification"] is True
    print("[PASS] Test 6: Blind Evaluation & Triage Submission Verified.")

    # 7. Test Emergency Stop Mechanism
    print("\n[TEST 7] Testing Emergency STOP Mechanism...")
    EmergencyStopController.trigger()
    assert EmergencyStopController.is_triggered() is True
    blocked_sim = sim_runner.execute_scenario("SCN-AUTH-01", auto_verify=False)
    assert blocked_sim["status"] == "aborted"
    print(f"[*] Sim while STOP active: {blocked_sim['message']}")
    EmergencyStopController.reset()
    assert EmergencyStopController.is_triggered() is False
    print("[PASS] Test 7: Emergency STOP Mechanism Verified.")

    # Clean up test progression file
    if os.path.exists(test_prog_file):
        os.remove(test_prog_file)

    print("\n=================================================================")
    print(">>> ALL 7 TEST SUITES PASSED FLAWLESSLY! <<<")
    print("=================================================================")

if __name__ == "__main__":
    run_all_tests()
