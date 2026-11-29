import time
from typing import Dict, Any, Optional
from controller.emergency_stop import EmergencyStopController
from scenarios.manager import ScenarioManager
from splunk.client import SplunkClient
import simulations.auth_sim as auth_sim
import simulations.process_sim as process_sim
import simulations.file_sim as file_sim
import simulations.network_sim as network_sim
import simulations.multistage_sim as multistage_sim

class SimulationRunner:
    def __init__(self):
        self.scenario_mgr = ScenarioManager()
        self.splunk = SplunkClient()

    def execute_scenario(self, scenario_id: str, auto_verify: bool = True) -> Dict[str, Any]:
        # 1. Emergency stop check
        if EmergencyStopController.is_triggered():
            return {
                "status": "aborted",
                "message": "Execution blocked: Emergency Stop is currently ACTIVE!"
            }

        # 2. Allowlist validation
        scenario = self.scenario_mgr.get_scenario(scenario_id)
        if not scenario:
            return {
                "status": "error",
                "message": f"Scenario '{scenario_id}' is not in the approved allowlist!"
            }

        start_time = time.time()
        runner_name = scenario["runner"]

        # 3. Dispatch to mapped safe function
        try:
            if runner_name == "auth_sim.simulate_single_failed_login":
                sim_result = auth_sim.simulate_single_failed_login()
            elif runner_name == "auth_sim.simulate_brute_force":
                sim_result = auth_sim.simulate_brute_force()
            elif runner_name == "auth_sim.simulate_successful_login":
                sim_result = auth_sim.simulate_successful_login()
            elif runner_name == "auth_sim.simulate_spray_then_success":
                sim_result = auth_sim.simulate_spray_then_success()
            elif runner_name == "process_sim.simulate_basic_process":
                sim_result = process_sim.simulate_basic_process()
            elif runner_name == "process_sim.simulate_basic_powershell":
                sim_result = process_sim.simulate_basic_powershell()
            elif runner_name == "process_sim.simulate_parent_child":
                sim_result = process_sim.simulate_parent_child()
            elif runner_name == "process_sim.simulate_lolbin_certutil":
                sim_result = process_sim.simulate_lolbin_certutil()
            elif runner_name == "process_sim.simulate_encoded_powershell":
                sim_result = process_sim.simulate_encoded_powershell()
            elif runner_name == "process_sim.simulate_group_enumeration":
                sim_result = process_sim.simulate_group_enumeration()
            elif runner_name == "file_sim.simulate_temp_drop":
                sim_result = file_sim.simulate_temp_drop()
            elif runner_name == "network_sim.simulate_port_probe":
                sim_result = network_sim.simulate_port_probe()
            elif runner_name == "network_sim.simulate_dns_query":
                sim_result = network_sim.simulate_dns_query()
            elif runner_name == "multistage_sim.simulate_apt_killchain":
                sim_result = multistage_sim.simulate_apt_killchain()
            else:
                return {"status": "error", "message": f"Runner {runner_name} not implemented"}
        except Exception as e:
            return {"status": "error", "message": f"Simulation execution failed: {str(e)}"}

        exec_duration = round(time.time() - start_time, 2)

        # 4. Telemetry verification in Splunk
        verification_result = None
        if auto_verify:
            # Short wait for Forwarder pipeline
            time.sleep(3)
            verification_result = self.verify_telemetry(scenario)

        return {
            "status": "completed",
            "scenario_id": scenario["id"],
            "title": scenario["title"],
            "mitre_technique": scenario["mitre_technique"],
            "execution_duration_sec": exec_duration,
            "simulation_details": sim_result,
            "verification": verification_result
        }

    def verify_telemetry(self, scenario: Dict[str, Any]) -> Dict[str, Any]:
        spl = scenario.get("detection_spl")
        if not spl:
            return {"status": "skipped", "message": "No detection SPL configured"}

        # Search past 5 minutes in Splunk
        results = self.splunk.search_oneshot(spl, earliest_time="-5m")
        matched = len(results) > 0
        return {
            "verified": matched,
            "events_detected": len(results),
            "spl_query": spl,
            "sample_events": results[:3] if matched else []
        }
