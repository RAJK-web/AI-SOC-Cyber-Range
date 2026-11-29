import json
import os
import time
from typing import List, Dict, Any
from splunk.client import SplunkClient

RULES_PATH = r"C:\SOC-AI-Lab\detections\rules.json"

class DetectionEngine:
    def __init__(self, rules_path: str = RULES_PATH):
        self.rules_path = rules_path
        self.splunk = SplunkClient()
        self.rules: List[Dict[str, Any]] = []
        self.load_rules()

    def load_rules(self):
        if os.path.exists(self.rules_path):
            with open(self.rules_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.rules = data.get("rules", [])

    def run_all_rules(self, earliest_time: str = "-15m") -> List[Dict[str, Any]]:
        hits = []
        for rule in self.rules:
            res = self.evaluate_rule(rule["rule_id"], earliest_time=earliest_time)
            if res.get("alert_triggered"):
                hits.append(res)
        return hits

    def evaluate_rule(self, rule_id: str, earliest_time: str = "-15m") -> Dict[str, Any]:
        rule = next((r for r in self.rules if r["rule_id"] == rule_id), None)
        if not rule:
            return {"error": f"Rule {rule_id} not found"}

        start = time.time()
        results = self.splunk.search_oneshot(rule["spl"], earliest_time=earliest_time)
        duration = round(time.time() - start, 2)
        count = len(results)
        triggered = count >= rule.get("threshold", 1)

        return {
            "rule_id": rule["rule_id"],
            "name": rule["name"],
            "severity": rule["severity"],
            "mitre_technique": rule["mitre_technique"],
            "alert_triggered": triggered,
            "matched_event_count": count,
            "query_time_sec": duration,
            "sample_events": results[:3] if triggered else []
        }
