import json
import os
from typing import List, Dict, Any, Optional

CATALOG_PATH = r"C:\SOC-AI-Lab\scenarios\catalog.json"

class ScenarioManager:
    def __init__(self, catalog_path: str = CATALOG_PATH):
        self.catalog_path = catalog_path
        self._scenarios: Dict[str, Dict[str, Any]] = {}
        self.load_catalog()

    def load_catalog(self):
        if not os.path.exists(self.catalog_path):
            raise FileNotFoundError(f"Scenario catalog missing at {self.catalog_path}")
        with open(self.catalog_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self._scenarios = {s["id"]: s for s in data.get("scenarios", [])}

    def list_scenarios(self) -> List[Dict[str, Any]]:
        return list(self._scenarios.values())

    def get_scenario(self, scenario_id: str) -> Optional[Dict[str, Any]]:
        return self._scenarios.get(scenario_id.upper())

    def find_by_keyword(self, keyword: str) -> List[Dict[str, Any]]:
        kw = keyword.lower()
        matches = []
        for s in self._scenarios.values():
            if (kw in s["title"].lower() or 
                kw in s["description"].lower() or 
                kw in s["category"].lower() or
                kw in s["id"].lower()):
                matches.append(s)
        return matches

    def validate_scenario(self, scenario_id: str) -> bool:
        """Check that scenario exists in approved allowlist."""
        return scenario_id.upper() in self._scenarios
