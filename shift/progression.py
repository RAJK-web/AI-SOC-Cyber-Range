import os
import json
from typing import Dict, Any, List

PROGRESSION_FILE = r"C:\SOC-AI-Lab\temp\user_progression.json"

class ProgressionManager:
    def __init__(self, file_path: str = PROGRESSION_FILE):
        self.file_path = file_path
        self.state = {
            "current_level": "Beginner",
            "unlocked_levels": ["Beginner"],
            "admin_override": False,
            "completed_by_level": {"Beginner": 0, "Intermediate": 0, "Advanced": 0},
            "accuracy_by_level": {"Beginner": 0.0, "Intermediate": 0.0, "Advanced": 0.0},
            "spl_skills": [
                {"skill": "Basic Search & Indexing", "concept": "index=, sourcetype=", "mastered": True},
                {"skill": "Field Filtering", "concept": "EventCode=, user=, Image=", "mastered": True},
                {"skill": "Tabular Presentation", "concept": "| table _time, EventCode, ...", "mastered": False},
                {"skill": "Statistical Aggregation", "concept": "| stats count by user", "mastered": False},
                {"skill": "Threshold Filtering", "concept": "| where count > 4", "mastered": False},
                {"skill": "Timechart & Trend Analysis", "concept": "| timechart count by EventCode", "mastered": False},
                {"skill": "Multi-Event Correlation", "concept": "Transaction & Subsearches", "mastered": False}
            ]
        }
        self.load()

    def load(self):
        if os.path.exists(self.file_path):
            try:
                with open(self.file_path, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                    self.state.update(saved)
            except Exception:
                pass

    def save(self):
        os.makedirs(os.path.dirname(self.file_path), exist_ok=True)
        with open(self.file_path, "w", encoding="utf-8") as f:
            json.dump(self.state, f, indent=2)

    def toggle_admin_override(self) -> Dict[str, Any]:
        self.state["admin_override"] = not self.state.get("admin_override", False)
        if self.state["admin_override"]:
            self.state["unlocked_levels"] = ["Beginner", "Intermediate", "Advanced"]
        else:
            self.state["unlocked_levels"] = ["Beginner"]
        self.save()
        return {
            "admin_override": self.state["admin_override"],
            "unlocked_levels": self.state["unlocked_levels"]
        }

    def evaluate_progression(self, tickets: List[Dict[str, Any]]) -> Dict[str, Any]:
        # Count completed per level and compute accuracy
        levels = ["Beginner", "Intermediate", "Advanced"]
        level_stats = {lvl: {"total": 0, "correct": 0} for lvl in levels}

        for t in tickets:
            lvl = t.get("difficulty_level", "Beginner")
            if lvl in level_stats and t.get("status") in ["Closed", "Escalated"] and t.get("analyst_verdict"):
                level_stats[lvl]["total"] += 1
                expected = (t.get("ground_truth_classification") or "").lower().strip()
                actual = (t.get("analyst_verdict") or "").lower().strip()
                if expected == actual:
                    level_stats[lvl]["correct"] += 1

        for lvl in levels:
            tot = level_stats[lvl]["total"]
            corr = level_stats[lvl]["correct"]
            self.state["completed_by_level"][lvl] = tot
            self.state["accuracy_by_level"][lvl] = round((corr / tot) * 100.0, 1) if tot > 0 else 0.0

        # Skills progression based on activity
        if level_stats["Beginner"]["total"] >= 1:
            self.state["spl_skills"][2]["mastered"] = True # Tabular presentation
        if level_stats["Beginner"]["total"] >= 3:
            self.state["spl_skills"][3]["mastered"] = True # Statistical Aggregation
        if level_stats["Intermediate"]["total"] >= 1:
            self.state["spl_skills"][4]["mastered"] = True # Threshold filtering
        if level_stats["Intermediate"]["total"] >= 3:
            self.state["spl_skills"][5]["mastered"] = True # Timechart
        if level_stats["Advanced"]["total"] >= 1:
            self.state["spl_skills"][6]["mastered"] = True # Multi-Event Correlation

        # Level Unlocking Logic
        if not self.state.get("admin_override", False):
            unlocked = ["Beginner"]
            # Unlock Intermediate if Beginner has >= 3 completed and accuracy >= 70%
            if (self.state["completed_by_level"]["Beginner"] >= 3 and 
                self.state["accuracy_by_level"]["Beginner"] >= 70.0):
                unlocked.append("Intermediate")
                self.state["current_level"] = "Intermediate"

            # Unlock Advanced if Intermediate has >= 3 completed and accuracy >= 75%
            if (self.state["completed_by_level"]["Intermediate"] >= 3 and 
                self.state["accuracy_by_level"]["Intermediate"] >= 75.0):
                unlocked.append("Advanced")
                self.state["current_level"] = "Advanced"

            self.state["unlocked_levels"] = unlocked

        self.save()
        return self.get_summary()

    def get_summary(self) -> Dict[str, Any]:
        return {
            "current_level": self.state["current_level"],
            "unlocked_levels": self.state["unlocked_levels"],
            "admin_override": self.state.get("admin_override", False),
            "completed_by_level": self.state["completed_by_level"],
            "accuracy_by_level": self.state["accuracy_by_level"],
            "spl_skills": self.state["spl_skills"]
        }
