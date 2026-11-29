import urllib.request
import urllib.parse
import ssl
import json
import base64
import time
from typing import Dict, Any, List, Optional

class SplunkClient:
    def __init__(self, config_path: str = r"C:\SOC-AI-Lab\config\settings.json"):
        with open(config_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        
        self.spl_cfg = cfg["splunk"]
        self.base_url = f"{self.spl_cfg['scheme']}://{self.spl_cfg['host']}:{self.spl_cfg['mgmt_port']}"
        self.username = self.spl_cfg["username"]
        self.password = self.spl_cfg["password"]
        self.default_index = self.spl_cfg["default_index"]
        
        # SSL context (disable cert verification for local dev cert)
        self.ssl_context = ssl._create_unverified_context()
        auth_bytes = f"{self.username}:{self.password}".encode("utf-8")
        self.headers = {
            "Authorization": f"Basic {base64.b64encode(auth_bytes).decode('utf-8')}",
            "Content-Type": "application/x-www-form-urlencoded"
        }

    def test_connection(self) -> Dict[str, Any]:
        """Verify REST API accessibility and index status."""
        try:
            url = f"{self.base_url}/services/data/indexes/{self.default_index}?output_mode=json"
            req = urllib.request.Request(url, headers=self.headers)
            with urllib.request.urlopen(req, context=self.ssl_context, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                entry = data["entry"][0]
                return {
                    "status": "connected",
                    "index": self.default_index,
                    "total_events": int(entry["content"].get("totalEventCount", 0)),
                    "current_db_size_mb": round(float(entry["content"].get("currentDBSizeMB", 0)), 2)
                }
        except Exception as e:
            return {"status": "error", "message": str(e)}

    def search_oneshot(self, spl: str, earliest_time: str = "-15m", latest_time: str = "now") -> List[Dict[str, Any]]:
        """Run a synchronous oneshot SPL query and return list of result dicts."""
        if not spl.strip().startswith("search") and not spl.strip().startswith("|"):
            spl = f"search {spl}"

        payload = {
            "search": spl,
            "earliest_time": earliest_time,
            "latest_time": latest_time,
            "exec_mode": "oneshot",
            "output_mode": "json",
            "count": 50
        }

        data = urllib.parse.urlencode(payload).encode("utf-8")
        url = f"{self.base_url}/services/search/jobs"
        req = urllib.request.Request(url, data=data, headers=self.headers)

        try:
            with urllib.request.urlopen(req, context=self.ssl_context, timeout=self.spl_cfg["query_timeout"]) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                return result.get("results", [])
        except Exception as e:
            print(f"[SplunkClient Error] {e}")
            return []

    def verify_event(self, search_criteria: str, earliest_time: str = "-5m") -> Dict[str, Any]:
        """Helper to quickly check if a simulated event landed in index=windows."""
        query = f"index={self.default_index} {search_criteria}"
        results = self.search_oneshot(query, earliest_time=earliest_time)
        return {
            "query": query,
            "matched_count": len(results),
            "events": results[:5]
        }
