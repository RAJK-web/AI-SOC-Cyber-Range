import os
import time
from typing import Dict, Any

TEMP_DIR = r"C:\SOC-AI-Lab\temp"

def simulate_temp_drop() -> Dict[str, Any]:
    os.makedirs(TEMP_DIR, exist_ok=True)
    target_path = os.path.join(TEMP_DIR, f"canary_payload_{int(time.time()) % 10000}.bat")
    
    with open(target_path, "w", encoding="utf-8") as f:
        f.write("@echo off\nREM SOC Lab Canary Drop\necho Benign Canary Execution Completed\n")
    
    time.sleep(1) # Allow Sysmon kernel filter to record Event ID 11
    
    return {
        "status": "completed",
        "action": "Canary File Drop in Temp",
        "dropped_file": target_path,
        "size_bytes": os.path.getsize(target_path),
        "timestamp": time.time()
    }
