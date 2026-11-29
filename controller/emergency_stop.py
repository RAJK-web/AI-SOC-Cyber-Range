import os
import signal
import sys
import psutil

STOP_FLAG_PATH = r"C:\SOC-AI-Lab\temp\emergency_stop.flag"

class EmergencyStopController:
    @staticmethod
    def is_triggered() -> bool:
        return os.path.exists(STOP_FLAG_PATH)

    @staticmethod
    def trigger():
        os.makedirs(os.path.dirname(STOP_FLAG_PATH), exist_ok=True)
        with open(STOP_FLAG_PATH, "w") as f:
            f.write("STOP")
        print("\n[EMERGENCY STOP] Active! Halting all running simulations.")

    @staticmethod
    def reset():
        if os.path.exists(STOP_FLAG_PATH):
            os.remove(STOP_FLAG_PATH)
            print("[EMERGENCY STOP] Cleared. System restored to NORMAL.")

    @staticmethod
    def terminate_process_tree(pid: int):
        try:
            parent = psutil.Process(pid)
            for child in parent.children(recursive=True):
                try:
                    child.kill()
                except Exception:
                    pass
            parent.kill()
        except Exception:
            pass
