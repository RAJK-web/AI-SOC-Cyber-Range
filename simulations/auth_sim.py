import subprocess
import time
from typing import Dict, Any

def simulate_single_failed_login(target_ip: str = "127.0.0.1") -> Dict[str, Any]:
    username = f"SOC_TestUser_{int(time.time()) % 1000}"
    cmd = f'net use \\\\{target_ip}\\IPC$ /u:{username} WrongPassword999! 2>&1'
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return {
        "status": "completed",
        "action": "Single Failed Logon",
        "target_ip": target_ip,
        "username": username,
        "exit_code": proc.returncode,
        "expected_event": 4625,
        "timestamp": time.time()
    }

def simulate_brute_force(target_ip: str = "127.0.0.1", attempts: int = 6) -> Dict[str, Any]:
    usernames = ["admin", "root", "sqladmin", "operator", "backup", "guest"]
    records = []
    for i in range(min(attempts, len(usernames))):
        u = usernames[i]
        cmd = f'net use \\\\{target_ip}\\IPC$ /u:{u} WrongPassword{i}! 2>&1'
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
        records.append({"user": u, "code": proc.returncode})
        time.sleep(0.5)
    
    return {
        "status": "completed",
        "action": "Brute Force / Password Spray",
        "target_ip": target_ip,
        "attempts_count": len(records),
        "targeted_users": [r["user"] for r in records],
        "expected_event": 4625,
        "timestamp": time.time()
    }

def simulate_successful_login() -> Dict[str, Any]:
    # Query current user authentication tokens and spawn safe logon verification
    cmd = 'powershell.exe -NoProfile -Command "whoami /all"'
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return {
        "status": "completed",
        "action": "Successful Windows Authentication & Session Audit",
        "command": cmd,
        "exit_code": proc.returncode,
        "expected_event": 4624,
        "timestamp": time.time()
    }

def simulate_spray_then_success(target_ip: str = "127.0.0.1") -> Dict[str, Any]:
    # 3 failed attempts followed by successful logon check
    spray_res = simulate_brute_force(target_ip=target_ip, attempts=3)
    time.sleep(1)
    succ_res = simulate_successful_login()
    return {
        "status": "completed",
        "action": "Password Spray Followed by Successful Logon",
        "spray": spray_res,
        "success": succ_res,
        "expected_events": [4625, 4624],
        "timestamp": time.time()
    }
