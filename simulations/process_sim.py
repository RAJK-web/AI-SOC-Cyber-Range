import subprocess
import base64
import time
from typing import Dict, Any

def simulate_basic_process() -> Dict[str, Any]:
    # Simple process creation for Event ID 4688 learning
    cmd = 'cmd.exe /c "echo Basic_Process_Execution_Lab"'
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return {
        "status": "completed",
        "action": "Basic Process Creation",
        "command": cmd,
        "image": "cmd.exe",
        "exit_code": proc.returncode,
        "expected_events": [4688, 1],
        "timestamp": time.time()
    }

def simulate_basic_powershell() -> Dict[str, Any]:
    # Harmless normal PowerShell execution (contrast with encoded/obfuscated)
    cmd = 'powershell.exe -NoProfile -Command "Get-Date"'
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return {
        "status": "completed",
        "action": "Standard PowerShell Execution",
        "command": cmd,
        "image": "powershell.exe",
        "exit_code": proc.returncode,
        "expected_events": [4688, 1],
        "timestamp": time.time()
    }

def simulate_parent_child() -> Dict[str, Any]:
    # Parent-Child relationship: PowerShell spawns cmd.exe
    cmd = 'powershell.exe -NoProfile -Command "Start-Process cmd.exe -ArgumentList \'/c echo Child_Process_Created\' -Wait"'
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return {
        "status": "completed",
        "action": "Parent-Child Process Spawning (PowerShell -> CMD)",
        "command": cmd,
        "parent_image": "powershell.exe",
        "child_image": "cmd.exe",
        "exit_code": proc.returncode,
        "expected_events": [4688, 1],
        "timestamp": time.time()
    }

def simulate_lolbin_certutil() -> Dict[str, Any]:
    # Benign LOLBin execution: compute hash of notepad.exe using certutil
    cmd = 'certutil.exe -hashfile "C:\\Windows\\System32\\notepad.exe" SHA256'
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return {
        "status": "completed",
        "action": "LOLBin certutil.exe Hash Check",
        "command": cmd,
        "exit_code": proc.returncode,
        "expected_events": [4688, 1],
        "timestamp": time.time()
    }

def simulate_encoded_powershell() -> Dict[str, Any]:
    # Harmless encoded command: Write-Output 'SOC_Lab_Canary_Execution'
    script_str = "Write-Output 'SOC_Lab_Canary_Execution'"
    encoded = base64.b64encode(script_str.encode("utf-16le")).decode("ascii")
    cmd = f'powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded}'
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return {
        "status": "completed",
        "action": "Obfuscated Encoded PowerShell",
        "command": cmd,
        "encoded_payload": encoded,
        "exit_code": proc.returncode,
        "expected_events": [4688, 1],
        "timestamp": time.time()
    }

def simulate_group_enumeration() -> Dict[str, Any]:
    # Safe discovery: query local Administrators group
    cmd = 'net localgroup Administrators'
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return {
        "status": "completed",
        "action": "Local Administrators Group Enumeration",
        "command": cmd,
        "exit_code": proc.returncode,
        "expected_events": [4799, 4688],
        "timestamp": time.time()
    }
