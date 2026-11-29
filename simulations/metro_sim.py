"""
Mumbai Metro Operations & Transit Security Simulation Module
Simulates safe, realistic security incidents tailored for Mumbai Metro (Line 1, 2A/7, 3)
Transit Station Assets (AFC Gates, TVM, Station Master PC, OCC Gateways).
"""

import subprocess
import socket
import time
import os
from typing import Dict, Any

def simulate_afc_gate_bruteforce(station: str = "Ghatkopar", gate_id: str = "AFC-GATE-02") -> Dict[str, Any]:
    """
    Simulates repeated failed logons targeting an Automated Fare Collection (AFC) Gate terminal.
    Generates Windows Security Event ID 4625.
    """
    targeted_user = f"MM_{station[:3].upper()}_Operator"
    attempts = 4
    for i in range(attempts):
        cmd = f'powershell -Command "$sec = ConvertTo-SecureString \'WrongPass_{i}\' -AsPlainText -Force; $cred = New-Object System.Management.Automation.PSCredential (\'{targeted_user}\', $sec); try {{ New-SmbMapping -RemotePath \'\\\\127.0.0.1\\IPC$\' -Credential $cred -ErrorAction Stop }} catch {{}}"'
        subprocess.run(cmd, shell=True, capture_output=True, timeout=10)
        time.sleep(0.4)

    return {
        "status": "success",
        "station": station,
        "asset_id": gate_id,
        "incident_type": "AFC Gate Authentication Brute-Force",
        "targeted_user": targeted_user,
        "attempts": attempts,
        "expected_event": 4625,
        "recommended_spl": f'index=windows EventCode=4625 user="*{targeted_user}*" | table _time, EventCode, user, src_ip, FailureReason'
    }

def simulate_station_master_usb_script(station: str = "Andheri", asset_id: str = "SM-CONSOLE-01") -> Dict[str, Any]:
    """
    Simulates an unauthorized diagnostic script execution on the Station Master Console.
    Generates Windows Event ID 4688 and Sysmon Event ID 1 & 11.
    """
    temp_dir = r"C:\SOC-AI-Lab\temp"
    os.makedirs(temp_dir, exist_ok=True)
    bat_file = os.path.join(temp_dir, f"metro_{station.lower()}_diag.bat")
    
    with open(bat_file, "w") as f:
        f.write("@echo off\n")
        f.write(f"echo [MUMBAI METRO TRANSIT LOG] Station: {station} - Asset: {asset_id}\n")
        f.write("echo Checking validator firmware status... Benign test.\n")
        f.write("whoami\n")

    cmd = f'cmd.exe /c "{bat_file}"'
    subprocess.run(cmd, shell=True, capture_output=True, timeout=10)

    return {
        "status": "success",
        "station": station,
        "asset_id": asset_id,
        "incident_type": "Unauthorized Script on Station Master Console",
        "script_path": bat_file,
        "expected_event": 4688,
        "recommended_spl": f'index=windows EventCode=4688 CommandLine="*{station.lower()}*" | table _time, EventCode, NewProcessName, CommandLine'
    }

def simulate_station_subnet_probe(station: str = "BKC-Line3", asset_id: str = "OCC-COMM-GATEWAY") -> Dict[str, Any]:
    """
    Simulates a network socket probe on station switch / communication gateway.
    Generates Sysmon Event ID 3 (Network Connection).
    """
    target_host = "127.0.0.1"
    target_port = 8089  # Localhost API
    
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    connected = False
    try:
        s.connect((target_host, target_port))
        connected = True
    except Exception:
        pass
    finally:
        s.close()

    return {
        "status": "success",
        "station": station,
        "asset_id": asset_id,
        "incident_type": "Station Gateway Socket Probe (Reconnaissance)",
        "destination_port": target_port,
        "connected": connected,
        "expected_event": 3,
        "recommended_spl": 'index=windows sourcetype=*Sysmon* EventCode=3 (DestinationPort=8089 OR DestinationPort=9997) | table _time, Image, DestinationIp, DestinationPort'
    }

def simulate_afc_service_diagnostic(station: str = "Dahisar", asset_id: str = "TVM-KIOSK-04") -> Dict[str, Any]:
    """
    Simulates certutil LOLBin execution for Ticket Vending Machine kiosk integrity verification.
    Generates Event 4688 / Sysmon 1.
    """
    cmd = 'certutil.exe -hashfile "C:\\Windows\\System32\\drivers\\etc\\hosts" MD5'
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    
    return {
        "status": "success",
        "station": station,
        "asset_id": asset_id,
        "incident_type": "LOLBin CertUtil Hashing on Kiosk Terminal",
        "command": cmd,
        "expected_event": 4688,
        "recommended_spl": 'index=windows (EventCode=4688 OR EventCode=1) CommandLine="*certutil*" | table _time, EventCode, Image, CommandLine, User'
    }
