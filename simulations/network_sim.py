import socket
import subprocess
import time
from typing import Dict, Any

def simulate_port_probe(host: str = "127.0.0.1", port: int = 9997) -> Dict[str, Any]:
    # Strictly localhost only
    if host not in ["127.0.0.1", "localhost"]:
        raise ValueError(f"Target host {host} rejected by safety sandbox! Only localhost permitted.")
    
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    connected = False
    try:
        s.connect((host, port))
        connected = True
        s.sendall(b"SOC_PROBE_TEST\n")
    except Exception:
        pass
    finally:
        s.close()
    
    return {
        "status": "completed",
        "action": "Localhost Socket Probe",
        "target_ip": host,
        "target_port": port,
        "connection_succeeded": connected,
        "expected_events": [3],
        "timestamp": time.time()
    }

def simulate_dns_query(domain: str = "localhost") -> Dict[str, Any]:
    cmd = f'powershell.exe -NoProfile -Command "Resolve-DnsName -Name {domain} -Type A -ErrorAction SilentlyContinue"'
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return {
        "status": "completed",
        "action": "Basic DNS Query (Sysmon Event ID 22)",
        "queried_domain": domain,
        "exit_code": proc.returncode,
        "expected_events": [22],
        "timestamp": time.time()
    }
