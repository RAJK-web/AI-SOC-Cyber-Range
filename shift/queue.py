import time
import json
import os
from typing import List, Dict, Any, Optional

QUEUE_FILE = r"C:\SOC-AI-Lab\temp\shift_queue.json"

MASTER_TRAINING_SCENARIOS = [
    # =========================================================================
    # LEVEL 1: BEGINNER SOC ALERTS (10 Scenarios)
    # =========================================================================
    {
        "ticket_id": "TRN-BEG-001",
        "difficulty_level": "Beginner",
        "title": "Successful Windows Logon Audit",
        "severity": "Informational",
        "description": "A user successfully logged onto the local Windows host. Verify authentication method and user context.",
        "learning_objective": "Understand Windows successful authentication (Event ID 4624) and identify logon types (LogonType 2=Interactive, 3=Network, 5=Service).",
        "event_ids": [4624],
        "sysmon_ids": [],
        "telemetry_source": "WinEventLog:Security (EventCode 4624)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "Standard successful interactive session initialization.",
        "ground_truth_classification": "Benign True Positive",
        "recommended_action": "Close as Authorized Benign Activity (Normal user logon)",
        "status": "Open",
        "generated_at": time.time() - 600,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows EventCode=4624 | head 5 | table _time, EventCode, user, host, LogonType",
        "expected_fields": ["user", "host", "LogonType", "_time"],
        "spl_concepts": "index=, EventCode=, table, head",
        "tutor_explanation": "Event ID 4624 records every successful logon on Windows. 'LogonType' indicates HOW the user authenticated: Type 2 is a physical keyboard/desktop login, Type 3 is a network share/remote connection, and Type 5 is a background service.",
        "investigation_steps": [
            "Step 1: Execute the suggested query to see successful logons.",
            "Step 2: Inspect the 'user' field to confirm whether this is a known administrative or standard user account.",
            "Step 3: Check 'LogonType' to verify if it was a local interactive login (Type 2)."
        ]
    },
    {
        "ticket_id": "TRN-BEG-002",
        "difficulty_level": "Beginner",
        "title": "Single Failed Logon Attempt",
        "severity": "Low",
        "description": "An isolated authentication attempt failed due to invalid credentials. Determine whether this is user typo or initial probe.",
        "learning_objective": "Understand Windows failed authentication (Event ID 4625), inspect FailureReason and isolate source IP.",
        "event_ids": [4625],
        "sysmon_ids": [],
        "telemetry_source": "WinEventLog:Security (EventCode 4625)",
        "host": "LAPTOP-D2SFR42S",
        "user": "SOC_TestUser_1",
        "artifact_summary": "Single bad password failure recorded on local authentication interface.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Close as Low Risk Probe or monitor for repeat attempts",
        "status": "Open",
        "generated_at": time.time() - 540,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows EventCode=4625 | head 5 | table _time, EventCode, user, FailureReason, src_ip",
        "expected_fields": ["user", "FailureReason", "src_ip", "_time"],
        "spl_concepts": "index=, EventCode=, table",
        "tutor_explanation": "Event ID 4625 is generated whenever an account fails to log on. Common FailureReasons include 'Unknown user name' (account does not exist) and 'Bad password' (user typed wrong password). An isolated failure is typically a human typo, but multiple rapid failures indicate brute-force.",
        "investigation_steps": [
            "Step 1: Run the search to see the failed attempt timestamp and target account.",
            "Step 2: Check the 'FailureReason' column.",
            "Step 3: Verify if any subsequent successful logon occurred for this user."
        ]
    },
    {
        "ticket_id": "TRN-BEG-003",
        "difficulty_level": "Beginner",
        "title": "New Process Creation Inspection",
        "severity": "Informational",
        "description": "A new operating system process was created. Examine process name, creator process, and execution flags.",
        "learning_objective": "Understand Windows Process Creation (Event ID 4688) and correlate CreatorProcessName with NewProcessName.",
        "event_ids": [4688],
        "sysmon_ids": [1],
        "telemetry_source": "WinEventLog:Security (EventCode 4688)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "cmd.exe spawned by user session for basic script execution.",
        "ground_truth_classification": "Benign True Positive",
        "recommended_action": "Close as Authorized Benign Activity (Normal CLI execution)",
        "status": "Open",
        "generated_at": time.time() - 480,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows EventCode=4688 | head 5 | table _time, EventCode, NewProcessName, CreatorProcessName, CommandLine",
        "expected_fields": ["NewProcessName", "CreatorProcessName", "CommandLine"],
        "spl_concepts": "EventCode=4688, table, head",
        "tutor_explanation": "Windows Event 4688 tracks process creation. 'NewProcessName' is the application that was started, and 'CreatorProcessName' (Parent) is the application that started it. Command-line logging reveals what switches or scripts were passed.",
        "investigation_steps": [
            "Step 1: Check NewProcessName to see what executable was launched.",
            "Step 2: Examine CreatorProcessName to identify the parent process.",
            "Step 3: Look at CommandLine to verify what action was performed."
        ]
    },
    {
        "ticket_id": "TRN-BEG-004",
        "difficulty_level": "Beginner",
        "title": "Standard PowerShell Process Execution",
        "severity": "Low",
        "description": "PowerShell command execution observed. Differentiate standard administrative usage from malicious command injection.",
        "learning_objective": "Identify basic powershell.exe execution in Sysmon Event ID 1 / Windows 4688 and inspect command arguments.",
        "event_ids": [4688],
        "sysmon_ids": [1],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 1)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "powershell.exe invoked to execute simple 'Get-Date' utility command.",
        "ground_truth_classification": "Benign True Positive",
        "recommended_action": "Close as Benign Activity (Routine administrative PowerShell command)",
        "status": "Open",
        "generated_at": time.time() - 420,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=1 Image=\"*powershell*\" | head 5 | table _time, Image, CommandLine, ParentImage, User",
        "expected_fields": ["Image", "CommandLine", "ParentImage", "User"],
        "spl_concepts": "sourcetype=*Sysmon*, Image=\"*powershell*\", table",
        "tutor_explanation": "PowerShell is a legitimate Windows administration tool. L1 Analysts must inspect the CommandLine: benign usage runs simple cmdlets like Get-Date or script files, whereas malicious usage often uses hidden flags (-w hidden, -enc, DownloadString).",
        "investigation_steps": [
            "Step 1: Check if the CommandLine contains suspicious flags like -enc, -w hidden, or bypass.",
            "Step 2: Check the User account running PowerShell.",
            "Step 3: Confirm if the command is a simple read-only administration cmdlet."
        ]
    },
    {
        "ticket_id": "TRN-BEG-005",
        "difficulty_level": "Beginner",
        "title": "File Created in Temporary Directory",
        "severity": "Low",
        "description": "Sysmon detected a new file created in a temporary directory path. Inspect target filename and creating process.",
        "learning_objective": "Understand Sysmon Event ID 11 (FileCreate) and monitor temporary directory drops.",
        "event_ids": [],
        "sysmon_ids": [11],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 11)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "Temporary test file written inside C:\\SOC-AI-Lab\\temp\\.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Verify creating process and file extension; quarantine if unapproved executable",
        "status": "Open",
        "generated_at": time.time() - 360,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=11 TargetFilename=\"*temp*\" | head 5 | table _time, EventCode, TargetFilename, Image",
        "expected_fields": ["TargetFilename", "Image", "_time"],
        "spl_concepts": "EventCode=11, TargetFilename=\"*temp*\", table",
        "tutor_explanation": "Sysmon Event ID 11 fires when a file is created or written. Threat actors often drop malicious scripts (.bat, .ps1, .vbs) into C:\\Users\\...\\AppData\\Local\\Temp or C:\\Windows\\Temp because these folders have write permissions for normal users.",
        "investigation_steps": [
            "Step 1: Run the search to identify the 'TargetFilename' full path.",
            "Step 2: Inspect 'Image' to see what software created the file.",
            "Step 3: Check if the file extension is an executable (.exe, .bat, .dll) or a benign text/log file."
        ]
    },
    {
        "ticket_id": "TRN-BEG-006",
        "difficulty_level": "Beginner",
        "title": "Authentication Pattern Correlation (Logon Spikes)",
        "severity": "Low",
        "description": "Correlate successful logons (4624) and failed logons (4625) over time to understand baseline authentication patterns.",
        "learning_objective": "Use SPL stats and aggregation to compare Event ID 4624 vs 4625.",
        "event_ids": [4624, 4625],
        "sysmon_ids": [],
        "telemetry_source": "WinEventLog:Security",
        "host": "LAPTOP-D2SFR42S",
        "user": "Multiple",
        "artifact_summary": "Comparative count of successful vs failed authentication events on host.",
        "ground_truth_classification": "Benign True Positive",
        "recommended_action": "Review authentication baseline; flag if failed logons exceed successful logons",
        "status": "Open",
        "generated_at": time.time() - 300,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows (EventCode=4624 OR EventCode=4625) | stats count by EventCode",
        "expected_fields": ["EventCode", "count"],
        "spl_concepts": "OR condition, stats count by EventCode",
        "tutor_explanation": "In a healthy corporate environment, EventCode 4624 (Success) typically vastly outnumbers EventCode 4625 (Failure). If failures suddenly exceed successes, an automated credential stuffing attack is likely occurring.",
        "investigation_steps": [
            "Step 1: Execute 'stats count by EventCode' to view the ratio.",
            "Step 2: If 4625 is high, drill down by 'stats count by user'.",
            "Step 3: Conclude whether the authentication activity matches normal user behavior."
        ]
    },
    {
        "ticket_id": "TRN-BEG-007",
        "difficulty_level": "Beginner",
        "title": "Local User Account Creation Audit",
        "severity": "Medium",
        "description": "A new local user account creation was attempted or requested. Verify authorization.",
        "learning_objective": "Understand Windows Security Event ID 4720 (A user account was created) and identify SubjectUserName and TargetUserName.",
        "event_ids": [4720],
        "sysmon_ids": [],
        "telemetry_source": "WinEventLog:Security (EventCode 4720)",
        "host": "LAPTOP-D2SFR42S",
        "user": "TargetUser",
        "artifact_summary": "Account management event 4720 query on local security database.",
        "ground_truth_classification": "Needs Investigation",
        "recommended_action": "Verify IT change request; if unauthorized, disable account immediately",
        "status": "Open",
        "generated_at": time.time() - 240,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows EventCode=4720 | table _time, EventCode, TargetUserName, SubjectUserName",
        "expected_fields": ["TargetUserName", "SubjectUserName", "_time"],
        "spl_concepts": "EventCode=4720, table",
        "tutor_explanation": "Event ID 4720 is generated whenever a new Windows user account is created. In enterprise environments, account creation must match an authorized HR/IT ticketing ticket. Attackers often create backdoor accounts like 'test_admin' to maintain persistence.",
        "investigation_steps": [
            "Step 1: Search for EventCode=4720.",
            "Step 2: Identify 'TargetUserName' (the new account) and 'SubjectUserName' (who created it).",
            "Step 3: Confirm if the creator was authorized IT administrator."
        ]
    },
    {
        "ticket_id": "TRN-BEG-008",
        "difficulty_level": "Beginner",
        "title": "Local Security Group Membership Modification",
        "severity": "Medium",
        "description": "A user account was added to a local security group. Check for unauthorized privilege granting.",
        "learning_objective": "Understand Windows Security Event ID 4732 (A member was added to a security-enabled local group).",
        "event_ids": [4732],
        "sysmon_ids": [],
        "telemetry_source": "WinEventLog:Security (EventCode 4732)",
        "host": "LAPTOP-D2SFR42S",
        "user": "TargetUserName",
        "artifact_summary": "Group membership modification audit query.",
        "ground_truth_classification": "Needs Investigation",
        "recommended_action": "Check if user was added to Administrators group; escalate if unauthorized",
        "status": "Open",
        "generated_at": time.time() - 180,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows EventCode=4732 | table _time, EventCode, TargetUserName, MemberName, SubjectUserName",
        "expected_fields": ["TargetUserName", "MemberName", "SubjectUserName"],
        "spl_concepts": "EventCode=4732, table",
        "tutor_explanation": "Event ID 4732 fires when a user is added to a group (e.g. Remote Desktop Users or Administrators). If an attacker compromises a standard user account, adding themselves to Administrators gives full control over the workstation.",
        "investigation_steps": [
            "Step 1: Inspect TargetUserName (the group name) and MemberName (the user added).",
            "Step 2: If group is 'Administrators', check SubjectUserName to see who performed the elevation.",
            "Step 3: Escalate to Tier 2 if no change control record exists."
        ]
    },
    {
        "ticket_id": "TRN-BEG-009",
        "difficulty_level": "Beginner",
        "title": "Basic DNS Query Telemetry Analysis",
        "severity": "Informational",
        "description": "Inspect DNS domain resolution telemetry recorded by Sysmon Event ID 22.",
        "learning_objective": "Understand Sysmon Event ID 22 (DNS query) and detect anomalous domain resolution queries.",
        "event_ids": [],
        "sysmon_ids": [22],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 22)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "Standard local domain resolution query for localhost or lab domain.",
        "ground_truth_classification": "Benign True Positive",
        "recommended_action": "Close as Benign Activity (Normal DNS resolution)",
        "status": "Open",
        "generated_at": time.time() - 120,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* (EventCode=22 OR QueryName=\"*\") | head 5 | table _time, Image, QueryName, QueryResults",
        "expected_fields": ["Image", "QueryName", "QueryResults"],
        "spl_concepts": "Sysmon EventCode=22, QueryName, table",
        "tutor_explanation": "Sysmon Event ID 22 logs whenever an application performs a DNS query. Analysts check QueryName to identify malicious Command & Control (C2) domains, dynamic DNS services, or high-entropy Domain Generation Algorithm (DGA) names.",
        "investigation_steps": [
            "Step 1: Check QueryName to see the requested domain name.",
            "Step 2: Check Image to see what program asked for the resolution (e.g. chrome.exe vs powershell.exe).",
            "Step 3: Check if the domain is known legitimate infrastructure."
        ]
    },
    {
        "ticket_id": "TRN-BEG-010",
        "difficulty_level": "Beginner",
        "title": "Basic Outbound Network Connection",
        "severity": "Low",
        "description": "Sysmon recorded a network socket connection. Identify initiating application, remote IP and destination port.",
        "learning_objective": "Understand Sysmon Event ID 3 (NetworkConnect) and inspect DestinationIp, DestinationPort, and Image.",
        "event_ids": [],
        "sysmon_ids": [3],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 3)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "Local socket connection probe to port 9997 or 8089.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Verify port function; confirm internal telemetry transport vs suspicious outbound beaconing",
        "status": "Open",
        "generated_at": time.time() - 60,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=3 | head 5 | table _time, Image, DestinationIp, DestinationPort, Protocol",
        "expected_fields": ["Image", "DestinationIp", "DestinationPort", "Protocol"],
        "spl_concepts": "EventCode=3, table, head",
        "tutor_explanation": "Sysmon Event ID 3 tracks TCP/UDP connections. Key fields are: Image (which program made the connection), DestinationIp, and DestinationPort (common web ports: 80, 443; Splunk forwarder: 9997; unusual high ports often indicate beacons).",
        "investigation_steps": [
            "Step 1: Look at DestinationPort to identify the network protocol.",
            "Step 2: Check DestinationIp to see if it is internal (127.0.0.1, 192.168.x.x) or external.",
            "Step 3: Confirm if the Image (process) is authorized to make network connections."
        ]
    },

    # =========================================================================
    # LEVEL 2: INTERMEDIATE SOC ALERTS (10 Scenarios)
    # =========================================================================
    {
        "ticket_id": "TRN-INT-001",
        "difficulty_level": "Intermediate",
        "title": "Repeated Failed Logons (Authentication Spike)",
        "severity": "Medium",
        "description": "Multiple failed logons detected against multiple accounts within a short duration.",
        "learning_objective": "Detect authentication spikes and group failures by source IP using 'stats count by src_ip'.",
        "event_ids": [4625],
        "sysmon_ids": [],
        "telemetry_source": "WinEventLog:Security (EventCode 4625)",
        "host": "LAPTOP-D2SFR42S",
        "user": "admin, test",
        "artifact_summary": "Multiple bad password attempts recorded from single source address.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Escalate to Tier 2 for temporary account lockout verification",
        "status": "Open",
        "generated_at": time.time() - 500,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows EventCode=4625 | stats count as failures, values(user) as targeted_users by src_ip | where failures >= 3",
        "expected_fields": ["failures", "targeted_users", "src_ip"],
        "spl_concepts": "stats count, values(user), where",
        "tutor_explanation": "Using 'stats count as failures, values(user) as targeted_users by src_ip' consolidates hundreds of log rows into a single summary line showing who is attacking and how many times.",
        "investigation_steps": [
            "Step 1: Run the aggregation query to identify the top offending IP.",
            "Step 2: Inspect 'targeted_users' to see if administrative accounts are targeted.",
            "Step 3: Check if the source IP is internal or unknown external."
        ]
    },
    {
        "ticket_id": "TRN-INT-002",
        "difficulty_level": "Intermediate",
        "title": "Automated Password Spray Attack Detection",
        "severity": "High",
        "description": "Rapid password spray attack executing sequential dictionary attempts against administrative accounts.",
        "learning_objective": "Identify password spraying patterns using threshold filtering and time-window correlation.",
        "event_ids": [4625],
        "sysmon_ids": [],
        "telemetry_source": "WinEventLog:Security (EventCode 4625)",
        "host": "LAPTOP-D2SFR42S",
        "user": "admin, root, sqladmin, backup, operator",
        "artifact_summary": "Surge of 5+ failed authentication events within a 10-second interval.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Escalate to Tier 2 / Incident Response; block offending IP and reset user passwords",
        "status": "Open",
        "generated_at": time.time() - 450,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows EventCode=4625 | stats count as total_attempts, dc(user) as unique_users, values(user) as users by src_ip | where total_attempts >= 4",
        "expected_fields": ["total_attempts", "unique_users", "users", "src_ip"],
        "spl_concepts": "stats dc(user), values(user), where",
        "tutor_explanation": "'dc(user)' counts distinct users. A high count of distinct users with failures from the same source IP is the textbook signature of a Password Spray attack (trying one password against many usernames).",
        "investigation_steps": [
            "Step 1: Check 'unique_users' to see how many different accounts were tested.",
            "Step 2: Inspect 'total_attempts' to determine attack intensity.",
            "Step 3: Escalate to Tier 2 for IP blocking."
        ]
    },
    {
        "ticket_id": "TRN-INT-003",
        "difficulty_level": "Intermediate",
        "title": "Suspicious Security Group Enumeration (Local Admins)",
        "severity": "Low",
        "description": "net.exe was executed to query the members of the local Administrators group.",
        "learning_objective": "Understand MITRE ATT&CK T1069.001 (Permission Groups Discovery) via Event ID 4799 and 4688.",
        "event_ids": [4799, 4688],
        "sysmon_ids": [1],
        "telemetry_source": "WinEventLog:Security",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "Command: net localgroup Administrators executed in user context.",
        "ground_truth_classification": "Benign True Positive",
        "recommended_action": "Verify user authorization; close as Benign if authorized administrator check",
        "status": "Open",
        "generated_at": time.time() - 400,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows (EventCode=4799 OR (EventCode=4688 CommandLine=\"*localgroup*\")) | table _time, EventCode, TargetUserName, CallerProcessName, CommandLine",
        "expected_fields": ["CommandLine", "CallerProcessName", "TargetUserName"],
        "spl_concepts": "OR condition, wildcards CommandLine=\"*localgroup*\"",
        "tutor_explanation": "Adversaries run 'net localgroup Administrators' right after gaining initial access to see which accounts have elevated rights. Event 4799 records the security group read operation.",
        "investigation_steps": [
            "Step 1: Verify the exact command line executed.",
            "Step 2: Check CallerProcessName to see which process initiated the query.",
            "Step 3: Determine if this was normal user activity or part of an intrusion sequence."
        ]
    },
    {
        "ticket_id": "TRN-INT-004",
        "difficulty_level": "Intermediate",
        "title": "Living-off-the-Land Binary (CertUtil) Execution",
        "severity": "Medium",
        "description": "certutil.exe was executed with non-certificate command switches. Determine intent.",
        "learning_objective": "Identify LOLBin abuse (T1105) where built-in utilities like certutil are abused for hashing or file transfer.",
        "event_ids": [4688],
        "sysmon_ids": [1],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 1)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "certutil.exe -hashfile command executed against local executable.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Investigate parent process; confirm if developer hash check or attacker staging",
        "status": "Open",
        "generated_at": time.time() - 350,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=1 Image=\"*certutil*\" | table _time, EventCode, Image, CommandLine, ParentImage, User",
        "expected_fields": ["Image", "CommandLine", "ParentImage", "User"],
        "spl_concepts": "Image=\"*certutil*\", ParentImage, CommandLine",
        "tutor_explanation": "CertUtil is a built-in Windows certificate utility. However, attackers abuse 'certutil -urlcache -split -f http://...' to download malware, or 'certutil -hashfile' to verify payload integrity.",
        "investigation_steps": [
            "Step 1: Check the command line to see if -urlcache (download) or -hashfile was used.",
            "Step 2: Inspect ParentImage to see what program invoked CertUtil.",
            "Step 3: If downloading from an untrusted URL, escalate immediately."
        ]
    },
    {
        "ticket_id": "TRN-INT-005",
        "difficulty_level": "Intermediate",
        "title": "Suspicious Script Execution in Non-Standard Path",
        "severity": "Medium",
        "description": "cmd.exe or powershell.exe executed a batch script located in an atypical staging path.",
        "learning_objective": "Detect scripts executing out of Temp or AppData paths (MITRE ATT&CK T1059).",
        "event_ids": [4688],
        "sysmon_ids": [1],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 1)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "Execution of script residing in temporary staging directory.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Isolate script file, inspect code contents, and check creating process",
        "status": "Open",
        "generated_at": time.time() - 300,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=1 (CommandLine=\"*temp*\" OR CommandLine=\"*appdata*\") (CommandLine=\"*.bat\" OR CommandLine=\"*.ps1\") | table _time, Image, CommandLine, User",
        "expected_fields": ["Image", "CommandLine", "User", "_time"],
        "spl_concepts": "Multiple wildcard conditions, Sysmon EventCode=1",
        "tutor_explanation": "Legitimate enterprise software is typically installed in 'C:\\Program Files'. When scripts or binaries run directly out of user Temp or AppData, it is a high-confidence indicator of malware droppers or staged attacks.",
        "investigation_steps": [
            "Step 1: Inspect the full file path in CommandLine.",
            "Step 2: Correlate with Sysmon Event 11 to see when the script was created.",
            "Step 3: Classify as True Positive if the script was written and executed from Temp."
        ]
    },
    {
        "ticket_id": "TRN-INT-006",
        "difficulty_level": "Intermediate",
        "title": "Executable File Dropped in User Temp Directory",
        "severity": "Medium",
        "description": "Sysmon Event ID 11 detected creation of an executable file (.bat/.exe) in a temporary folder.",
        "learning_objective": "Correlate Sysmon Event ID 11 file drops with initiating processes.",
        "event_ids": [],
        "sysmon_ids": [11],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 11)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "canary_payload.bat created inside C:\\SOC-AI-Lab\\temp\\.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Quarantine target file; examine hash and check for subsequent execution",
        "status": "Open",
        "generated_at": time.time() - 250,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=11 TargetFilename=\"*temp*\" (TargetFilename=\"*.bat\" OR TargetFilename=\"*.exe\") | table _time, EventCode, TargetFilename, Image",
        "expected_fields": ["TargetFilename", "Image", "EventCode"],
        "spl_concepts": "EventCode=11, TargetFilename=\"*.bat\", table",
        "tutor_explanation": "Malware droppers often write payloads to temporary folders. Once dropped, they frequently spawn a secondary process to run the dropped payload.",
        "investigation_steps": [
            "Step 1: Check TargetFilename to identify what was dropped.",
            "Step 2: Check Image to see what program wrote the file.",
            "Step 3: Search Sysmon EventCode=1 for that TargetFilename to see if it was subsequently executed."
        ]
    },
    {
        "ticket_id": "TRN-INT-007",
        "difficulty_level": "Intermediate",
        "title": "Unusual Outbound Socket Connection Probe",
        "severity": "Low",
        "description": "A local process established an outbound network connection to a high/non-standard port.",
        "learning_objective": "Investigate network connections using Sysmon Event ID 3 and detect anomalous port usage.",
        "event_ids": [],
        "sysmon_ids": [3],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 3)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "Local socket probe to port 9997 or 8080.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Verify port role; confirm if legitimate telemetry or test callback",
        "status": "Open",
        "generated_at": time.time() - 200,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=3 DestinationIp=\"127.0.0.1\" | table _time, Image, DestinationIp, DestinationPort, Protocol",
        "expected_fields": ["Image", "DestinationIp", "DestinationPort", "Protocol"],
        "spl_concepts": "EventCode=3, DestinationIp, DestinationPort",
        "tutor_explanation": "Network connection analysis checks for beacons or data exfiltration. If a scripting engine (powershell.exe, python.exe) connects to an unusual port, it may indicate Command and Control (C2) communications.",
        "investigation_steps": [
            "Step 1: Review DestinationPort and DestinationIp.",
            "Step 2: Check Image to identify the connecting application.",
            "Step 3: Determine if the destination is internal infrastructure or suspicious."
        ]
    },
    {
        "ticket_id": "TRN-INT-008",
        "difficulty_level": "Intermediate",
        "title": "Suspicious Parent-Child Process Relationship",
        "severity": "Medium",
        "description": "An unusual parent process spawned a command shell. Investigate potential exploitation or macro execution.",
        "learning_objective": "Detect suspicious process tree lineage (e.g. Office apps, browsers, or scripting engines spawning cmd.exe).",
        "event_ids": [4688],
        "sysmon_ids": [1],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 1)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "powershell.exe spawned cmd.exe with execution arguments.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Analyze process tree; terminate suspicious parent process if unauthorized",
        "status": "Open",
        "generated_at": time.time() - 150,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=1 (Image=\"*cmd.exe\" OR Image=\"*powershell.exe\") | table _time, ParentImage, Image, CommandLine, User",
        "expected_fields": ["ParentImage", "Image", "CommandLine", "User"],
        "spl_concepts": "ParentImage, Image, CommandLine",
        "tutor_explanation": "Parent-Child process analysis is a core SOC detection technique. For example, winword.exe spawning powershell.exe or powershell.exe spawning cmd.exe indicates staged command execution.",
        "investigation_steps": [
            "Step 1: Check ParentImage (the launcher) and Image (the spawned process).",
            "Step 2: Examine CommandLine for commands passed to the child process.",
            "Step 3: Flag as True Positive if the lineage matches known attack patterns."
        ]
    },
    {
        "ticket_id": "TRN-INT-009",
        "difficulty_level": "Intermediate",
        "title": "Special Administrative Privileges Assigned (Event 4672)",
        "severity": "Low",
        "description": "Windows assigned sensitive administrator privileges to a logon session. Verify account authorization.",
        "learning_objective": "Understand Windows Security Event ID 4672 (Special privileges assigned to new logon).",
        "event_ids": [4672],
        "sysmon_ids": [],
        "telemetry_source": "WinEventLog:Security (EventCode 4672)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai, SYSTEM",
        "artifact_summary": "Administrative token assignment with SeDebugPrivilege or SeSecurityPrivilege.",
        "ground_truth_classification": "Benign True Positive",
        "recommended_action": "Verify if account is authorized administrator; close as Benign if authorized",
        "status": "Open",
        "generated_at": time.time() - 100,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows EventCode=4672 | head 5 | table _time, EventCode, user, PrivilegeList",
        "expected_fields": ["user", "PrivilegeList", "_time"],
        "spl_concepts": "EventCode=4672, table, head",
        "tutor_explanation": "Event ID 4672 is logged whenever an account with administrative or super-user privileges logs on. It lists privileges such as SeDebugPrivilege (allows debugging other processes) and SeBackupPrivilege.",
        "investigation_steps": [
            "Step 1: Check which user account was granted special privileges.",
            "Step 2: Inspect PrivilegeList for dangerous privileges like SeDebugPrivilege.",
            "Step 3: Correlate with Event 4624 to confirm when and how the user logged on."
        ]
    },
    {
        "ticket_id": "TRN-INT-010",
        "difficulty_level": "Intermediate",
        "title": "Suspicious Scheduled Task Query / Creation",
        "severity": "Low",
        "description": "A scheduled task query or creation command was detected. Check for persistence mechanism.",
        "learning_objective": "Understand Scheduled Task monitoring (MITRE ATT&CK T1053) via Event 4688 / TaskScheduler logs.",
        "event_ids": [4688],
        "sysmon_ids": [1],
        "telemetry_source": "WinEventLog:Security (EventCode 4688)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "schtasks.exe invoked to query or manage local tasks.",
        "ground_truth_classification": "Benign True Positive",
        "recommended_action": "Review task name and action; ensure approved system task maintenance",
        "status": "Open",
        "generated_at": time.time() - 50,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows (EventCode=4688 OR (sourcetype=*Sysmon* EventCode=1)) (CommandLine=\"*schtasks*\" OR Image=\"*schtasks.exe\") | table _time, Image, CommandLine, User",
        "expected_fields": ["Image", "CommandLine", "User"],
        "spl_concepts": "CommandLine=\"*schtasks*\", table",
        "tutor_explanation": "Adversaries commonly create Scheduled Tasks using 'schtasks /create' to maintain persistent access on a host after system reboots.",
        "investigation_steps": [
            "Step 1: Inspect CommandLine to see whether the task was created (/create), queried (/query), or deleted (/delete).",
            "Step 2: If created, identify what executable the task is scheduled to run.",
            "Step 3: Confirm if this is an authorized administrative task."
        ]
    },

    # =========================================================================
    # LEVEL 3: ADVANCED SOC ALERTS (10 Scenarios)
    # =========================================================================
    {
        "ticket_id": "TRN-ADV-001",
        "difficulty_level": "Advanced",
        "title": "Base64 Obfuscated PowerShell Command Execution",
        "severity": "High",
        "description": "PowerShell was launched with an encoded command (-EncodedCommand), hiding the script payload from keyword detection.",
        "learning_objective": "Analyze obfuscated commands (T1059.001) and decode Base64 arguments in Splunk.",
        "event_ids": [4688],
        "sysmon_ids": [1],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 1)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "powershell.exe -EncodedCommand flag executing Base64 encoded payload.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Escalate to Tier 2; decode Base64 payload, isolate host if payload is malicious",
        "status": "Open",
        "generated_at": time.time() - 400,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=1 (CommandLine=\"*-EncodedCommand*\" OR CommandLine=\"*-enc*\") | table _time, Image, CommandLine, ParentImage, User",
        "expected_fields": ["Image", "CommandLine", "ParentImage", "User"],
        "spl_concepts": "CommandLine=\"*-enc*\", ParentImage, table",
        "tutor_explanation": "Adversaries use -EncodedCommand to encode UTF-16LE scripts in Base64 so security scanners cannot read raw keywords like 'Mimikatz' or 'DownloadString'. In an investigation, you must copy the encoded string and decode it to discover the attacker's true intent.",
        "investigation_steps": [
            "Step 1: Extract the Base64 payload from the CommandLine string.",
            "Step 2: Check ParentImage to see what application launched the encoded PowerShell.",
            "Step 3: Escalate to Tier 2 with the decoded script contents."
        ]
    },
    {
        "ticket_id": "TRN-ADV-002",
        "difficulty_level": "Advanced",
        "title": "Living-off-the-Land Ingress Tool Transfer (LOLBin)",
        "severity": "High",
        "description": "Abuse of built-in system utilities to bypass application whitelisting and stage unauthorized code.",
        "learning_objective": "Correlate LOLBin processes (certutil, bitsadmin) with subsequent execution events.",
        "event_ids": [4688],
        "sysmon_ids": [1],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 1)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "LOLBin utility execution correlated with file and network telemetry.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Escalate to Tier 2; inspect network connections associated with the LOLBin PID",
        "status": "Open",
        "generated_at": time.time() - 350,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* EventCode=1 (Image=\"*certutil.exe\" OR Image=\"*bitsadmin.exe\") | table _time, Image, CommandLine, User",
        "expected_fields": ["Image", "CommandLine", "User"],
        "spl_concepts": "Image=\"*certutil*\", table",
        "tutor_explanation": "LOLBins (Living off the Land Binaries) are legitimate, Microsoft-signed executables that attackers weaponize. Because they are digitally signed by Microsoft, legacy antivirus often ignores them.",
        "investigation_steps": [
            "Step 1: Check command line switches for file downloading or decoding activity.",
            "Step 2: Check for associated network connections in Sysmon EventCode 3.",
            "Step 3: Escalate to Tier 2 if the tool contacted external IPs."
        ]
    },
    {
        "ticket_id": "TRN-ADV-003",
        "difficulty_level": "Advanced",
        "title": "Multi-Stage APT Intrusion Chain Simulation",
        "severity": "Critical",
        "description": "Full kill-chain simulation: Password Spray -> Reconnaissance -> LOLBin Tool Transfer -> File Drop -> Egress Probe.",
        "learning_objective": "Reconstruct an end-to-end multi-stage intrusion timeline across Windows and Sysmon channels.",
        "event_ids": [4625, 4688, 4799],
        "sysmon_ids": [1, 3, 11],
        "telemetry_source": "Multiple (Security + Sysmon)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Multiple",
        "artifact_summary": "Staged intrusion progression spanning 5 distinct MITRE ATT&CK tactics.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Escalate to Tier 2 / Incident Response immediately; initiate host isolation playbook",
        "status": "Open",
        "generated_at": time.time() - 300,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows earliest=-15m | stats count by EventCode, sourcetype | sort - count",
        "expected_fields": ["EventCode", "sourcetype", "count"],
        "spl_concepts": "stats count by EventCode, sourcetype, timeline reconstruction",
        "tutor_explanation": "Real-world advanced threats do not fire a single event. They progress sequentially: Initial Access (4625) -> Discovery (4799) -> Execution (1) -> Dropper (11) -> C2 (3). Your job is to link all pieces together.",
        "investigation_steps": [
            "Step 1: Run the aggregation query to see all EventCodes triggered in the last 15 minutes.",
            "Step 2: Reconstruct the timeline from oldest to newest event.",
            "Step 3: Document all 5 stages in your case notes and declare a Critical Incident."
        ]
    },
    {
        "ticket_id": "TRN-ADV-004",
        "difficulty_level": "Advanced",
        "title": "Password Spray Followed by Successful Logon",
        "severity": "High",
        "description": "A series of authentication failures was immediately followed by a successful logon from the same source IP.",
        "learning_objective": "Detect compromised credentials by correlating Event 4625 failures followed by Event 4624 success.",
        "event_ids": [4625, 4624],
        "sysmon_ids": [],
        "telemetry_source": "WinEventLog:Security",
        "host": "LAPTOP-D2SFR42S",
        "user": "CompromisedUser",
        "artifact_summary": "Failed attempts against admin accounts ending in successful logon.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Escalate to Tier 2; disable compromised user account immediately and terminate active sessions",
        "status": "Open",
        "generated_at": time.time() - 250,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows (EventCode=4625 OR EventCode=4624) | table _time, EventCode, user, src_ip | sort _time",
        "expected_fields": ["EventCode", "user", "src_ip", "_time"],
        "spl_concepts": "table, sort _time, event correlation",
        "tutor_explanation": "When an attacker guesses passwords, you will see a burst of Event 4625 (Failures) followed immediately by a single Event 4624 (Success) from the same IP. This confirms that the attacker successfully breached that account.",
        "investigation_steps": [
            "Step 1: Check the chronological order of 4625 followed by 4624.",
            "Step 2: Confirm if the source IP remains identical.",
            "Step 3: Escalate to Tier 2 for immediate password reset."
        ]
    },
    {
        "ticket_id": "TRN-ADV-005",
        "difficulty_level": "Advanced",
        "title": "Suspicious Process with Outbound Network Connection",
        "severity": "High",
        "description": "Sysmon correlated process creation (Event 1) directly initiating an outbound network connection (Event 3).",
        "learning_objective": "Correlate Sysmon Event 1 and Event 3 using process name and ProcessId.",
        "event_ids": [],
        "sysmon_ids": [1, 3],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "powershell.exe / python.exe executed and immediately established an outbound socket.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Escalate to Tier 2; block destination IP on perimeter firewall",
        "status": "Open",
        "generated_at": time.time() - 200,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* (EventCode=1 OR EventCode=3) | table _time, EventCode, Image, CommandLine, DestinationIp, DestinationPort",
        "expected_fields": ["EventCode", "Image", "CommandLine", "DestinationIp", "DestinationPort"],
        "spl_concepts": "Sysmon correlation, table, EventCode in (1, 3)",
        "tutor_explanation": "Correlating process creation with its network activity confirms what code was executed to generate the network traffic. If a script engine immediately contacts an unusual IP, it is likely a reverse shell or C2 agent.",
        "investigation_steps": [
            "Step 1: Identify the process in Event 1.",
            "Step 2: Match it with the DestinationIp in Event 3.",
            "Step 3: Determine if the destination IP is malicious."
        ]
    },
    {
        "ticket_id": "TRN-ADV-006",
        "difficulty_level": "Advanced",
        "title": "Staged File Drop Followed by Execution",
        "severity": "High",
        "description": "A script or binary was dropped into Temp (Event 11) and executed within seconds (Event 1).",
        "learning_objective": "Correlate Sysmon Event ID 11 (FileDrop) with Sysmon Event ID 1 (Execution).",
        "event_ids": [],
        "sysmon_ids": [11, 1],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "canary_payload.bat dropped in temp and executed by cmd.exe.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Escalate to Tier 2; isolate dropped file and check parent process",
        "status": "Open",
        "generated_at": time.time() - 150,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* (EventCode=11 OR EventCode=1) TargetFilename=\"*temp*\" OR CommandLine=\"*temp*\" | table _time, EventCode, Image, TargetFilename, CommandLine",
        "expected_fields": ["TargetFilename", "CommandLine", "EventCode", "Image"],
        "spl_concepts": "Multi-event correlation, EventCode=11 & 1",
        "tutor_explanation": "A classic malware pattern is 'Drop and Execute'. In Sysmon, you see Event 11 creating the file in Temp, followed immediately by Event 1 executing that exact path.",
        "investigation_steps": [
            "Step 1: Identify the dropped filename in Event 11.",
            "Step 2: Confirm if Event 1 shows that file executing.",
            "Step 3: Escalate to Tier 2 with the file path and execution command line."
        ]
    },
    {
        "ticket_id": "TRN-ADV-007",
        "difficulty_level": "Advanced",
        "title": "Multiple Correlated Cross-Source Security Events",
        "severity": "High",
        "description": "Correlate telemetry across Windows Security logs and Sysmon operational logs for unified context.",
        "learning_objective": "Query across multiple sourcetypes simultaneously in Splunk.",
        "event_ids": [4688, 4625],
        "sysmon_ids": [1, 3],
        "telemetry_source": "Multiple Sourcetypes",
        "host": "LAPTOP-D2SFR42S",
        "user": "Multiple",
        "artifact_summary": "Unified analysis across WinEventLog:Security and XmlWinEventLog:Sysmon.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Synthesize full incident report across all observed data sources",
        "status": "Open",
        "generated_at": time.time() - 120,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows (sourcetype=\"WinEventLog:Security\" OR sourcetype=\"*Sysmon*\") earliest=-15m | stats count by sourcetype, EventCode",
        "expected_fields": ["sourcetype", "EventCode", "count"],
        "spl_concepts": "Cross-sourcetype search, stats count by sourcetype, EventCode",
        "tutor_explanation": "A Senior SOC Analyst never relies on just one log source. Security logs provide identity and authentication context (who logged on), while Sysmon provides deep technical context (command line, hashes, and sockets).",
        "investigation_steps": [
            "Step 1: Execute the multi-sourcetype query.",
            "Step 2: Inspect which sourcetypes logged activity in the incident timeframe.",
            "Step 3: Build an integrated evidence summary."
        ]
    },
    {
        "ticket_id": "TRN-ADV-008",
        "difficulty_level": "Advanced",
        "title": "Privilege Escalation Indicators (Token / Group Audit)",
        "severity": "High",
        "description": "Suspicious privileges assigned immediately after authentication anomaly.",
        "learning_objective": "Detect Privilege Escalation by linking logon failure bursts with Special Privilege events (4672).",
        "event_ids": [4625, 4672],
        "sysmon_ids": [],
        "telemetry_source": "WinEventLog:Security",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai, SYSTEM",
        "artifact_summary": "Elevation of privileges following authentication events.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Escalate to Tier 2; check if privileges were granted to authorized admin account",
        "status": "Open",
        "generated_at": time.time() - 90,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows (EventCode=4625 OR EventCode=4672) | table _time, EventCode, user, PrivilegeList | sort _time",
        "expected_fields": ["EventCode", "user", "PrivilegeList", "_time"],
        "spl_concepts": "sort _time, EventCode in (4625, 4672)",
        "tutor_explanation": "Privilege Escalation occurs when an adversary elevates their access rights. Seeing Event 4672 (Special Privileges) right after failed authentication attempts suggests an account breach with elevated privileges.",
        "investigation_steps": [
            "Step 1: Check PrivilegeList in Event 4672.",
            "Step 2: Correlate with preceding 4625 events.",
            "Step 3: Escalate to Tier 2."
        ]
    },
    {
        "ticket_id": "TRN-ADV-009",
        "difficulty_level": "Advanced",
        "title": "Suspicious Persistence Indicators (Registry Run Keys)",
        "severity": "High",
        "description": "Sysmon Event ID 12/13 detected modifications to Windows Run or RunOnce persistence registry keys.",
        "learning_objective": "Understand Registry Persistence (MITRE ATT&CK T1547.001) in Sysmon Event IDs 12 and 13.",
        "event_ids": [],
        "sysmon_ids": [12, 13],
        "telemetry_source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventCode 12/13)",
        "host": "LAPTOP-D2SFR42S",
        "user": "Sai",
        "artifact_summary": "Registry object set or created in CurrentVersion\\Run.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Escalate to Tier 2; remove unauthorized Run key and isolate binary",
        "status": "Open",
        "generated_at": time.time() - 60,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows sourcetype=*Sysmon* (EventCode=12 OR EventCode=13) TargetObject=\"*CurrentVersion\\\\Run*\" | table _time, EventCode, Image, TargetObject, Details",
        "expected_fields": ["Image", "TargetObject", "Details", "EventCode"],
        "spl_concepts": "EventCode in (12, 13), TargetObject, table",
        "tutor_explanation": "Adversaries add registry keys under '...\\CurrentVersion\\Run' so their malware starts automatically every time Windows boots up. Sysmon Event 12/13 catches these writes in real time.",
        "investigation_steps": [
            "Step 1: Inspect TargetObject to confirm the registry key path.",
            "Step 2: Check Details to see what executable was scheduled to run on startup.",
            "Step 3: Escalate to Tier 2."
        ]
    },
    {
        "ticket_id": "TRN-ADV-010",
        "difficulty_level": "Advanced",
        "title": "Comprehensive Multi-Stage Incident Timeline Investigation",
        "severity": "Critical",
        "description": "Full end-to-end incident investigation challenge across multiple threat phases.",
        "learning_objective": "Synthesize a professional SOC Incident Report containing timeline, root cause, indicators of compromise, and recommendations.",
        "event_ids": [4625, 4688, 4799, 4672],
        "sysmon_ids": [1, 3, 11, 22],
        "telemetry_source": "Comprehensive Enterprise Telemetry",
        "host": "LAPTOP-D2SFR42S",
        "user": "Multiple",
        "artifact_summary": "Full incident scope reconstruction.",
        "ground_truth_classification": "True Positive",
        "recommended_action": "Complete full L1 Incident Report, assign MITRE techniques, and escalate to IR",
        "status": "Open",
        "generated_at": time.time() - 30,
        "claimed_at": None,
        "closed_at": None,
        "analyst_verdict": None,
        "analyst_notes": None,
        "analyst_evidence": {},
        "analyst_action": None,
        "suggested_spl": "index=windows earliest=-30m | stats count by EventCode, sourcetype | sort - count",
        "expected_fields": ["EventCode", "sourcetype", "count"],
        "spl_concepts": "Comprehensive SPL synthesis, incident reporting",
        "tutor_explanation": "This is the capstone challenge. Reconstruct the full attack sequence: what was the initial access vector? What reconnaissance was conducted? What files were dropped? What IPs were contacted?",
        "investigation_steps": [
            "Step 1: Search the full 30-minute window across all channels.",
            "Step 2: Identify every unique EventCode triggered.",
            "Step 3: Write a complete incident narrative in your case notes."
        ]
    }
]

class ShiftQueue:
    def __init__(self, queue_file: str = QUEUE_FILE):
        self.queue_file = queue_file
        self.tickets: List[Dict[str, Any]] = []
        self.load_or_initialize()

    def load_or_initialize(self, force_reset: bool = False):
        if not force_reset and os.path.exists(self.queue_file):
            try:
                with open(self.queue_file, "r", encoding="utf-8") as f:
                    self.tickets = json.load(f)
                return
            except Exception:
                pass
        
        # Load comprehensive 30-scenario training catalog
        self.tickets = [t.copy() for t in MASTER_TRAINING_SCENARIOS]
        self.save()

    def save(self):
        os.makedirs(os.path.dirname(self.queue_file), exist_ok=True)
        with open(self.queue_file, "w", encoding="utf-8") as f:
            json.dump(self.tickets, f, indent=2)

    def list_tickets(self, status_filter: Optional[str] = None, difficulty_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        res = self.tickets
        if status_filter and status_filter.lower() != "all":
            res = [t for t in res if t["status"].lower() == status_filter.lower()]
        if difficulty_filter and difficulty_filter.lower() != "all":
            res = [t for t in res if t.get("difficulty_level", "Beginner").lower() == difficulty_filter.lower()]
        return res

    def get_ticket(self, ticket_id: str) -> Optional[Dict[str, Any]]:
        for t in self.tickets:
            if t["ticket_id"].upper() == ticket_id.upper():
                return t
        return None

    def claim_ticket(self, ticket_id: str) -> Optional[Dict[str, Any]]:
        ticket = self.get_ticket(ticket_id)
        if ticket and ticket["status"] == "Open":
            ticket["status"] = "In Progress"
            ticket["claimed_at"] = time.time()
            self.save()
            return ticket
        return ticket

    def submit_investigation(self, ticket_id: str, verdict: str, action: str, notes: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
        ticket = self.get_ticket(ticket_id)
        if not ticket:
            return {"status": "error", "message": f"Ticket {ticket_id} not found"}

        now = time.time()
        ticket["closed_at"] = now
        ticket["status"] = "Escalated" if "escalat" in action.lower() else "Closed"
        ticket["analyst_verdict"] = verdict
        ticket["analyst_action"] = action
        ticket["analyst_notes"] = notes
        ticket["analyst_evidence"] = evidence
        self.save()

        # Detailed evaluation: What was right & what was wrong
        what_right = []
        what_wrong = []
        case_score = 0

        # 1. Classification Verdict (40 pts)
        expected_verdict = ticket["ground_truth_classification"]
        correct_verdict = (verdict.lower().strip() == expected_verdict.lower().strip())
        if correct_verdict:
            case_score += 40
            what_right.append(f"Classification Verdict: Correctly identified as '{verdict}'.")
        else:
            what_wrong.append(f"Classification Verdict: You selected '{verdict}', but the correct classification is '{expected_verdict}'.")

        # 2. Incident Disposition / Action (20 pts)
        rec_action = ticket.get("recommended_action", "")
        act_l = action.lower()
        gt_l = expected_verdict.lower()
        action_ok = False
        if "true positive" == gt_l and ("escalat" in act_l or "isolat" in act_l or "reset" in act_l or "block" in act_l):
            action_ok = True
        elif "benign" in gt_l and "benign" in act_l:
            action_ok = True
        elif "false positive" in gt_l and ("false" in act_l or "close" in act_l):
            action_ok = True
        elif rec_action and "benign" not in gt_l and any(w in act_l for w in rec_action.lower().split() if len(w) > 4):
            action_ok = True

        if action_ok:
            case_score += 20
            what_right.append(f"Incident Disposition: Appropriate action taken ('{action}').")
        else:
            what_wrong.append(f"Incident Disposition: '{action}' is not optimal for '{expected_verdict}'. Recommended: {rec_action or 'Match disposition to verdict'}.")

        # 3. EventCode Evidence (15 pts)
        expected_ids = [str(e) for e in (ticket.get("event_ids", []) + ticket.get("sysmon_ids", []))]
        entered_ec = (evidence.get("event_code") or "").strip()
        if not expected_ids:
            if entered_ec:
                case_score += 15
                what_right.append(f"EventCode Evidence: Recorded EventCode '{entered_ec}'.")
            else:
                what_wrong.append("EventCode Evidence: No EventCode was entered in the evidence field.")
        else:
            if any(eid in entered_ec for eid in expected_ids):
                case_score += 15
                what_right.append(f"EventCode Evidence: Correctly identified EventCode '{entered_ec}' (Expected: {', '.join(expected_ids)}).")
            else:
                what_wrong.append(f"EventCode Evidence: Expected EventCode {', '.join(expected_ids)}, but you entered '{entered_ec or 'Empty'}'.")

        # 4. Process / User / Artifact Evidence (15 pts)
        entered_art = (evidence.get("process_or_user") or "").strip()
        if len(entered_art) >= 2:
            case_score += 15
            what_right.append(f"Artifact Evidence: Documented target process/user/IP ('{entered_art}').")
        else:
            what_wrong.append(f"Artifact Evidence: Left empty. Always extract key user ('{ticket.get('user', 'N/A')}'), host ('{ticket.get('host', 'N/A')}'), or process name from Splunk.")

        # 5. Analyst Case Notes Quality (10 pts)
        clean_notes = (notes or "").strip()
        if len(clean_notes) >= 15:
            case_score += 10
            what_right.append(f"Documentation Quality: Provided clear investigation notes ({len(clean_notes)} chars).")
        else:
            what_wrong.append("Documentation Quality: Triage notes are missing or too short (< 15 chars). Always summarize what you observed in Splunk.")

        return {
            "ticket_id": ticket_id,
            "status": "recorded",
            "case_score": case_score,
            "correct_classification": correct_verdict,
            "analyst_verdict": verdict,
            "ground_truth": expected_verdict,
            "recommended_action": rec_action,
            "difficulty_level": ticket.get("difficulty_level", "Beginner"),
            "what_was_right": what_right,
            "what_was_wrong": what_wrong,
            "tutor_debrief": ticket.get("tutor_explanation", ""),
            "feedback": "Correct classification!" if correct_verdict else f"Incorrect verdict. Ground truth: {expected_verdict}"
        }
