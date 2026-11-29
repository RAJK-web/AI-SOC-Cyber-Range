import re
from typing import Dict, Any, Optional

class IntentParser:
    INTENT_PATTERNS = [
        # Emergency stop
        (r"(emergency\s*stop|stop\s*sim|abort|kill|halt)", "EMERGENCY_STOP", None),
        (r"(reset\s*stop|clear\s*stop|resume)", "RESET_STOP", None),
        
        # Reports & Shift
        (r"(handover|generate\s*report|shift\s*report|summary)", "GENERATE_HANDOVER", None),
        (r"(shift\s*status|show\s*queue|list\s*alerts|tickets)", "LIST_TICKETS", None),
        (r"(run\s*shift|start\s*shift|shift\s*mode)", "START_SHIFT", None),
        (r"(scenarios|list\s*scenarios|help)", "LIST_SCENARIOS", None),

        # Scenarios
        (r"(brute\s*force|password\s*spray|multiple\s*failed\s*login)", "SIMULATE_SCENARIO", "SCN-AUTH-02"),
        (r"(failed\s*login|authentication\s*failure|logon\s*failure)", "SIMULATE_SCENARIO", "SCN-AUTH-01"),
        (r"(encoded\s*powershell|obfuscat.*powershell|powershell\s*command)", "SIMULATE_SCENARIO", "SCN-PROC-02"),
        (r"(lolbin|certutil|process\s*execution|suspicious\s*process)", "SIMULATE_SCENARIO", "SCN-PROC-01"),
        (r"(temp\s*file|file\s*drop|file\s*creation|canary)", "SIMULATE_SCENARIO", "SCN-FILE-01"),
        (r"(network\s*connection|port\s*probe|port\s*scan|outbound)", "SIMULATE_SCENARIO", "SCN-NET-01"),
        (r"(group\s*enum|privilege|administrators\s*group)", "SIMULATE_SCENARIO", "SCN-PRIV-01"),
        (r"(multi.*stage|apt|kill\s*chain|full\s*attack)", "SIMULATE_SCENARIO", "SCN-CHAIN-01"),
    ]

    @classmethod
    def parse(cls, user_text: str) -> Dict[str, Any]:
        text = user_text.strip().lower()

        # Approval confirmation
        if text in ["approve", "approved", "yes", "confirm", "proceed", "y", "ok"]:
            return {"intent": "APPROVE_EXECUTION", "target_id": None}
        
        # Rejection
        if text in ["deny", "denied", "no", "cancel", "n"]:
            return {"intent": "DENY_EXECUTION", "target_id": None}

        for pattern, intent, target_id in cls.INTENT_PATTERNS:
            if re.search(pattern, text):
                return {"intent": intent, "target_id": target_id}

        return {"intent": "UNKNOWN", "raw_text": user_text}
