from typing import List, Dict, Any
from collections import defaultdict

FAILED_STATUS_CODES = {401, 403}
FAILED_LOGIN_PATHS = {"/login", "/api/login", "/admin/login", "/wp-login.php", "/user/login"}

def check_brute_force(parsed_entries: List[Dict[str, Any]], threshold: int = 4) -> List[Dict[str, Any]]:
    ip_failed_counts = defaultdict(list)

    for entry in parsed_entries:
        path_lower = entry["path"].lower()
        is_login = any(lp in path_lower for lp in FAILED_LOGIN_PATHS)
        if entry["status"] in FAILED_STATUS_CODES or is_login:
            ip_failed_counts[entry["ip"]].append(entry)

    threats = []
    for ip, failures in ip_failed_counts.items():
        if len(failures) >= threshold:
            sample_entry = failures[0]
            threats.append({
                "type": "Brute Force Attack",
                "severity": "CRITICAL" if len(failures) > 10 else "MEDIUM",
                "ip": ip,
                "method": sample_entry["method"],
                "path": sample_entry["path"],
                "status": f"{len(failures)} failed attempts",
                "timestamp": sample_entry["timestamp"],
                "matched_pattern": f"Threshold Exceeded ({len(failures)} failed requests)",
                "description": f"High rate of failed authentication attempts ({len(failures)} requests) from IP address."
            })
    return threats
