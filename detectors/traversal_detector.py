import re
import urllib.parse
from typing import Dict, Any, Optional

TRAVERSAL_PATTERNS = [
    r"(?i)\.\./",
    r"(?i)\.\.\\",
    r"(?i)%2e%2e%2f",
    r"(?i)%2e%2e/",
    r"(?i)\.\.%2f",
    r"(?i)/etc/passwd",
    r"(?i)/etc/shadow",
    r"(?i)c:\\boot\.ini",
    r"(?i)c:\\windows\\win\.ini",
    r"(?i)\.env",
    r"(?i)\.git/config"
]

def check_traversal(entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    target_str = urllib.parse.unquote(entry["path"])
    for pattern in TRAVERSAL_PATTERNS:
        if re.search(pattern, target_str):
            return {
                "type": "Path Traversal / LFI",
                "severity": "HIGH",
                "ip": entry["ip"],
                "method": entry["method"],
                "path": entry["path"],
                "status": entry["status"],
                "timestamp": entry["timestamp"],
                "matched_pattern": pattern,
                "description": "Path Traversal / Local File Inclusion attempt targeting sensitive files."
            }
    return None
