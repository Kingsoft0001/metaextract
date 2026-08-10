import re
import urllib.parse
from typing import Dict, Any, Optional

XSS_PATTERNS = [
    r"(?i)<script.*?>.*?</script>",
    r"(?i)javascript:",
    r"(?i)onerror\s*=",
    r"(?i)onload\s*=",
    r"(?i)onclick\s*=",
    r"(?i)<iframe.*?>",
    r"(?i)<img.*?src=.*?onerror",
    r"(?i)eval\(",
    r"(?i)alert\(",
    r"(?i)document\.cookie"
]

def check_xss(entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    target_str = urllib.parse.unquote(entry["path"])
    for pattern in XSS_PATTERNS:
        if re.search(pattern, target_str):
            return {
                "type": "Cross-Site Scripting (XSS)",
                "severity": "HIGH",
                "ip": entry["ip"],
                "method": entry["method"],
                "path": entry["path"],
                "status": entry["status"],
                "timestamp": entry["timestamp"],
                "matched_pattern": pattern,
                "description": "Malicious XSS script payload detected in request URI."
            }
    return None
