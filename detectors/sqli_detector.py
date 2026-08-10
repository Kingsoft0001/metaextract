import re
from typing import Dict, Any, Optional

SQLI_PATTERNS = [
    r"(?i)(\%27|\').*?(\%6f|\%4f)(\%72|\%52)", # ' or / ' OR
    r"(?i)union.*?(select|all)",              # UNION SELECT
    r"(?i)select.*?from",                     # SELECT ... FROM
    r"(?i)insert.*?into",                     # INSERT INTO
    r"(?i)drop.*?(table|database)",           # DROP TABLE
    r"(?i)information_schema",                # information_schema
    r"(?i)benchmark\(\d+,",                   # benchmark()
    r"(?i)pg_sleep\(",                        # pg_sleep()
    r"(?i)sleep\(\d+\)",                      # sleep()
    r"(?i)--",                                # -- SQL comment
    r"(?i)or\s+1\s*=\s*1",                    # OR 1=1
    r"(?i)'\s*or\s*'\w+'\s*=\s*'\w+"          # ' OR 'a'='a
]

def check_sqli(entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    target_str = urllib_unquote(entry["path"])
    for pattern in SQLI_PATTERNS:
        if re.search(pattern, target_str):
            return {
                "type": "SQL Injection (SQLi)",
                "severity": "CRITICAL",
                "ip": entry["ip"],
                "method": entry["method"],
                "path": entry["path"],
                "status": entry["status"],
                "timestamp": entry["timestamp"],
                "matched_pattern": pattern,
                "description": "SQL Injection attempt detected in request query string/path."
            }
    return None

def urllib_unquote(text: str) -> str:
    import urllib.parse
    try:
        return urllib.parse.unquote(text)
    except Exception:
        return text
