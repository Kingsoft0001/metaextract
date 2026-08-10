import re
from typing import List, Dict, Any

# Common Log Format (CLF) & Combined Log Format regex
LOG_REGEX = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[(.*?)\]\s+"(\S+)\s+(.*?)\s+(\S+)"\s+(\d{3})\s+(\d+|-)'
)

def parse_log_line(line: str) -> Dict[str, Any]:
    line = line.strip()
    if not line:
        return None

    match = LOG_REGEX.match(line)
    if match:
        ip, timestamp, method, path, http_version, status, bytes_sent = match.groups()
        return {
            "ip": ip,
            "timestamp": timestamp,
            "method": method,
            "path": path,
            "http_version": http_version,
            "status": int(status),
            "bytes_sent": bytes_sent,
            "raw": line
        }

    # Fallback parser for non-standard or simple lines (e.g. GET /path 200 IP)
    parts = line.split()
    if len(parts) >= 3:
        # Heuristic search for IP and Path
        ip = "127.0.0.1"
        method = "GET"
        path = line
        status = 200

        for part in parts:
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', part):
                ip = part
            elif part in ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"]:
                method = part
            elif part.isdigit() and len(part) == 3:
                status = int(part)

        return {
            "ip": ip,
            "timestamp": "N/A",
            "method": method,
            "path": path,
            "http_version": "HTTP/1.1",
            "status": status,
            "bytes_sent": "-",
            "raw": line
        }

    return None

def parse_log_content(content: str) -> List[Dict[str, Any]]:
    lines = content.splitlines()
    parsed_entries = []
    for line in lines:
        entry = parse_log_line(line)
        if entry:
            parsed_entries.append(entry)
    return parsed_entries
