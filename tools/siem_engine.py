import random
import time
from typing import Dict, Any, List
from tools.geo_engine import get_ip_geo
from detectors.sqli_detector import check_sqli
from detectors.xss_detector import check_xss
from detectors.traversal_detector import check_traversal

SAMPLE_ATTACKER_IPS = [
    "185.220.101.5",   # Germany Tor Exit
    "198.51.100.42",   # US Proxy
    "203.0.113.88",    # APNIC Test
    "103.21.244.0",    # Cloudflare Range
    "45.33.32.156",    # Linode US
    "185.191.171.1",   # Russia Server
    "114.114.114.114"  # China Server
]

SAMPLE_ATTACK_PAYLOADS = [
    ("SQLi", "GET", "/login?user=admin' UNION SELECT null,username,password FROM users--", 200, "CRITICAL"),
    ("SQLi", "GET", "/api/products?cat=1 OR 1=1--", 200, "CRITICAL"),
    ("XSS", "GET", "/search?q=<script>console.log('XSS_PAYLOAD')</script>", 200, "HIGH"),
    ("XSS", "POST", "/feedback?comment=<iframe src='about:blank'>", 200, "HIGH"),
    ("LFI", "GET", "/download?file=../../../../etc/passwd", 200, "HIGH"),
    ("LFI", "GET", "/view?doc=../../../../windows/win.ini", 200, "HIGH"),
    ("BRUTE", "POST", "/api/v1/auth/login", 401, "MEDIUM")
]


def generate_dynamic_threat_event() -> Dict[str, Any]:
    ip = random.choice(SAMPLE_ATTACKER_IPS)
    attack_type, method, path, status, severity = random.choice(SAMPLE_ATTACK_PAYLOADS)
    geo = get_ip_geo(ip)

    return {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "ip": ip,
        "type": attack_type,
        "method": method,
        "path": path,
        "status": status,
        "severity": severity,
        "geo": geo,
        "description": f"Dynamic {attack_type} threat intercepted from {geo.get('country', 'Unknown')}"
    }

def get_dynamic_live_threat_feed(count: int = 10) -> List[Dict[str, Any]]:
    return [generate_dynamic_threat_event() for _ in range(count)]
