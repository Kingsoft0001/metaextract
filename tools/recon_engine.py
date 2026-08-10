import socket
import concurrent.futures
from typing import Dict, Any, List

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    80: "HTTP",
    443: "HTTPS",
    3306: "MySQL",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy",
    27017: "MongoDB"
}

COMMON_SUBDOMAINS = [
    "www", "mail", "admin", "dev", "blog", "api", "vpn", "test", "portal", "server"
]

def scan_single_port(ip: str, port: int) -> Dict[str, Any]:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        res = sock.connect_ex((ip, port))
        sock.close()
        if res == 0:
            return {"port": port, "service": COMMON_PORTS.get(port, "Unknown"), "state": "OPEN"}
    except Exception:
        pass
    return None

def scan_ports(target: str) -> List[Dict[str, Any]]:
    try:
        ip = socket.gethostbyname(target)
    except Exception:
        return []

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(scan_single_port, ip, port) for port in COMMON_PORTS.keys()]
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                open_ports.append(res)
    return sorted(open_ports, key=lambda x: x["port"])

def discover_subdomains(domain: str) -> List[Dict[str, Any]]:
    discovered = []
    for sub in COMMON_SUBDOMAINS:
        full_sub = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(full_sub)
            discovered.append({"subdomain": full_sub, "ip": ip, "status": "ACTIVE"})
        except Exception:
            pass
    return discovered

def run_recon(target: str) -> Dict[str, Any]:
    target_clean = target.replace("http://", "").replace("https://", "").split("/")[0]
    
    try:
        target_ip = socket.gethostbyname(target_clean)
    except Exception:
        return {"error": f"Could not resolve target: {target_clean}"}

    ports = scan_ports(target_ip)
    subdomains = discover_subdomains(target_clean)

    return {
        "target": target_clean,
        "target_ip": target_ip,
        "open_ports": ports,
        "active_subdomains": subdomains
    }
