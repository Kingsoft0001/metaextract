import requests
from typing import Dict, Any
from tools.cache import geo_cache

def get_ip_geo(ip: str) -> Dict[str, Any]:
    """
    Fetches real geographic location data (Country, City, ISP) for an IP address with TTL LRU Caching.
    """
    if not ip or ip in ["127.0.0.1", "localhost"]:
        return {"country": "Local System", "city": "Loopback", "isp": "Internal"}

    if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.16."):
        return {"country": "Private LAN", "city": "Internal Network", "isp": "Local Subnet"}

    # Check In-Memory TTL Cache
    cached = geo_cache.get(ip)
    if cached:
        return cached

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,lat,lon"
        resp = requests.get(url, timeout=3)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                geo_res = {
                    "country": data.get("country", "Unknown"),
                    "city": data.get("city", "Unknown"),
                    "isp": data.get("isp", "Unknown"),
                    "lat": data.get("lat"),
                    "lon": data.get("lon")
                }
                geo_cache.set(ip, geo_res)
                return geo_res
    except Exception:
        pass

    fallback = {"country": "Unknown IP", "city": "Unknown", "isp": "Unknown"}
    geo_cache.set(ip, fallback)
    return fallback

