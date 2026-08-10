import os
import socket
import urllib.parse
from PIL import Image, ExifTags
from pypdf import PdfReader
import requests
from typing import Dict, Any

def _convert_to_degrees(value):
    """
    Converts EXIF GPS coordinate tuple (degrees, minutes, seconds) to decimal float degrees.
    """
    try:
        if isinstance(value, (tuple, list)):
            d = float(value[0])
            m = float(value[1])
            s = float(value[2])
            return d + (m / 60.0) + (s / 3600.0)
        return float(value)
    except Exception:
        return None

def extract_image_meta(file_path: str) -> Dict[str, Any]:
    if not os.path.exists(file_path):
        return {"error": "File not found"}

    meta = {
        "type": "image",
        "file_name": os.path.basename(file_path),
        "file_size": f"{os.path.getsize(file_path) / 1024:.2f} KB",
        "format": "Unknown",
        "dimensions": "Unknown",
        "mode": "Unknown",
        "latitude": None,
        "longitude": None,
        "location_summary": "No GPS Location Data Embedded",
        "google_maps_url": None,
        "edited": False,
        "software": None,
        "exif": {}
    }

    try:
        with Image.open(file_path) as img:
            meta["format"] = img.format
            meta["dimensions"] = f"{img.width}x{img.height} px"
            meta["mode"] = img.mode

            exif_raw = img._getexif() if hasattr(img, "_getexif") and img._getexif() else None
            if exif_raw:
                gps_data = {}
                for tag_id, val in exif_raw.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    if tag_name == "GPSInfo":
                        for g_id in val:
                            g_name = ExifTags.GPSTAGS.get(g_id, str(g_id))
                            gps_data[g_name] = val[g_id]
                    else:
                        if isinstance(val, bytes):
                            val = val.decode("utf-8", errors="ignore").strip("\x00")
                        meta["exif"][tag_name] = str(val)

                # Check for software footprint
                if "Software" in meta["exif"]:
                    meta["edited"] = True
                    meta["software"] = meta["exif"]["Software"]

                # Parse GPS Latitude & Longitude
                lat_raw = gps_data.get("GPSLatitude") or gps_data.get(2)
                lat_ref = gps_data.get("GPSLatitudeRef") or gps_data.get(1) or "N"
                lon_raw = gps_data.get("GPSLongitude") or gps_data.get(4)
                lon_ref = gps_data.get("GPSLongitudeRef") or gps_data.get(3) or "E"

                if lat_raw and lon_raw:
                    lat_deg = _convert_to_degrees(lat_raw)
                    lon_deg = _convert_to_degrees(lon_raw)

                    if lat_deg is not None and lon_deg is not None:
                        if str(lat_ref).upper() == "S":
                            lat_deg = -lat_deg
                        if str(lon_ref).upper() == "W":
                            lon_deg = -lon_deg

                        meta["latitude"] = round(lat_deg, 6)
                        meta["longitude"] = round(lon_deg, 6)
                        meta["location_summary"] = f"Latitude: {round(lat_deg, 6)}° {lat_ref}, Longitude: {round(lon_deg, 6)}° {lon_ref}"
                        meta["google_maps_url"] = f"https://www.google.com/maps?q={lat_deg},{lon_deg}"

    except Exception as e:
        meta["error"] = f"Failed to parse image EXIF/GPS: {str(e)}"

    return meta

def extract_pdf_meta(file_path: str) -> Dict[str, Any]:
    if not os.path.exists(file_path):
        return {"error": "File not found"}

    meta = {
        "type": "pdf",
        "file_name": os.path.basename(file_path),
        "file_size": f"{os.path.getsize(file_path) / 1024:.2f} KB",
        "doc_info": {},
        "pages": 0,
        "encrypted": False
    }

    try:
        reader = PdfReader(file_path)
        meta["pages"] = len(reader.pages)
        meta["encrypted"] = reader.is_encrypted
        if reader.metadata:
            for k, v in reader.metadata.items():
                meta["doc_info"][str(k).strip('/')] = str(v)
    except Exception as e:
        meta["error"] = str(e)
    return meta

def extract_web_meta(url: str) -> Dict[str, Any]:
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    domain = urllib.parse.urlparse(url).netloc or urllib.parse.urlparse(url).path
    meta = {
        "type": "web",
        "url": url,
        "domain": domain,
        "ip": "Unknown",
        "headers": {},
        "tech_leaks": {},
        "missing_security_headers": []
    }

    try:
        meta["ip"] = socket.gethostbyname(domain.split(':')[0])
    except Exception:
        pass

    try:
        resp = requests.get(url, headers={"User-Agent": "CyberSentinel-Scanner/1.0"}, timeout=5)
        meta["status"] = resp.status_code
        meta["headers"] = dict(resp.headers)

        for h in ["Server", "X-Powered-By", "X-AspNet-Version", "Via"]:
            if h.lower() in [k.lower() for k in resp.headers]:
                meta["tech_leaks"][h] = resp.headers.get(h)

        sec_headers = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"]
        for sh in sec_headers:
            if sh.lower() not in [k.lower() for k in resp.headers]:
                meta["missing_security_headers"].append(sh)
    except Exception as e:
        meta["error"] = str(e)
    return meta
