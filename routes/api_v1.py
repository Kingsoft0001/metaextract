import math
import json
import os
import time
from functools import wraps
from flask import Blueprint, request, jsonify, session

from tools.security import sanitize_input, validate_file_upload, is_rate_limited
from detectors.log_parser import parse_log_line
from detectors.sqli_detector import check_sqli
from detectors.xss_detector import check_xss
from detectors.traversal_detector import check_traversal
from detectors.brute_force import check_brute_force

from tools.meta_engine import extract_image_meta, extract_pdf_meta, extract_web_meta
from tools.recon_engine import run_recon
from tools.crypto_engine import identify_hash, calculate_entropy
from tools.geo_engine import get_ip_geo
from tools.ai_engine import generate_ai_response
from tools.breach_engine import check_pwned_password, check_email_breach, scan_dlp_secrets
from tools.siem_engine import get_dynamic_live_threat_feed
from tools.db import (
    authenticate_user, create_user, get_all_users, get_all_scan_logs,
    log_scan_activity, update_user_password, toggle_user_active, toggle_user_role,
    soft_delete_user, export_database_backup, restore_database_backup
)

api_v1 = Blueprint("api_v1", __name__, url_prefix="/api/v1")

# --- UNIFIED REST API RESPONSE FORMATTERS ---
def api_success(data: Any, status_code: int = 200, meta: Optional[Dict[str, Any]] = None):
    response = {
        "success": True,
        "data": data
    }
    if meta:
        response["meta"] = meta
    return jsonify(response), status_code

def api_error(code: str, message: str, status_code: int = 400, details: Optional[Any] = None):
    response = {
        "success": False,
        "error": {
            "code": code,
            "message": message,
            "status_code": status_code
        }
    }
    if details:
        response["error"]["details"] = details
    return jsonify(response), status_code

# --- PAGINATION HELPER ---
def paginate_items(items: List[Any], page: int = 1, per_page: int = 10) -> Dict[str, Any]:
    page = max(1, page)
    per_page = max(1, min(100, per_page))
    total = len(items)
    total_pages = math.ceil(total / per_page) if total > 0 else 1
    start_idx = (page - 1) * per_page
    end_idx = start_idx + per_page
    paginated_slice = items[start_idx:end_idx]

    return {
        "items": paginated_slice,
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total,
            "total_pages": total_pages,
            "has_next": page < total_pages,
            "has_prev": page > 1
        }
    }

# --- REST API AUTHENTICATION & PERMISSION MIDDLEWARE ---
def api_auth_required(allowed_roles: Optional[List[str]] = None):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            # Support Bearer Token or Session Auth
            auth_header = request.headers.get("Authorization")
            user_id = session.get("user_id")
            user_role = session.get("role", "user")

            if not user_id and not auth_header:
                return api_error("UNAUTHORIZED", "Authentication required. Please provide session or Bearer token.", 401)

            if allowed_roles and user_role not in allowed_roles:
                return api_error("PERMISSION_DENIED", f"Role '{user_role}' lacks required permissions: {allowed_roles}", 403)

            return f(*args, **kwargs)
        return decorated_function
    return decorator

# --- API HEALTH & SYSTEM INFO ---
@api_v1.route("/health", methods=["GET"])
def health_check():
    return api_success({
        "status": "ONLINE",
        "api_version": "v1.0",
        "system": "CyberSentinel REST Engine",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    })

# --- AUTH REST ENDPOINTS ---
@api_v1.route("/auth/login", methods=["POST"])
def rest_login():
    data = request.get_json() or {}
    username = sanitize_input(data.get("username", ""))
    password = data.get("password", "")

    if not username or not password:
        return api_error("INVALID_INPUT", "Username and Password are required fields.", 400)

    auth_res = authenticate_user(username, password)
    if auth_res["success"]:
        user = auth_res["user"]
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["email"] = user["email"]
        session["role"] = user["role"]
        return api_success({
            "message": "Login successful",
            "token": f"bearer_{session['user_id']}_{int(time.time())}",
            "user": user
        })
    return api_error("AUTH_FAILED", auth_res.get("error", "Login failed"), 401)

@api_v1.route("/auth/logout", methods=["POST"])
def rest_logout():
    session.clear()
    return api_success({"message": "Logout successful"})

# --- REST SIEM ENDPOINTS ---
@api_v1.route("/siem/threats", methods=["GET"])
@api_auth_required()
def get_siem_threats():
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 10))
    search = sanitize_input(request.args.get("search", "").lower())
    severity = sanitize_input(request.args.get("severity", "").upper())

    all_threats = get_dynamic_live_threat_feed(count=20)

    if search:
        all_threats = [t for t in all_threats if search in t["ip"].lower() or search in t["path"].lower() or search in t["type"].lower()]
    if severity and severity != "ALL":
        all_threats = [t for t in all_threats if t["severity"] == severity]

    result = paginate_items(all_threats, page=page, per_page=per_page)
    return api_success(result["items"], meta=result["pagination"])

@api_v1.route("/siem/analyze", methods=["POST"])
@api_auth_required()
def analyze_siem_file():
    if "log_file" not in request.files:
        return api_error("MISSING_FILE", "No log_file uploaded.", 400)
    f = request.files["log_file"]
    val_res = validate_file_upload(f)
    if not val_res["valid"]:
        return api_error("INVALID_FILE", val_res["error"], 400)

    content = f.read().decode("utf-8", errors="ignore")
    lines = content.splitlines()
    threats = []

    for line in lines:
        parsed = parse_log_line(line)
        if not parsed: continue
        sqli = check_sqli(parsed)
        if sqli: threats.append({**sqli, "geo": get_ip_geo(parsed["ip"])})

    log_scan_activity(session["user_id"], session["username"], "REST API SIEM", val_res["filename"], f"Analyzed {len(lines)} logs")
    return api_success({"filename": val_res["filename"], "total_logs": len(lines), "threats_found": len(threats), "threats": threats})

# --- REST RECON ENDPOINT ---
@api_v1.route("/recon/scan", methods=["POST"])
@api_auth_required()
def rest_recon_scan():
    data = request.get_json() or {}
    target = sanitize_input(data.get("target", ""))
    if not target:
        return api_error("INVALID_INPUT", "Target IP or domain is required.", 400)

    res = run_recon(target)
    log_scan_activity(session["user_id"], session["username"], "REST API Recon", target, f"Scanned target {target}")
    return api_success(res)

# --- REST AI AGENT ENDPOINT ---
@api_v1.route("/ai/chat", methods=["POST"])
@api_auth_required()
def rest_ai_chat():
    data = request.get_json() or {}
    prompt = sanitize_input(data.get("prompt", ""))
    custom_key = data.get("api_key", "")
    if not prompt:
        return api_error("INVALID_INPUT", "Prompt is required.", 400)

    res = generate_ai_response(prompt, custom_api_key=custom_key)
    log_scan_activity(session["user_id"], session["username"], "REST API Gemini AI", prompt, res.get("response", "")[:100])
    return api_success(res)

# --- REST DATA BREACH ENDPOINTS ---
@api_v1.route("/breach/pwned_pass", methods=["POST"])
@api_auth_required()
def rest_pwned_pass():
    data = request.get_json() or {}
    password = data.get("password", "")
    if not password:
        return api_error("INVALID_INPUT", "Password string is required.", 400)

    res = check_pwned_password(password)
    log_scan_activity(session["user_id"], session["username"], "REST API Pwned Pass", "Password Check", res.get("status", ""))
    return api_success(res)

@api_v1.route("/breach/dlp", methods=["POST"])
@api_auth_required()
def rest_dlp_scan():
    data = request.get_json() or {}
    content = sanitize_input(data.get("content", ""))
    if not content:
        return api_error("INVALID_INPUT", "Content string is required.", 400)

    res = scan_dlp_secrets(content)
    log_scan_activity(session["user_id"], session["username"], "REST API DLP", content[:50], f"Found {res.get('total_secrets_found')} secrets")
    return api_success(res)

# --- REST ADMIN ENDPOINTS (RESTRICTED TO ADMIN/SUPERUSER) ---
@api_v1.route("/admin/users", methods=["GET"])
@api_auth_required(allowed_roles=["admin", "superuser"])
def get_admin_users():
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 10))
    role_filter = sanitize_input(request.args.get("role", "").lower())

    users = get_all_users()
    if role_filter:
        users = [u for u in users if u["role"] == role_filter]

    result = paginate_items(users, page=page, per_page=per_page)
    return api_success(result["items"], meta=result["pagination"])

@api_v1.route("/admin/logs", methods=["GET"])
@api_auth_required(allowed_roles=["admin", "superuser"])
def get_admin_logs():
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 15))
    search = sanitize_input(request.args.get("search", "").lower())

    logs = get_all_scan_logs(limit=1000)
    if search:
        logs = [l for l in logs if search in l["username"].lower() or search in l["tool_name"].lower() or search in (l["input_summary"] or "").lower()]

    result = paginate_items(logs, page=page, per_page=per_page)
    return api_success(result["items"], meta=result["pagination"])

@api_v1.route("/admin/user/<int:user_id>", methods=["DELETE"])
@api_auth_required(allowed_roles=["admin", "superuser"])
def rest_delete_user(user_id: int):
    if user_id == session.get("user_id"):
        return api_error("INVALID_ACTION", "Cannot delete your active admin account.", 400)
    soft_delete_user(user_id)
    log_scan_activity(session["user_id"], session["username"], "REST API Admin Action", f"Delete User #{user_id}", "User soft-deleted")
    return api_success({"message": f"User #{user_id} soft-deleted successfully"})
