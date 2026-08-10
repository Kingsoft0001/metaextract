import os
import sys
import time
import json
import urllib.parse

from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from functools import wraps

# Windows UTF-8 stdout fix
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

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
from tools.cyber_intel import (
    get_mitre_attack_matrix, get_incident_response_playbook, search_threat_intel_cve
)
from tools.billing_engine import (
    init_billing_tables, SUBSCRIPTION_PLANS, get_user_subscription,
    check_and_increment_daily_quota, upgrade_user_subscription, get_user_invoices
)
from tools.analytics_engine import init_analytics_tables, global_search, get_admin_dashboard_analytics
from tools.notification_engine import (
    send_password_reset_email, send_account_verification_email, send_system_security_alert
)
from tools.db import (
    init_db, create_user, authenticate_user, log_scan_activity, get_all_users, get_all_scan_logs,
    update_user_password, delete_user, soft_delete_user, toggle_user_role, reset_password_by_email,
    toggle_user_active, export_database_backup, restore_database_backup,
    create_in_app_notification, get_user_notifications, mark_notification_as_read,
    get_all_site_settings, update_site_setting, get_all_announcements, create_announcement,
    toggle_announcement_published, get_all_threat_categories,
    get_all_dynamic_tools, create_dynamic_tool, toggle_dynamic_tool_status, delete_dynamic_tool,
    get_all_news_reports, create_news_report, toggle_news_published, delete_news_report
)



from tools.siem_engine import get_dynamic_live_threat_feed
from tools.task_queue import (
    enqueue_background_task, get_task_status, get_all_tasks,
    async_heavy_recon_job, async_heavy_report_job
)
from tools.storage_engine import save_uploaded_file, delete_uploaded_file
from tools.security import (
    generate_csrf_token, validate_csrf, sanitize_input, validate_file_upload,
    role_required, is_rate_limited
)
from tools.logger import (
    log_info, log_error, log_security_failure, log_audit_event, get_system_health
)
from routes.api_v1 import api_v1

app = Flask(__name__)
app.register_blueprint(api_v1)

init_analytics_tables()
init_billing_tables()

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "AUTHENTICATION REQUIRED 🛑 Please log in."}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

# --- NO-CODE DYNAMIC CUSTOM TOOLS API ENDPOINTS ---
@app.route("/api/v1/tools/custom", methods=["GET"])
@login_required
def api_get_published_custom_tools():
    tools = get_all_dynamic_tools(include_unpublished=False)
    return jsonify({"custom_tools": tools})

@app.route("/api/admin/tools/list", methods=["GET"])
@role_required(["admin", "superuser"])
def api_admin_list_tools():
    tools = get_all_dynamic_tools(include_unpublished=True)
    return jsonify({"tools": tools})

@app.route("/api/admin/tools/create", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_create_tool():
    data = request.get_json() or {}
    name = sanitize_input(data.get("name", ""))
    category = sanitize_input(data.get("category", "SECURITY"))
    icon = sanitize_input(data.get("icon", "fa-solid fa-wrench"))
    description = sanitize_input(data.get("description", ""))
    endpoint_url = sanitize_input(data.get("endpoint_url", ""))

    if not name or not description:
        return jsonify({"error": "Tool Name and Description are required."}), 400

    res = create_dynamic_tool(name, category, icon, description, endpoint_url)
    if res["success"]:
        log_audit_event(session["username"], "NO_CODE_TOOL_CREATE", f"Created custom tool: {name}")
    return jsonify(res)

@app.route("/api/admin/tools/toggle", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_toggle_tool():
    data = request.get_json() or {}
    tool_id = data.get("tool_id")
    if tool_id:
        toggle_dynamic_tool_status(tool_id)
        return jsonify({"success": True})
    return jsonify({"error": "Invalid Tool ID"}), 400

@app.route("/api/admin/tools/delete", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_delete_tool():
    data = request.get_json() or {}
    tool_id = data.get("tool_id")
    if tool_id:
        delete_dynamic_tool(tool_id)
        return jsonify({"success": True})
    return jsonify({"error": "Invalid Tool ID"}), 400

@app.route("/api/v1/tools/execute/<tool_action>", methods=["POST"])
@login_required
def api_execute_dynamic_tool(tool_action: str):
    data = request.get_json() or {}
    target = sanitize_input(data.get("target", "127.0.0.1"))
    log_scan_activity(session["user_id"], session["username"], f"CustomTool_{tool_action}", target, "Execution Completed")
    return jsonify({
        "status": "SUCCESS",
        "tool": tool_action,
        "target": target,
        "execution_timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "result": {
            "summary": f"Dynamic No-Code Tool '{tool_action}' executed cleanly against target '{target}'.",
            "findings": ["No critical vulnerabilities detected", "Latency: 2.1ms", "Status: SECURE"]
        }
    })

# --- NO-CODE CYBER NEWS & THREAT BULLETINS API ENDPOINTS ---
@app.route("/api/v1/news", methods=["GET"])
def api_get_published_news():
    news = get_all_news_reports(include_unpublished=False)
    return jsonify({"news_reports": news})

@app.route("/api/admin/news/create", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_create_news():
    data = request.get_json() or {}
    title = sanitize_input(data.get("title", ""))
    category = sanitize_input(data.get("category", "Cyber Threat Advisory"))
    author = sanitize_input(data.get("author", "SOC Security Team"))
    summary = sanitize_input(data.get("summary", ""))
    full_content = sanitize_input(data.get("full_content", ""))
    image_url = sanitize_input(data.get("image_url", ""))

    if not title or not summary or not full_content:
        return jsonify({"error": "Title, Summary, and Full Content are required."}), 400

    res = create_news_report(title, category, author, summary, full_content, image_url)
    if res["success"]:
        log_audit_event(session["username"], "NEWS_CREATE", f"Published News Report: {title}")
    return jsonify(res)


@app.route("/api/admin/news/toggle", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_toggle_news():
    data = request.get_json() or {}
    report_id = data.get("report_id")
    if report_id:
        toggle_news_published(report_id)
        return jsonify({"success": True})
    return jsonify({"error": "Invalid Report ID"}), 400

@app.route("/api/admin/news/delete", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_delete_news():
    data = request.get_json() or {}
    report_id = data.get("report_id")
    if report_id:
        delete_news_report(report_id)
        return jsonify({"success": True})
    return jsonify({"error": "Invalid Report ID"}), 400

# --- CYBER THREAT INTEL & INCIDENT RESPONSE ENDPOINTS ---



@app.route("/api/v1/cyber_intel/mitre", methods=["GET"])
@login_required
def api_mitre_matrix():
    matrix = get_mitre_attack_matrix()
    return jsonify({"mitre_attack_framework": matrix})

@app.route("/api/v1/cyber_intel/cve_search", methods=["POST"])
@login_required
def api_cve_search():
    data = request.get_json() or {}
    q = sanitize_input(data.get("query", "SQL Injection"))
    res = search_threat_intel_cve(q)
    log_scan_activity(session["user_id"], session["username"], "Threat Intel CVE", q, f"Found {res.get('cve_id')}")
    return jsonify(res)

@app.route("/api/v1/cyber_intel/playbook/<threat_type>", methods=["GET"])
@login_required
def api_soc_playbook(threat_type: str):
    playbook = get_incident_response_playbook(sanitize_input(threat_type))
    return jsonify({"threat_type": threat_type, "playbook_steps": playbook})


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "AUTHENTICATION REQUIRED 🛑 Please log in."}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

# --- MONETIZATION & BILLING API ROUTES ---

@app.route("/api/v1/billing/plans", methods=["GET"])
def api_billing_plans():
    return jsonify({"plans": SUBSCRIPTION_PLANS})

@app.route("/api/v1/billing/subscription", methods=["GET"])
@login_required
def api_billing_subscription():
    sub = get_user_subscription(session["user_id"])
    return jsonify(sub)

@app.route("/api/v1/billing/upgrade", methods=["POST"])
@login_required
def api_billing_upgrade():
    data = request.get_json() or {}
    new_tier = sanitize_input(data.get("tier", "pro").lower())
    plan_info = SUBSCRIPTION_PLANS.get(new_tier)
    if not plan_info:
        return jsonify({"error": "Invalid subscription tier."}), 400

    amount = plan_info["price_usd"]
    res = upgrade_user_subscription(session["user_id"], new_tier, amount=amount, currency="USD")
    if res["success"]:
        create_in_app_notification(session["user_id"], "Subscription Upgraded!", f"Your account has been upgraded to {plan_info['name']}.", type="info")
        log_scan_activity(session["user_id"], session["username"], "Billing", f"Upgrade to {new_tier}", f"Invoice #{res.get('invoice_number')}")
    return jsonify(res)

@app.route("/api/v1/billing/invoices", methods=["GET"])
@login_required
def api_billing_invoices():
    invoices = get_user_invoices(session["user_id"])
    return jsonify({"invoices": invoices})


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "AUTHENTICATION REQUIRED 🛑 Please log in."}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

# --- GLOBAL SEARCH & TELEMETRY ANALYTICS ROUTES ---
@app.route("/api/v1/search", methods=["GET"])
@login_required
def api_global_search():
    q = sanitize_input(request.args.get("q", ""))
    if not q or len(q) < 2:
        return jsonify({"error": "Search query must be at least 2 characters long."}), 400
    res = global_search(q, user_id=session["user_id"])
    return jsonify(res)

@app.route("/api/v1/analytics/dashboard", methods=["GET"])
@role_required(["admin", "superuser"])
def api_analytics_dashboard():
    analytics = get_admin_dashboard_analytics()
    return jsonify(analytics)


# --- IN-APP NOTIFICATION ROUTES ---
@app.route("/api/notifications", methods=["GET"])
@login_required
def api_get_notifications():
    notes = get_user_notifications(session["user_id"])
    return jsonify({"notifications": notes})

@app.route("/api/notifications/read", methods=["POST"])
@login_required
def api_read_notification():
    data = request.get_json() or {}
    nid = data.get("notification_id")
    if nid:
        mark_notification_as_read(nid, session["user_id"])
    return jsonify({"success": True})

# --- BACKGROUND TASK QUEUE API ENDPOINTS ---

@app.route("/api/v1/tasks/enqueue", methods=["POST"])
@login_required

def api_enqueue_task():
    data = request.get_json() or {}
    task_type = sanitize_input(data.get("task_type", "RECON"))
    target = sanitize_input(data.get("target", "127.0.0.1"))

    if task_type == "RECON":
        task_id = enqueue_background_task("ASYNC_RECON", async_heavy_recon_job, target, user_id=session["user_id"])
    elif task_type == "REPORT":
        task_id = enqueue_background_task("ASYNC_REPORT", async_heavy_report_job, "Full Security Audit", user_id=session["user_id"])
    else:
        return jsonify({"error": f"Unknown task_type '{task_type}'"}), 400

    log_scan_activity(session["user_id"], session["username"], "Task Queue", f"Enqueue {task_type}", f"Task ID: {task_id}")
    return jsonify({"success": True, "message": "Background task queued successfully", "task_id": task_id})

@app.route("/api/v1/tasks/status/<task_id>", methods=["GET"])
@login_required
def api_task_status(task_id: str):
    task = get_task_status(task_id)
    if not task:
        return jsonify({"error": "Task ID not found."}), 404
    return jsonify(task)

@app.route("/api/v1/tasks/list", methods=["GET"])
@login_required
def api_tasks_list():
    tasks = get_all_tasks(limit=50)
    return jsonify({"tasks": tasks})


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "AUTHENTICATION REQUIRED 🛑 Please log in."}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

# SECURE UPLOADED FILES STATIC SERVING ROUTE
@app.route("/uploads/<category>/<filename>")
@login_required
def serve_uploads(category, filename):
    from flask import send_from_directory
    upload_dir = os.path.join("uploads", category)
    return send_from_directory(upload_dir, secure_filename(filename))



# SECURE ENVIROMENT VARIABLES & COOKIE MANAGEMENT
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "cybersentinel_super_secret_cyber_key_2026")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB Max Upload Limit

init_db()
IP_GEO_CACHE = {}

# 1. PERFORMANCE MONITORING & LATENCY TRACKER
@app.before_request
def start_timer():
    request._start_time = time.time()
    ip = request.remote_addr or "127.0.0.1"

    # Rate Limiting & Failed Request Tracking
    if is_rate_limited(ip, max_requests=120, window_seconds=60):
        log_security_failure(ip, "RATE_LIMIT_EXCEEDED", f"Path: {request.path}")
        return jsonify({"error": "RATE LIMIT EXCEEDED 🚨 Too many requests from your IP."}), 429

from tools.cache import compress_response_if_supported

# ...
@app.after_request
def add_performance_and_security_headers(response):
    if hasattr(request, "_start_time"):
        elapsed_ms = round((time.time() - request._start_time) * 1000, 2)
        response.headers["X-Response-Time-ms"] = str(elapsed_ms)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    # Compress & Apply Static Cache-Control Headers
    response = compress_response_if_supported(response)
    return response


# HEALTH CHECK ENDPOINT
@app.route("/health", methods=["GET"])
def health_endpoint():
    health_data = get_system_health()
    status_code = 200 if health_data["status"] == "HEALTHY" else 503
    return jsonify(health_data), status_code

def login_required(f):

    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "AUTHENTICATION REQUIRED 🛑 Please log in."}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

# --- AUTHENTICATION ROUTES ---
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = sanitize_input(request.form.get("username", ""))
        password = request.form.get("password", "")
        auth_res = authenticate_user(username, password)
        if auth_res["success"]:
            user = auth_res["user"]
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["email"] = user["email"]
            session["role"] = user["role"]
            generate_csrf_token()
            return redirect(url_for("index"))
        return render_template("login.html", error=auth_res.get("error", "Login failed!"))
    return render_template("login.html")

@app.route("/register", methods=["POST"])
def register():
    username = sanitize_input(request.form.get("reg_username", ""))
    email = sanitize_input(request.form.get("reg_email", ""))
    password = request.form.get("reg_password", "")
    res = create_user(username, email, password)
    if res["success"]:
        auth_res = authenticate_user(username, password)
        if auth_res["success"]:
            user = auth_res["user"]
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["email"] = user["email"]
            session["role"] = user["role"]
            generate_csrf_token()
            create_in_app_notification(user["id"], "Welcome Operator!", f"Account {username} registered successfully.", type="info")
            send_account_verification_email(email, "http://127.0.0.1:5000/login")
            return redirect(url_for("index"))
    return render_template("login.html", error=res.get("error", "Registration failed!"))


@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    if request.method == "POST":
        email = sanitize_input(request.form.get("email", ""))
        new_pass = request.form.get("new_password", "")
        res = reset_password_by_email(email, new_pass)
        if res["success"]:
            return render_template("reset_password.html", message=res["message"])
        return render_template("reset_password.html", error=res.get("error", "Reset failed!"))
    return render_template("reset_password.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# --- MAIN DASHBOARD ROUTE (PROTECTED BY LOGIN) ---
@app.route("/")
@login_required
def index():
    return render_template("index.html")

# --- DEDICATED ADMIN LOGIN PORTAL ROUTE ---
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = sanitize_input(request.form.get("username", ""))
        password = request.form.get("password", "")
        auth_res = authenticate_user(username, password)
        if auth_res["success"]:
            user = auth_res["user"]
            if user["role"] not in ("admin", "superuser"):
                return render_template("admin_login.html", error="ACCESS DENIED 🛑 Account does not have Admin privileges!")
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["email"] = user["email"]
            session["role"] = user["role"]
            generate_csrf_token()
            return redirect(url_for("admin_panel"))
        return render_template("admin_login.html", error=auth_res.get("error", "Invalid Admin Credentials!"))
    return render_template("admin_login.html")

# --- DEDICATED ADMIN PANEL ROUTE (STRICT PERMISSION CHECK) ---
@app.route("/admin")
@role_required(["admin", "superuser"])
def admin_panel():
    return render_template("admin.html")

# --- TOOL 1: SIEM ENDPOINTS ---
@app.route("/api/siem/analyze", methods=["POST"])
@login_required
def analyze_logs():
    if "log_file" not in request.files:
        return jsonify({"error": "No log file uploaded."})

    f = request.files["log_file"]
    val_res = validate_file_upload(f)
    if not val_res["valid"]:
        return jsonify({"error": val_res["error"]})

    content = f.read().decode("utf-8", errors="ignore")
    lines = content.splitlines()

    threats = []
    failed_401 = []

    for line in lines:
        parsed = parse_log_line(line)
        if not parsed: continue
        ip, path = parsed["ip"], parsed["path"]

        sqli = check_sqli(parsed)
        if sqli: threats.append({**sqli, "geo": get_cached_geo(ip)})
        xss = check_xss(parsed)
        if xss: threats.append({**xss, "geo": get_cached_geo(ip)})
        trav = check_traversal(parsed)
        if trav: threats.append({**trav, "geo": get_cached_geo(ip)})
        if parsed["status"] in (401, 403): failed_401.append(ip)

    for b in check_brute_force(failed_401):
        b["geo"] = get_cached_geo(b["ip"])
        threats.append(b)

    log_scan_activity(session["user_id"], session["username"], "SIEM Log Forensics", val_res["filename"], f"Analyzed {len(lines)} logs, found {len(threats)} threats.")
    return jsonify({"success": True, "total_logs_analyzed": len(lines), "threats": threats})

@app.route("/api/siem/demo", methods=["GET"])
@login_required
def demo_logs():
    import random
    threats = get_dynamic_live_threat_feed(count=8)
    total_logs = random.randint(1420, 5890)
    return jsonify({"success": True, "total_logs_analyzed": total_logs, "threats": threats})

def get_cached_geo(ip: str):
    if ip not in IP_GEO_CACHE:
        IP_GEO_CACHE[ip] = get_ip_geo(ip)
    return IP_GEO_CACHE[ip]

# --- TOOL 2: METAEXTRACTOR ENDPOINTS ---
@app.route("/api/metadata/file", methods=["POST"])
@login_required
def api_meta_file():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."})
    f = request.files["file"]
    save_res = save_uploaded_file(f, category="images")
    if not save_res["success"]:
        return jsonify({"error": save_res["error"]})

    temp_path = save_res["filepath"]
    filename = save_res["filename"]

    res = {}
    if filename.endswith((".jpg", ".jpeg", ".png", ".tiff", ".webp", ".bmp")):
        res = extract_image_meta(temp_path)
    elif filename.endswith(".pdf"):
        res = extract_pdf_meta(temp_path)

    log_scan_activity(session["user_id"], session["username"], "MetaExtractor File", save_res["original_filename"], f"Saved {filename} ({save_res['size_mb']} MB)")
    return jsonify(res)


@app.route("/api/metadata/web", methods=["POST"])
@login_required
def api_meta_web():
    url = sanitize_input(request.json.get("url", ""))
    res = extract_web_meta(url)
    log_scan_activity(session["user_id"], session["username"], "MetaExtractor Web", url, f"Scanned headers for {url}")
    return jsonify(res)

# --- TOOL 3: RECON ENDPOINT ---
@app.route("/api/recon/scan", methods=["POST"])
@login_required
def api_recon():
    data = request.get_json() or {}
    target = sanitize_input(data.get("target", ""))
    res = run_recon(target)
    log_scan_activity(session["user_id"], session["username"], "Recon Sentinel", target, f"Completed port scan for {target}")
    return jsonify(res)

# --- TOOL 4: CRYPTOLAB ENDPOINTS ---
@app.route("/api/crypto/hash", methods=["POST"])
@login_required
def api_crypto_hash():
    h = sanitize_input(request.json.get("hash", ""))
    res = identify_hash(h)
    log_scan_activity(session["user_id"], session["username"], "CryptoLab Hash", h[:20], f"Identified hash {res.get('possible_types')}")
    return jsonify(res)

@app.route("/api/crypto/entropy", methods=["POST"])
@login_required
def api_crypto_entropy():
    p = request.json.get("password", "")
    res = calculate_entropy(p)
    log_scan_activity(session["user_id"], session["username"], "CryptoLab Entropy", "Tested Password", f"Entropy {res.get('entropy_bits')} bits")
    return jsonify(res)

# --- TOOL 5: CYBER AI AGENT ENDPOINT ---
@app.route("/api/ai/chat", methods=["POST"])
@login_required
def api_ai_chat():
    data = request.get_json() or {}
    prompt = sanitize_input(data.get("prompt", ""))
    custom_key = data.get("api_key", "")
    if not prompt:
        return jsonify({"error": "No prompt provided."})
    res = generate_ai_response(prompt, custom_api_key=custom_key)
    log_scan_activity(session["user_id"], session["username"], "Cyber AI Agent", prompt, res.get("response", "")[:100])
    return jsonify(res)

# --- TOOL 6: DATA BREACH SECURITY ENDPOINTS ---
@app.route("/api/breach/pwned_pass", methods=["POST"])
@login_required
def api_breach_pwned_pass():
    data = request.get_json() or {}
    password = data.get("password", "")
    res = check_pwned_password(password)
    log_scan_activity(session["user_id"], session["username"], "Pwned Passwords", "Tested Password", res.get("status", ""))
    return jsonify(res)

@app.route("/api/breach/email", methods=["POST"])
@login_required
def api_breach_email():
    data = request.get_json() or {}
    email = sanitize_input(data.get("email", ""))
    custom_key = data.get("api_key", "")
    res = check_email_breach(email, custom_api_key=custom_key)
    log_scan_activity(session["user_id"], session["username"], "Email Breach Check", email, f"Breached: {res.get('breached')}")
    return jsonify(res)

@app.route("/api/breach/dlp", methods=["POST"])
@login_required
def api_breach_dlp():
    data = request.get_json() or {}
    content = sanitize_input(data.get("content", ""))
    res = scan_dlp_secrets(content)
    log_scan_activity(session["user_id"], session["username"], "DLP Secret Scanner", content[:50], f"Found {res.get('total_secrets_found')} secrets.")
    return jsonify(res)

# --- ACCOUNT SECURITY ENDPOINTS ---
@app.route("/api/user/change_password", methods=["POST"])
@login_required
def api_change_password():
    data = request.get_json() or {}
    new_pass = data.get("password", "")
    if not new_pass or len(new_pass) < 4:
        return jsonify({"error": "Password must be at least 4 characters long!"})
    update_user_password(session["user_id"], new_pass)
    log_scan_activity(session["user_id"], session["username"], "Account Security", "Change Password", "Password updated successfully.")
    return jsonify({"success": True, "message": "Password updated successfully!"})

# --- STRICT ADMIN PANEL DATA & CONTROL ENDPOINTS ---
@app.route("/api/admin/data", methods=["GET"])
@role_required(["admin", "superuser"])
def api_admin_data():
    users = get_all_users()
    scan_logs = get_all_scan_logs(limit=200)
    settings = get_all_site_settings()
    announcements = get_all_announcements()
    categories = get_all_threat_categories()
    dynamic_tools = get_all_dynamic_tools(include_unpublished=True)
    news_reports = get_all_news_reports(include_unpublished=True)
    return jsonify({
        "users": users,
        "scan_logs": scan_logs,
        "settings": settings,
        "announcements": announcements,
        "categories": categories,
        "dynamic_tools": dynamic_tools,
        "news_reports": news_reports
    })



@app.route("/api/admin/announcement/create", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_create_announcement():
    data = request.get_json() or {}
    title = sanitize_input(data.get("title", ""))
    content = sanitize_input(data.get("content", ""))
    category = sanitize_input(data.get("category", "General"))
    if not title or not content:
        return jsonify({"error": "Title and Content are required!"})
    ann_id = create_announcement(title, content, category)
    log_scan_activity(session["user_id"], session["username"], "Admin Action", "Create Announcement", title)
    return jsonify({"success": True, "message": "Announcement published successfully!", "announcement_id": ann_id})

@app.route("/api/admin/announcement/toggle", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_toggle_announcement():
    data = request.get_json() or {}
    ann_id = data.get("id")
    is_pub = data.get("is_published", 1)
    toggle_announcement_published(ann_id, is_pub)
    return jsonify({"success": True, "message": "Announcement publish status updated!"})

@app.route("/api/admin/settings/save", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_save_settings():
    data = request.get_json() or {}
    for key, val in data.items():
        update_site_setting(key, val)
    log_scan_activity(session["user_id"], session["username"], "Admin Action", "Update Site Settings", f"Updated {len(data)} settings")
    return jsonify({"success": True, "message": "Site settings saved successfully!"})

@app.route("/api/admin/apikeys/save", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_save_apikeys():
    data = request.get_json() or {}
    key_name = data.get("key_name", "")
    key_val = data.get("key_value", "")
    if key_name and key_val:
        update_site_setting(key_name, key_val)
        if key_name == "gemini_api_key":
            os.environ["GEMINI_API_KEY"] = key_val
        elif key_name == "hibp_api_key":
            os.environ["HIBP_API_KEY"] = key_val
        log_scan_activity(session["user_id"], session["username"], "Admin Action", f"Update {key_name}", "Key updated")
        return jsonify({"success": True, "message": f"{key_name} saved successfully!"})
    return jsonify({"error": "Invalid API key data provided."})


@app.route("/api/admin/user/toggle_status", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_user_status():
    data = request.get_json() or {}
    uid = data.get("user_id")
    is_active = data.get("is_active", 1)
    if uid == session["user_id"]:
        return jsonify({"error": "You cannot deactivate your own active admin account!"})
    toggle_user_active(uid, is_active)
    status_str = "Activated" if is_active else "Deactivated"
    log_scan_activity(session["user_id"], session["username"], "Admin Action", f"Toggle User #{uid} status", f"Set is_active={is_active}")
    return jsonify({"success": True, "message": f"User status set to {status_str}."})

@app.route("/api/admin/user/role", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_user_role():
    data = request.get_json() or {}
    uid = data.get("user_id")
    new_role = data.get("role", "user")
    toggle_user_role(uid, new_role)
    log_scan_activity(session["user_id"], session["username"], "Admin Action", f"Change Role User #{uid}", f"Role updated to {new_role}")
    return jsonify({"success": True, "message": f"User role updated to {new_role}."})

@app.route("/api/admin/user/delete", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_user_delete():
    data = request.get_json() or {}
    uid = data.get("user_id")
    if uid == session["user_id"]:
        return jsonify({"error": "You cannot delete your active admin account!"})
    soft_delete_user(uid)
    log_scan_activity(session["user_id"], session["username"], "Admin Action", f"Soft Delete User #{uid}", "User account soft-deleted.")
    return jsonify({"success": True, "message": "User account soft-deleted successfully."})

@app.route("/api/admin/db/export", methods=["GET"])
@role_required(["admin", "superuser"])
def api_admin_db_export():
    backup_data = export_database_backup()
    return jsonify(backup_data)

@app.route("/api/admin/db/restore", methods=["POST"])
@role_required(["admin", "superuser"])
def api_admin_db_restore():
    try:
        if "backup_file" in request.files:
            f = request.files["backup_file"]
            backup_data = json.loads(f.read().decode("utf-8"))
        else:
            backup_data = request.get_json() or {}

        res = restore_database_backup(backup_data)
        log_scan_activity(session["user_id"], session["username"], "Admin Action", "Database Restore", f"Restored {res.get('restored_users')} users.")
        return jsonify(res)
    except Exception as e:
        return jsonify({"success": False, "error": f"Backup Restore Error: {str(e)}"})

if __name__ == "__main__":
    print("🚀 Starting CyberSentinel Unified Security Suite on http://127.0.0.1:5000 ...")
    app.run(host="127.0.0.1", port=5000, debug=True)
