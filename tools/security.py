import html
import re
import os
import time
import secrets
from functools import wraps
from flask import request, jsonify, session, abort, redirect, url_for
from werkzeug.utils import secure_filename
from typing import List, Dict, Any, Optional

ALLOWED_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".pdf", ".webp", ".bmp", ".tiff", ".log", ".txt"}
MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB

# 1. CSRF TOKEN GENERATION & VALIDATION
def generate_csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]

def validate_csrf():
    if request.method in ["POST", "PUT", "DELETE"]:
        # Check header or form data for CSRF token
        token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
        if not token or token != session.get("csrf_token"):
            return False
    return True

# 2. XSS SANITIZER & OUTPUT ENCODER
def sanitize_input(text: str) -> str:
    if not isinstance(text, str):
        return ""
    # Strip dangerous script tags and escape HTML entities
    cleaned = re.sub(r"(?i)<script.*?>.*?</script>", "", text)
    return html.escape(cleaned.strip())

# 3. SECURE FILE UPLOAD VALIDATOR
def validate_file_upload(file_storage) -> Dict[str, Any]:
    if not file_storage or not file_storage.filename:
        return {"valid": False, "error": "No file provided."}

    filename = secure_filename(file_storage.filename)
    ext = os.path.splitext(filename)[1].lower()

    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        return {"valid": False, "error": f"File extension '{ext}' not allowed. Whitelisted extensions: {', '.join(ALLOWED_IMAGE_EXTENSIONS)}"}

    # Check File Size Limit
    file_storage.seek(0, os.SEEK_END)
    size_bytes = file_storage.tell()
    file_storage.seek(0)

    if size_bytes > MAX_FILE_SIZE_BYTES:
        return {"valid": False, "error": f"File size exceeds 10 MB limit ({round(size_bytes/(1024*1024), 2)} MB uploaded)."}

    return {"valid": True, "filename": filename, "size_bytes": size_bytes}

# 4. RBAC ROLE PERMISSION DECORATOR
def role_required(allowed_roles: List[str]):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if "user_id" not in session:
                if request.is_json or request.path.startswith("/api/"):
                    return jsonify({"error": "AUTHENTICATION REQUIRED 🛑 Please log in."}), 401
                return redirect(url_for("login"))

            user_role = session.get("role", "user")
            if user_role not in allowed_roles:
                if request.is_json or request.path.startswith("/api/"):
                    return jsonify({"error": f"PERMISSION DENIED 🛑 Role '{user_role}' lacks required permissions: {allowed_roles}"}), 403
                return redirect(url_for("index"))

            return f(*args, **kwargs)
        return decorated_function
    return decorator

# 5. IN-MEMORY IP RATE LIMITER (SLIDING WINDOW)
RATE_LIMIT_STORE: Dict[str, List[float]] = {}

def is_rate_limited(ip: str, max_requests: int = 60, window_seconds: int = 60) -> bool:
    now = time.time()
    if ip not in RATE_LIMIT_STORE:
        RATE_LIMIT_STORE[ip] = []

    # Clean old timestamps
    RATE_LIMIT_STORE[ip] = [t for t in RATE_LIMIT_STORE[ip] if now - t < window_seconds]

    if len(RATE_LIMIT_STORE[ip]) >= max_requests:
        return True

    RATE_LIMIT_STORE[ip].append(now)
    return False
