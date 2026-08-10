import sqlite3
import os
import time
import json
from werkzeug.security import generate_password_hash, check_password_hash
from typing import Dict, Any, List, Optional

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "cyber_suite.db")

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA cache_size = 10000;")
    return conn


def init_db():
    conn = get_db()
    cursor = conn.cursor()

    # 1. SCHEMA MIGRATIONS
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # 2. ROLES TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS roles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    default_roles = [
        ("user", "Standard Security Analyst - Tool Access"),
        ("staff", "Staff Operator - Analytical Access"),
        ("admin", "Enterprise Administrator - User Management & Controls"),
        ("superuser", "Master System Controller - Full Database Vault Authority")
    ]
    for r_name, r_desc in default_roles:
        cursor.execute("INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)", (r_name, r_desc))

    # 3. USERS TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role_id INTEGER REFERENCES roles(id) ON DELETE RESTRICT ON UPDATE CASCADE,
            role TEXT NOT NULL DEFAULT 'user',
            is_active INTEGER DEFAULT 1,
            is_verified INTEGER DEFAULT 1,
            is_deleted INTEGER DEFAULT 0,
            deleted_at TIMESTAMP NULL,
            failed_login_attempts INTEGER DEFAULT 0,
            lockout_until REAL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # 4. SCAN LOGS TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE ON UPDATE CASCADE,
            username TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            input_summary TEXT,
            result_summary TEXT,
            is_deleted INTEGER DEFAULT 0,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # 5. SITE SETTINGS TABLE (API & CONFIG MANAGEMENT)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS site_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    default_settings = [
        ("site_name", "CYBERSPIDER // SOC SUITE"),
        ("maintenance_mode", "0"),
        ("max_upload_mb", "10"),
        ("gemini_api_key", os.environ.get("GEMINI_API_KEY", "")),
        ("hibp_api_key", os.environ.get("HIBP_API_KEY", "")),
        ("shodan_api_key", os.environ.get("SHODAN_API_KEY", "")),
        ("tool_siem_enabled", "1"),
        ("tool_ai_enabled", "1"),
        ("tool_meta_enabled", "1"),
        ("tool_recon_enabled", "1"),
        ("tool_crypto_enabled", "1"),
        ("tool_breach_enabled", "1")
    ]
    for s_key, s_val in default_settings:
        cursor.execute("INSERT OR IGNORE INTO site_settings (key, value) VALUES (?, ?)", (s_key, str(s_val)))

    # 6. CONTENT ANNOUNCEMENTS TABLE (CONTENT MANAGEMENT & PUBLISH/UNPUBLISH)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS content_announcements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            category TEXT DEFAULT 'General',
            is_published INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # 7. THREAT CATEGORIES TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS threat_categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            code TEXT UNIQUE NOT NULL,
            description TEXT
        );
    """)

    default_categories = [
        ("SQL Injection", "SQLI", "Database payload injection attacks"),
        ("Cross-Site Scripting", "XSS", "Malicious JavaScript execution attacks"),
        ("Path Traversal / LFI", "LFI", "Local File Inclusion & Directory Traversal"),
        ("Brute Force Anomaly", "BRUTE", "Authentication rate anomalies & credential stuffing"),
        ("Data Loss Prevention", "DLP", "Leaked API keys, Credit Cards, PAN, Aadhaar"),
        ("Reconnaissance", "RECON", "Port scanning & subdomain discovery")
    ]
    for c_name, c_code, c_desc in default_categories:
        cursor.execute("INSERT OR IGNORE INTO threat_categories (name, code, description) VALUES (?, ?, ?)", (c_name, c_code, c_desc))

    # 8. IN-APP USER NOTIFICATIONS TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            type TEXT DEFAULT 'info',
            is_read INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # 9. DYNAMIC NO-CODE CUSTOM SECURITY TOOLS TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS dynamic_custom_tools (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            slug TEXT UNIQUE NOT NULL,
            category TEXT DEFAULT 'SECURITY',
            icon TEXT DEFAULT 'fa-solid fa-wrench',
            description TEXT NOT NULL,
            endpoint_url TEXT DEFAULT '',
            is_active INTEGER DEFAULT 1,
            is_published INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # 10. NO-CODE CYBER SECURITY NEWS & THREAT REPORTS TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS news_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            category TEXT DEFAULT 'Cyber Threat Advisory',
            author TEXT DEFAULT 'SOC Security Team',
            summary TEXT NOT NULL,
            full_content TEXT NOT NULL,
            image_url TEXT DEFAULT '',
            is_published INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # Seed Default News Report if empty
    cursor.execute("SELECT COUNT(*) as count FROM news_reports")
    if cursor.fetchone()["count"] == 0:
        cursor.execute("""
            INSERT INTO news_reports (title, category, author, summary, full_content, is_published)
            VALUES (?, ?, ?, ?, ?, 1)
        """, (
            "CRITICAL WARNING: Zero-Day RCE Advisory Released for Edge Routers",
            "Critical Security Alert",
            "SOC Cyber Defense Unit",
            "Emergency security advisory issued for enterprise edge routers following active exploitation in the wild.",
            "The SOC Cyber Security Response Unit has issued an emergency threat advisory regarding a Zero-Day Remote Code Execution (RCE) vulnerability affecting enterprise edge router firmware. All SOC operators are advised to apply patch KB-2026-0810 immediately.",
        ))

    # Seed Default Dynamic Security Tools if empty
    cursor.execute("SELECT COUNT(*) as count FROM dynamic_custom_tools")
    if cursor.fetchone()["count"] == 0:
        cursor.executemany("""
            INSERT INTO dynamic_custom_tools (name, slug, category, icon, description, endpoint_url, is_active, is_published)
            VALUES (?, ?, ?, ?, ?, ?, 1, 1)
        """, [
            ("DNS & MX Record Lookup", "dns_lookup", "RECON", "fa-solid fa-network-wired", "Performs dynamic DNS A, AAAA, MX, and TXT record resolution.", "/api/v1/tools/execute/dns"),
            ("SSL / TLS Certificate Inspector", "ssl_inspector", "CRYPTO", "fa-solid fa-lock", "Checks SSL certificate expiry date, issuer, and cipher suite strength.", "/api/v1/tools/execute/ssl"),
            ("JWT Token Security Decoder", "jwt_decoder", "SECURITY", "fa-solid fa-key", "Decodes JSON Web Tokens (JWT) and checks for 'none' algorithm vulnerabilities.", "/api/v1/tools/execute/jwt")
        ])

    # Migration Checks & Indexes
    cursor.execute("PRAGMA table_info(users)")

    existing_cols = [col[1] for col in cursor.fetchall()]

    if "is_active" not in existing_cols: cursor.execute("ALTER TABLE users ADD COLUMN is_active INTEGER DEFAULT 1")
    if "is_verified" not in existing_cols: cursor.execute("ALTER TABLE users ADD COLUMN is_verified INTEGER DEFAULT 1")
    if "is_deleted" not in existing_cols: cursor.execute("ALTER TABLE users ADD COLUMN is_deleted INTEGER DEFAULT 0")
    if "deleted_at" not in existing_cols: cursor.execute("ALTER TABLE users ADD COLUMN deleted_at TIMESTAMP NULL")
    if "updated_at" not in existing_cols: cursor.execute("ALTER TABLE users ADD COLUMN updated_at TIMESTAMP DEFAULT NULL")

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scan_logs_user_id ON scan_logs(user_id);")

    # Seed Default Accounts (pankaj, staff, superuser)
    cursor.execute("SELECT id FROM users WHERE username = 'pankaj'")
    if not cursor.fetchone():
        pankaj_pass = generate_password_hash("pankaj123")
        cursor.execute(
            "INSERT INTO users (username, email, password_hash, role_id, role, is_active, is_verified) VALUES (?, ?, ?, 3, 'admin', 1, 1)",
            ("pankaj", "pankaj@cybersentinel.local", pankaj_pass)
        )

    cursor.execute("SELECT id FROM users WHERE username = 'superuser'")
    if not cursor.fetchone():
        super_pass = generate_password_hash("SuperUser@2026!")
        cursor.execute(
            "INSERT INTO users (username, email, password_hash, role_id, role, is_active, is_verified) VALUES (?, ?, ?, 4, 'superuser', 1, 1)",
            ("superuser", "superuser@cybersentinel.local", super_pass)
        )

    conn.commit()
    conn.close()

# --- SITE SETTINGS & API CONFIGURATION METHODS ---
def get_all_site_settings() -> Dict[str, str]:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT key, value FROM site_settings")
    rows = cursor.fetchall()
    conn.close()
    return {row["key"]: row["value"] for row in rows}

def update_site_setting(key: str, value: str) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("INSERT OR REPLACE INTO site_settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)", (key, str(value)))
    conn.commit()
    conn.close()
    return True

# --- CONTENT ANNOUNCEMENTS & PUBLISH/UNPUBLISH METHODS ---
def get_all_announcements(published_only: bool = False) -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    query = "SELECT * FROM content_announcements "
    if published_only:
        query += "WHERE is_published = 1 "
    query += "ORDER BY id DESC"
    cursor.execute(query)
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def create_announcement(title: str, content: str, category: str = "General", is_published: int = 1) -> int:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO content_announcements (title, content, category, is_published) VALUES (?, ?, ?, ?)",
        (title.strip(), content.strip(), category, is_published)
    )
    conn.commit()
    ann_id = cursor.lastrowid
    conn.close()
    return ann_id

def toggle_announcement_published(announcement_id: int, is_published: int) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE content_announcements SET is_published = ? WHERE id = ?", (is_published, announcement_id))
    conn.commit()
    conn.close()
    return True

def delete_announcement(announcement_id: int) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM content_announcements WHERE id = ?", (announcement_id,))
    conn.commit()
    conn.close()
    return True

# --- IN-APP NOTIFICATION METHODS ---
def create_in_app_notification(user_id: int, title: str, message: str, type: str = "info") -> int:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO user_notifications (user_id, title, message, type, is_read) VALUES (?, ?, ?, ?, 0)",
        (user_id, title.strip(), message.strip(), type)
    )
    conn.commit()
    nid = cursor.lastrowid
    conn.close()
    return nid

def get_user_notifications(user_id: int, unread_only: bool = False) -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    query = "SELECT * FROM user_notifications WHERE user_id = ? "
    if unread_only:
        query += "AND is_read = 0 "
    query += "ORDER BY id DESC LIMIT 50"
    cursor.execute(query, (user_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def mark_notification_as_read(notification_id: int, user_id: int) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE user_notifications SET is_read = 1 WHERE id = ? AND user_id = ?", (notification_id, user_id))
    conn.commit()
    conn.close()
    return True

# --- THREAT CATEGORIES & TAGS METHODS ---

def get_all_threat_categories() -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM threat_categories ORDER BY id ASC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# --- USER MANAGEMENT & AUTH METHODS ---
def create_user(username: str, email: str, password: str, role: str = "user") -> Dict[str, Any]:
    conn = get_db()
    cursor = conn.cursor()
    pass_hash = generate_password_hash(password)
    cursor.execute("SELECT id FROM roles WHERE name = ?", (role,))
    r_row = cursor.fetchone()
    role_id = r_row["id"] if r_row else 1
    try:
        cursor.execute(
            "INSERT INTO users (username, email, password_hash, role_id, role, is_active, is_verified) VALUES (?, ?, ?, ?, ?, 1, 1)",
            (username.strip(), email.strip(), pass_hash, role_id, role)
        )
        conn.commit()
        user_id = cursor.lastrowid
        conn.close()
        return {"success": True, "user_id": user_id}
    except sqlite3.IntegrityError:
        conn.close()
        return {"success": False, "error": "Username or Email address already registered!"}

def authenticate_user(username_or_email: str, password: str) -> Dict[str, Any]:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE (username = ? OR email = ?) AND is_deleted = 0", (username_or_email.strip(), username_or_email.strip()))
    user = cursor.fetchone()
    if not user:
        conn.close()
        return {"success": False, "error": "Invalid Username or Password!"}
    if user["is_active"] == 0:
        conn.close()
        return {"success": False, "error": "ACCOUNT DEACTIVATED 🛑 Please contact administrator."}

    current_time = time.time()
    lockout_until = user["lockout_until"] or 0
    if lockout_until > current_time:
        conn.close()
        return {"success": False, "error": f"ACCOUNT LOCKED 🚨 Locked for {int(lockout_until - current_time)} seconds."}

    if check_password_hash(user["password_hash"], password):
        cursor.execute("UPDATE users SET failed_login_attempts = 0, lockout_until = 0 WHERE id = ?", (user["id"],))
        conn.commit()
        user_data = {"id": user["id"], "username": user["username"], "email": user["email"], "role": user["role"], "is_verified": user["is_verified"]}
        conn.close()
        return {"success": True, "user": user_data}
    else:
        attempts = (user["failed_login_attempts"] or 0) + 1
        new_lockout = current_time + 300 if attempts >= 5 else 0
        cursor.execute("UPDATE users SET failed_login_attempts = ?, lockout_until = ? WHERE id = ?", (attempts, new_lockout, user["id"]))
        conn.commit()
        conn.close()
        return {"success": False, "error": f"Invalid Password! Failed attempts: {attempts}/5."}

def reset_password_by_email(email: str, new_password: str) -> Dict[str, Any]:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE email = ? AND is_deleted = 0", (email.strip(),))
    user = cursor.fetchone()
    if not user:
        conn.close()
        return {"success": False, "error": "Email address not found in database!"}
    pass_hash = generate_password_hash(new_password)
    cursor.execute("UPDATE users SET password_hash = ?, failed_login_attempts = 0, lockout_until = 0 WHERE id = ?", (pass_hash, user["id"]))
    conn.commit()
    conn.close()
    return {"success": True, "message": "Password reset successfully!"}

def update_user_password(user_id: int, new_password: str) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    pass_hash = generate_password_hash(new_password)
    cursor.execute("UPDATE users SET password_hash = ? WHERE id = ?", (pass_hash, user_id))
    conn.commit()
    conn.close()
    return True

def toggle_user_active(user_id: int, is_active: int) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET is_active = ? WHERE id = ?", (is_active, user_id))
    conn.commit()
    conn.close()
    return True

def toggle_user_role(user_id: int, new_role: str) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM roles WHERE name = ?", (new_role,))
    r_row = cursor.fetchone()
    role_id = r_row["id"] if r_row else 1
    cursor.execute("UPDATE users SET role = ?, role_id = ? WHERE id = ?", (new_role, role_id, user_id))
    conn.commit()
    conn.close()
    return True

def soft_delete_user(user_id: int) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET is_deleted = 1, deleted_at = CURRENT_TIMESTAMP WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return True

def delete_user(user_id: int) -> bool:
    return soft_delete_user(user_id)

def get_all_users(include_deleted: bool = False) -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    query = "SELECT id, username, email, role, is_active, is_verified, is_deleted, deleted_at, created_at, updated_at FROM users "
    if not include_deleted: query += "WHERE is_deleted = 0 "
    query += "ORDER BY id DESC"
    cursor.execute(query)
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def log_scan_activity(user_id: int, username: str, tool_name: str, input_summary: str, result_summary: str):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO scan_logs (user_id, username, tool_name, input_summary, result_summary) VALUES (?, ?, ?, ?, ?)", (user_id, username, tool_name, str(input_summary)[:200], str(result_summary)[:300]))
    conn.commit()
    conn.close()

def get_all_scan_logs(limit: int = 200) -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scan_logs WHERE is_deleted = 0 ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def export_database_backup() -> Dict[str, Any]:
    users = get_all_users(include_deleted=True)
    scan_logs = get_all_scan_logs(limit=2000)
    settings = get_all_site_settings()
    announcements = get_all_announcements()
    return {
        "version": "3.0",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "settings": settings,
        "users": users,
        "announcements": announcements,
        "scan_logs": scan_logs
    }

def restore_database_backup(backup_data: Dict[str, Any]) -> Dict[str, Any]:
    if "users" not in backup_data:
        return {"success": False, "error": "Invalid backup format!"}
    conn = get_db()
    cursor = conn.cursor()
    restored_users, restored_logs = 0, 0
    for u in backup_data.get("users", []):
        cursor.execute("INSERT OR REPLACE INTO users (id, username, email, password_hash, role, is_active, is_verified, is_deleted, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (u.get("id"), u.get("username"), u.get("email"), u.get("password_hash", generate_password_hash("default123")), u.get("role", "user"), u.get("is_active", 1), u.get("is_verified", 1), u.get("is_deleted", 0), u.get("created_at", time.strftime("%Y-%m-%d %H:%M:%S"))))
        restored_users += 1
    for l in backup_data.get("scan_logs", []):
        cursor.execute("INSERT OR REPLACE INTO scan_logs (id, user_id, username, tool_name, input_summary, result_summary, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)", (l.get("id"), l.get("user_id"), l.get("username"), l.get("tool_name"), l.get("input_summary"), l.get("result_summary"), l.get("timestamp")))
        restored_logs += 1
    conn.commit()
    conn.close()
    return {"success": True, "restored_users": restored_users, "restored_logs": restored_logs}

# --- DYNAMIC NO-CODE CUSTOM TOOLS ENGINE ---
def get_all_dynamic_tools(include_unpublished: bool = True) -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    if include_unpublished:
        cursor.execute("SELECT * FROM dynamic_custom_tools ORDER BY id DESC")
    else:
        cursor.execute("SELECT * FROM dynamic_custom_tools WHERE is_published = 1 AND is_active = 1 ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def create_dynamic_tool(name: str, category: str, icon: str, description: str, endpoint_url: str = "") -> Dict[str, Any]:
    slug = name.lower().replace(" ", "_").replace("-", "_")
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT INTO dynamic_custom_tools (name, slug, category, icon, description, endpoint_url)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (name, slug, category, icon or "fa-solid fa-wrench", description, endpoint_url))
        conn.commit()
        tool_id = cursor.lastrowid
        conn.close()
        return {"success": True, "tool_id": tool_id, "message": f"Tool '{name}' created successfully!"}
    except sqlite3.IntegrityError:
        conn.close()
        return {"success": False, "error": f"Tool with name '{name}' already exists!"}

def toggle_dynamic_tool_status(tool_id: int) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE dynamic_custom_tools SET is_published = CASE WHEN is_published = 1 THEN 0 ELSE 1 END WHERE id = ?", (tool_id,))
    conn.commit()
    conn.close()
    return True

def delete_dynamic_tool(tool_id: int) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM dynamic_custom_tools WHERE id = ?", (tool_id,))
    conn.commit()
    conn.close()
    return True

# --- NO-CODE NEWS & THREAT REPORTS ENGINE ---
def get_all_news_reports(include_unpublished: bool = True) -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    if include_unpublished:
        cursor.execute("SELECT * FROM news_reports ORDER BY id DESC")
    else:
        cursor.execute("SELECT * FROM news_reports WHERE is_published = 1 ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def create_news_report(title: str, category: str, author: str, summary: str, full_content: str, image_url: str = "") -> Dict[str, Any]:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO news_reports (title, category, author, summary, full_content, image_url)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (title, category or "Cyber Threat Advisory", author or "SOC Security Team", summary, full_content, image_url))
    conn.commit()
    report_id = cursor.lastrowid
    conn.close()
    return {"success": True, "report_id": report_id, "message": "News Report published successfully!"}

def toggle_news_published(report_id: int) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE news_reports SET is_published = CASE WHEN is_published = 1 THEN 0 ELSE 1 END WHERE id = ?", (report_id,))
    conn.commit()
    conn.close()
    return True

def delete_news_report(report_id: int) -> bool:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM news_reports WHERE id = ?", (report_id,))
    conn.commit()
    conn.close()
    return True


