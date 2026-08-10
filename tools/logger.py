import logging
import os
import time
import psutil
import sqlite3
from typing import Dict, Any

LOGS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
os.makedirs(LOGS_DIR, exist_ok=True)

START_TIME = time.time()

# 1. SETUP LOGGING FORMATTERS & HANDLERS
log_formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [%(name)s]: %(message)s", "%Y-%m-%d %H:%M:%S")

def setup_logger(name: str, filename: str, level=logging.INFO) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(level)

    if not logger.handlers:
        file_handler = logging.FileHandler(os.path.join(LOGS_DIR, filename), encoding="utf-8")
        file_handler.setFormatter(log_formatter)
        logger.addHandler(file_handler)

        # Console Handler
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(log_formatter)
        logger.addHandler(console_handler)

    return logger

app_logger = setup_logger("APP", "app.log")
error_logger = setup_logger("ERROR", "error.log", level=logging.ERROR)
audit_logger = setup_logger("AUDIT", "audit.log")
security_logger = setup_logger("SECURITY_FAILURE", "security_failures.log", level=logging.WARNING)

# 2. LOGGING HELPER FUNCTIONS
def log_info(msg: str):
    app_logger.info(msg)

def log_error(msg: str, exc_info=True):
    error_logger.error(msg, exc_info=exc_info)

def log_security_failure(ip: str, reason: str, details: str = ""):
    msg = f"SECURITY_FAILURE | IP: {ip} | Reason: {reason} | Details: {details}"
    security_logger.warning(msg)

def log_audit_event(username: str, action: str, details: str):
    msg = f"AUDIT_EVENT | User: {username} | Action: {action} | Details: {details}"
    audit_logger.info(msg)

# 3. DATABASE & SYSTEM HEALTH MONITOR
def get_system_health() -> Dict[str, Any]:
    process = psutil.Process(os.getpid())
    memory_info = process.memory_info()
    memory_mb = round(memory_info.rss / (1024 * 1024), 2)
    uptime_secs = int(time.time() - START_TIME)

    db_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "cyber_suite.db")
    db_status = "OFFLINE"
    db_size_kb = 0
    db_integrity = "UNKNOWN"

    if os.path.exists(db_path):
        db_size_kb = round(os.path.getsize(db_path) / 1024, 2)
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute("PRAGMA quick_check;")
            res = cursor.fetchone()
            db_integrity = res[0] if res else "OK"
            conn.close()
            db_status = "ONLINE" if db_integrity == "ok" else "DEGRADED"
        except Exception as e:
            db_status = f"ERROR: {str(e)}"

    return {
        "status": "HEALTHY" if db_status == "ONLINE" else "DEGRADED",
        "uptime_seconds": uptime_secs,
        "memory_usage_mb": memory_mb,
        "database": {
            "status": db_status,
            "file": "cyber_suite.db",
            "size_kb": f"{db_size_kb} KB",
            "integrity_check": db_integrity
        },
        "log_files": {
            "app_log": os.path.exists(os.path.join(LOGS_DIR, "app.log")),
            "error_log": os.path.exists(os.path.join(LOGS_DIR, "error.log")),
            "security_failures_log": os.path.exists(os.path.join(LOGS_DIR, "security_failures.log"))
        },
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    }
