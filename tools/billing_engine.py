import time
import uuid
import os
from typing import Dict, Any, List, Optional
from tools.db import get_db

SUBSCRIPTION_PLANS = {
    "free": {
        "name": "Free Analyst Tier",
        "daily_scan_limit": 10,
        "max_upload_mb": 2,
        "ai_access": True,
        "price_usd": 0,
        "price_inr": 0,
        "features": ["10 Security Scans / Day", "Basic Log Forensics", "Standard Gemini AI Chat", "Community Support"]
    },
    "pro": {
        "name": "Pro SOC Operator Tier",
        "daily_scan_limit": 100,
        "max_upload_mb": 10,
        "ai_access": True,
        "price_usd": 29,
        "price_inr": 1999,
        "features": ["100 Security Scans / Day", "Deep IP Recon & Subdomain Discovery", "K-Anonymity Breach Engine", "DLP Secret Regex Scanner", "Priority AI Responses"]
    },
    "enterprise": {
        "name": "Enterprise Cyber Master Tier",
        "daily_scan_limit": 999999,
        "max_upload_mb": 50,
        "ai_access": True,
        "price_usd": 99,
        "price_inr": 6999,
        "features": ["UNLIMITED Security Scans", "Dedicated Admin Database Exports", "Full REST API Access & Bearer Tokens", "Dedicated Priority Support", "Custom DLP Secret Rules"]
    }
}

def init_billing_tables():
    conn = get_db()
    cursor = conn.cursor()

    # 1. SUBSCRIPTIONS TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_subscriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            tier TEXT DEFAULT 'free',
            status TEXT DEFAULT 'active',
            current_period_end TIMESTAMP NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # 2. DAILY USAGE QUOTAS TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_daily_quotas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            date TEXT NOT NULL,
            scan_count INTEGER DEFAULT 0,
            UNIQUE(user_id, date)
        );
    """)

    # 3. INVOICES TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS invoices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            invoice_number TEXT UNIQUE NOT NULL,
            amount REAL NOT NULL,
            currency TEXT DEFAULT 'USD',
            status TEXT DEFAULT 'PAID',
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    conn.commit()
    conn.close()

def get_user_subscription(user_id: int) -> Dict[str, Any]:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM user_subscriptions WHERE user_id = ?", (user_id,))
    row = cursor.fetchone()

    if not row:
        cursor.execute("INSERT OR IGNORE INTO user_subscriptions (user_id, tier, status) VALUES (?, 'free', 'active')", (user_id,))
        conn.commit()
        tier = "free"
        status = "active"
        period_end = None
    else:
        tier = row["tier"]
        status = row["status"]
        period_end = row["current_period_end"]

    conn.close()
    plan_info = SUBSCRIPTION_PLANS.get(tier, SUBSCRIPTION_PLANS["free"])

    return {
        "user_id": user_id,
        "tier": tier,
        "status": status,
        "current_period_end": period_end,
        "plan_details": plan_info
    }

def check_and_increment_daily_quota(user_id: int) -> Dict[str, Any]:
    sub = get_user_subscription(user_id)
    plan_details = sub["plan_details"]
    daily_limit = plan_details["daily_scan_limit"]

    today_str = time.strftime("%Y-%m-%d")
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT scan_count FROM user_daily_quotas WHERE user_id = ? AND date = ?", (user_id, today_str))
    row = cursor.fetchone()
    current_count = row["scan_count"] if row else 0

    if current_count >= daily_limit:
        conn.close()
        return {
            "allowed": False,
            "current_usage": current_count,
            "daily_limit": daily_limit,
            "error": f"DAILY USAGE LIMIT REACHED ({current_count}/{daily_limit} scans). Please upgrade to Pro or Enterprise tier."
        }

    # Increment Quota
    cursor.execute("""
        INSERT INTO user_daily_quotas (user_id, date, scan_count)
        VALUES (?, ?, 1)
        ON CONFLICT(user_id, date) DO UPDATE SET scan_count = scan_count + 1
    """, (user_id, today_str))
    conn.commit()
    conn.close()

    return {
        "allowed": True,
        "current_usage": current_count + 1,
        "daily_limit": daily_limit
    }

def upgrade_user_subscription(user_id: int, new_tier: str, amount: float = 0.0, currency: str = "USD") -> Dict[str, Any]:
    if new_tier not in SUBSCRIPTION_PLANS:
        return {"success": False, "error": f"Invalid subscription tier '{new_tier}'"}

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT OR REPLACE INTO user_subscriptions (user_id, tier, status, current_period_end)
        VALUES (?, ?, 'active', CURRENT_TIMESTAMP)
    """, (user_id, new_tier))

    # Generate Invoice
    inv_num = f"INV-{time.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    plan_name = SUBSCRIPTION_PLANS[new_tier]["name"]
    cursor.execute("""
        INSERT INTO invoices (user_id, invoice_number, amount, currency, status, description)
        VALUES (?, ?, ?, ?, 'PAID', ?)
    """, (user_id, inv_num, amount, currency, f"Subscription Upgrade to {plan_name}"))

    conn.commit()
    conn.close()

    return {
        "success": True,
        "message": f"Successfully upgraded account to {plan_name}!",
        "invoice_number": inv_num,
        "tier": new_tier
    }

def get_user_invoices(user_id: int) -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM invoices WHERE user_id = ? ORDER BY id DESC", (user_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]
