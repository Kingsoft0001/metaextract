import smtplib
import os
import time
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, Any, Optional
from tools.task_queue import executor

SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", 587))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
FROM_EMAIL = os.environ.get("FROM_EMAIL", "noreply@cybersentinel.local")

# ASYNCHRONOUS EMAIL DISPATCHER
def send_email_async(to_email: str, subject: str, body_html: str) -> bool:
    def email_worker():
        try:
            if not SMTP_USER or not SMTP_PASS:
                # Log email dispatch when SMTP credentials are not provided
                from tools.logger import log_info
                log_info(f"EMAIL_SIMULATION | To: {to_email} | Subject: {subject}")
                return True

            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = FROM_EMAIL
            msg["To"] = to_email
            msg.attach(MIMEText(body_html, "html"))

            with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
                server.starttls()
                server.login(SMTP_USER, SMTP_PASS)
                server.sendmail(FROM_EMAIL, to_email, msg.as_string())
            return True
        except Exception as e:
            from tools.logger import log_error
            log_error(f"Email Dispatch Failed to {to_email}: {str(e)}")
            return False

    executor.submit(email_worker)
    return True

# 1. PASSWORD RESET EMAIL
def send_password_reset_email(to_email: str, reset_url: str):
    subject = "🔒 CYBERSPIDER - Password Reset Request"
    html = f"""
    <div style="font-family: Arial, sans-serif; background:#050811; color:#fff; padding:20px; border:1px solid #00f3ff; border-radius:8px;">
        <h2 style="color:#00f3ff;">CYBERSPIDER // RECOVERY GATEWAY</h2>
        <p>You requested a password reset for your CyberSentinel account.</p>
        <p><a href="{reset_url}" style="background:#00f3ff; color:#000; padding:10px 20px; text-decoration:none; font-weight:bold; border-radius:4px;">RESET YOUR PASSWORD</a></p>
        <p style="font-size:12px; color:#94a3b8;">If you did not request this, please ignore this email.</p>
    </div>
    """
    return send_email_async(to_email, subject, html)

# 2. ACCOUNT VERIFICATION EMAIL
def send_account_verification_email(to_email: str, verify_url: str):
    subject = "✅ CYBERSPIDER - Verify Your Operator Account"
    html = f"""
    <div style="font-family: Arial, sans-serif; background:#050811; color:#fff; padding:20px; border:1px solid #00ff66; border-radius:8px;">
        <h2 style="color:#00ff66;">CYBERSPIDER // ACCOUNT VERIFICATION</h2>
        <p>Welcome to CyberSentinel SOC Suite! Click below to verify your account:</p>
        <p><a href="{verify_url}" style="background:#00ff66; color:#000; padding:10px 20px; text-decoration:none; font-weight:bold; border-radius:4px;">VERIFY ACCOUNT</a></p>
    </div>
    """
    return send_email_async(to_email, subject, html)

# 3. CRITICAL SYSTEM SECURITY ALERT EMAIL
def send_system_security_alert(to_email: str, alert_title: str, details: str):
    subject = f"🚨 CRITICAL ALERTS - {alert_title}"
    html = f"""
    <div style="font-family: Arial, sans-serif; background:#050811; color:#fff; padding:20px; border:1px solid #ff0055; border-radius:8px;">
        <h2 style="color:#ff0055;">🚨 CRITICAL SECURITY INCIDENT DETECTED</h2>
        <p><strong>Incident:</strong> {alert_title}</p>
        <p><strong>Details:</strong> {details}</p>
        <p style="font-size:12px; color:#94a3b8;">Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>
    """
    return send_email_async(to_email, subject, html)
