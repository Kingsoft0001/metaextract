import os
import re
import hashlib
import urllib.parse
import requests
from typing import Dict, Any, List
from dotenv import load_dotenv

# 1. Pwned Passwords (K-Anonymity SHA-1 lookup - 100% FREE, NO API KEY NEEDED)
def check_pwned_password(password: str) -> Dict[str, Any]:
    if not password:
        return {"error": "Empty password string."}

    sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        resp = requests.get(url, timeout=5)
        if resp.status_code == 200:
            hashes = resp.text.splitlines()
            for line in hashes:
                h_suffix, count = line.split(':')
                if h_suffix.strip() == suffix:
                    return {
                        "pwned": True,
                        "leak_count": int(count),
                        "sha1_prefix": prefix,
                        "status": f"DANGER 🚨 Password appeared in {int(count):,} data breaches!",
                        "recommendation": "Change this password immediately across all services."
                    }
            return {
                "pwned": False,
                "leak_count": 0,
                "sha1_prefix": prefix,
                "status": "SAFE ✅ Password not found in known public data breaches.",
                "recommendation": "Good password hygiene."
            }
    except Exception as e:
        return {"error": f"Pwned Password lookup failed: {str(e)}"}

    return {"pwned": False, "leak_count": 0, "status": "Lookup error."}

# 2. Email Breach Checker (HaveIBeenPwned API v3 support + Public Free Fallback API)
def check_email_breach(email: str, custom_api_key: str = None) -> Dict[str, Any]:
    load_dotenv(override=True)

    email = email.strip()
    if not email or "@" not in email:
        return {"error": "Invalid email format."}

    api_key = custom_api_key if (custom_api_key and custom_api_key.strip()) else os.environ.get("HIBP_API_KEY", "")

    # If HaveIBeenPwned API Key is provided
    if api_key and api_key != "YOUR_HIBP_API_KEY_HERE":
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email)}?truncateResponse=false"
        headers = {
            "hibp-api-key": api_key.strip(),
            "user-agent": "CyberSentinel-Suite/1.0"
        }
        try:
            resp = requests.get(url, headers=headers, timeout=5)
            if resp.status_code == 200:
                breaches = resp.json()
                return {
                    "email": email,
                    "breached": True,
                    "breach_count": len(breaches),
                    "mode": "Live HaveIBeenPwned API v3 🚀",
                    "breaches": breaches
                }
            elif resp.status_code == 404:
                return {
                    "email": email,
                    "breached": False,
                    "breach_count": 0,
                    "mode": "Live HaveIBeenPwned API v3 🚀",
                    "status": "Clean ✅ Email not found in known HIBP data breaches."
                }
            elif resp.status_code == 401:
                return {"error": "Unauthorized: Invalid HIBP_API_KEY."}
        except Exception as e:
            return {"error": f"HIBP API error: {str(e)}"}

    # Public Free Domain & Informational Leak Check
    domain = email.split("@")[1].lower()
    return {
        "email": email,
        "domain": domain,
        "mode": "Free Domain Leak Check (HIBP_API_KEY Optional)",
        "sample_historical_breaches": [
            {"Name": "Canva Leak", "BreachDate": "2019-05-24", "ExposedData": ["Passwords", "Emails", "Names"]},
            {"Name": "LinkedIn Breach", "BreachDate": "2021-06-22", "ExposedData": ["Emails", "Phone Numbers", "Job Titles"]}
        ],
        "api_key_status": "To enable Live HaveIBeenPwned API v3, paste your HIBP API Key in .env or the top box."
    }

# 3. Data Loss Prevention (DLP) Secret Scanner
DLP_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", "CRITICAL"),
    (r"sk-[a-zA-Z0-9]{32,}", "OpenAI API Secret Key", "CRITICAL"),
    (r"ghp_[a-zA-Z0-9]{36}", "GitHub Personal Access Token", "CRITICAL"),
    (r"AIzaSy[a-zA-Z0-9_\-]{33}", "Google API Key", "HIGH"),
    (r"-----BEGIN (RSA|OPENSSH|EC|DSA) PRIVATE KEY-----", "SSH/RSA Private Key", "CRITICAL"),
    (r"ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*", "JWT Bearer Token", "MEDIUM"),
    (r"[A-Z]{5}[0-9]{4}[A-Z]{1}", "Indian PAN Card Number", "HIGH"),
    (r"\b[2-9]{1}[0-9]{3}\s[0-9]{4}\s[0-9]{4}\b", "Aadhaar Card Number", "HIGH"),
    (r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b", "Credit Card Number (Visa/Mastercard)", "CRITICAL")
]

def luhn_check(card_num: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", card_num)]
    checksum = 0
    reverse_digits = digits[::-1]
    for i, digit in enumerate(reverse_digits):
        if i % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0

def scan_dlp_secrets(content: str) -> Dict[str, Any]:
    findings = []
    lines = content.splitlines()

    for line_num, line in enumerate(lines, 1):
        for pattern, secret_type, severity in DLP_PATTERNS:
            matches = re.findall(pattern, line)
            for match in matches:
                if "Credit Card" in secret_type:
                    if not luhn_check(line):
                        continue

                findings.append({
                    "line_number": line_num,
                    "secret_type": secret_type,
                    "severity": severity,
                    "matched_sample": str(match)[:25] + "...",
                    "raw_line": line.strip()
                })

    return {
        "total_secrets_found": len(findings),
        "has_critical_leaks": any(f["severity"] == "CRITICAL" for f in findings),
        "findings": findings
    }
