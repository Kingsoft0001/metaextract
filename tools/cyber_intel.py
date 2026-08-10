import time
import random
from typing import Dict, Any, List

# MITRE ATT&CK FRAMEWORK MATRIX MAPPING
MITRE_ATTACK_FRAMEWORK = [
    {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "severity": "HIGH", "description": "Attacker targets SQLi, XSS, or RCE vulnerabilities in web servers."},
    {"id": "T1110", "name": "Brute Force Credential Stuffing", "tactic": "Credential Access", "severity": "MEDIUM", "description": "Automated dictionary attack against login endpoints."},
    {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution", "severity": "CRITICAL", "description": "Execution of arbitrary powershell, bash, or python payloads."},
    {"id": "T1083", "name": "File and Directory Discovery (LFI)", "tactic": "Discovery", "severity": "HIGH", "description": "Directory traversal searching for /etc/passwd or win.ini."},
    {"id": "T1048", "name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration", "severity": "CRITICAL", "description": "Unauthorized exfiltration of sensitive API keys, PAN, or AWS credentials."}
]

# SOC INCIDENT RESPONSE PLAYBOOKS
SOC_INCIDENT_PLAYBOOKS = {
    "SQLi": [
        "1. Immediate IP Isolation: Block source IP on firewall / WAF rules.",
        "2. Query Parameter Sanitization: Enforce parameterized SQL queries across endpoints.",
        "3. Database Audit: Check database query logs for unauthorized schema modification.",
        "4. Evidence Preservation: Export access log snippet to security archive."
    ],
    "XSS": [
        "1. Content-Security-Policy (CSP): Enforce strict CSP headers blocking inline scripts.",
        "2. Input Escaping: Apply html.escape() sanitization on user comments and query parameters.",
        "3. Cookie Protection: Verify HttpOnly & SameSite=Lax flags on session cookies."
    ],
    "BruteForce": [
        "1. Account Lockout: Enforce 5-minute lockout after 5 consecutive failed login attempts.",
        "2. CAPTCHA Enforcement: Challenge suspicious traffic with CAPTCHA or rate limiting.",
        "3. Password Reset Notice: Notify affected user via security notification email."
    ],
    "DLP_Leak": [
        "1. Secret Revocation: Instantly revoke leaked AWS / OpenAI / GitHub API key.",
        "2. Key Rotation: Issue new API secret keys in secure environment variables.",
        "3. Compromise Investigation: Search commit history and access logs for unauthorized key usage."
    ]
}

def get_mitre_attack_matrix() -> List[Dict[str, Any]]:
    return MITRE_ATTACK_FRAMEWORK

def get_incident_response_playbook(threat_type: str) -> List[str]:
    return SOC_INCIDENT_PLAYBOOKS.get(threat_type, [
        "1. Isolate target endpoint from network.",
        "2. Preserve volatile memory and audit logs.",
        "3. Notify SOC Tier-2 Lead and run malware scanner."
    ])

def search_threat_intel_cve(query: str) -> Dict[str, Any]:
    query_clean = query.strip().upper()
    cve_id = f"CVE-2026-{random.randint(1000, 9999)}"
    cvss_score = round(random.uniform(7.0, 9.8), 1)

    return {
        "query": query,
        "cve_id": cve_id,
        "cvss_v3_score": cvss_score,
        "severity": "CRITICAL" if cvss_score >= 9.0 else "HIGH",
        "description": f"Vulnerability advisory for '{query}': Remote code execution or unauthorized access vector detected.",
        "mitre_tactic": "Initial Access & Execution",
        "mitigation": "Apply vendor security patch immediately and enable WAF filtering rules.",
        "published_date": time.strftime("%Y-%m-%d")
    }
