# 🛡️ LogSentinel GUI - Cyber Security SIEM & Forensic Log Dashboard

A modern, hacker-styled **Security Information and Event Management (SIEM)** Web Dashboard for real-time log forensics, intrusion detection, and threat analytics.

---

## 🌟 Key Features

* **🎨 Hacker Cyberpunk Aesthetic:** Built with neon cyan, green, and red accents, glowing glassmorphic panels, and scanline grid overlays.
* **📈 Interactive Chart Analytics (Chart.js):**
  * Attack Vector Breakdown (SQLi vs XSS vs Traversal vs Brute Force).
  * Top Attacker IPs ranking bar chart.
* **🔍 Intrusion Detection Engines:**
  * **SQL Injection (SQLi):** Detects `UNION SELECT`, `OR 1=1`, `--`, `information_schema` payloads.
  * **Cross-Site Scripting (XSS):** Identifies `<script>`, `onerror=`, `javascript:` tags.
  * **Path Traversal / LFI:** Flags `../`, `/etc/passwd`, `.env`, `.git/config` access attempts.
  * **Brute Force Detection:** Aggregates rate anomaly & 401/403 authentication failures per IP.
* **📂 Ingestion & Export:**
  * Drag-and-Drop log file upload (`.log`, `.txt`).
  * One-click "Load Demo Attack Logs" button.
  * Export threat audit reports to JSON.

---

## 🚀 Quickstart Guide

### 1. Install Dependencies
```bash
cd C:\Users\DELL\.gemini\antigravity\scratch\logsentinel_gui
pip install -r requirements.txt
```

### 2. Launch GUI Dashboard
```bash
python app.py
```

### 3. Open Browser
Open `http://127.0.0.1:5000` in your web browser!
