"""
Generates realistic sample web server logs containing both clean traffic and security threats.
"""
import random
import os

SAMPLE_IPS = ["192.168.1.45", "10.0.0.12", "45.33.22.119", "185.220.101.5", "198.51.100.42", "203.0.113.88"]
NORMAL_PATHS = [
    "/", "/about-us", "/products/item-492", "/static/css/style.css",
    "/static/js/app.js", "/contact", "/blog/cybersecurity-tips", "/favicon.ico"
]
MALICIOUS_LOGS = [
    # SQLi
    '185.220.101.5 - - [10/Aug/2026:00:15:32 +0530] "GET /products?id=1%27%20OR%201=1%20-- HTTP/1.1" 200 4520',
    '185.220.101.5 - - [10/Aug/2026:00:15:35 +0530] "GET /login?user=admin%27%20UNION%20SELECT%20null,username,password%20FROM%20users-- HTTP/1.1" 500 120',
    '45.33.22.119 - - [10/Aug/2026:00:16:01 +0530] "GET /api/user?id=1;DROP%20TABLE%20users HTTP/1.1" 400 310',

    # XSS
    '198.51.100.42 - - [10/Aug/2026:00:17:12 +0530] "GET /search?q=%3Cscript%3Econsole.log(%27XSS%27)%3C/script%3E HTTP/1.1" 200 1890',
    '198.51.100.42 - - [10/Aug/2026:00:17:15 +0530] "GET /profile?name=%3Cimg%20src=x%20onerror=console.log(1)%3E HTTP/1.1" 200 2040',


    # Path Traversal / LFI
    '203.0.113.88 - - [10/Aug/2026:00:18:22 +0530] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 150',
    '203.0.113.88 - - [10/Aug/2026:00:18:25 +0530] "GET /view?doc=..%2f..%2f.env HTTP/1.1" 403 150',

    # Brute force
    '185.220.101.5 - - [10/Aug/2026:00:20:01 +0530] "POST /login HTTP/1.1" 401 530',
    '185.220.101.5 - - [10/Aug/2026:00:20:02 +0530] "POST /login HTTP/1.1" 401 530',
    '185.220.101.5 - - [10/Aug/2026:00:20:03 +0530] "POST /login HTTP/1.1" 401 530',
    '185.220.101.5 - - [10/Aug/2026:00:20:04 +0530] "POST /login HTTP/1.1" 401 530',
    '185.220.101.5 - - [10/Aug/2026:00:20:05 +0530] "POST /login HTTP/1.1" 401 530',
    '185.220.101.5 - - [10/Aug/2026:00:20:06 +0530] "POST /login HTTP/1.1" 401 530',
]

def generate_sample_log_content(count: int = 50) -> str:
    lines = []
    # Add normal traffic
    for i in range(count):
        ip = random.choice(SAMPLE_IPS[:3])
        path = random.choice(NORMAL_PATHS)
        status = random.choice([200, 200, 200, 304, 404])
        size = random.randint(300, 8500)
        line = f'{ip} - - [10/Aug/2026:00:{i:02d}:10 +0530] "GET {path} HTTP/1.1" {status} {size}'
        lines.append(line)

    # Interleave malicious logs
    lines.extend(MALICIOUS_LOGS)
    random.shuffle(lines)
    return "\n".join(lines)

if __name__ == "__main__":
    content = generate_sample_log_content()
    with open("sample_access.log", "w", encoding="utf-8") as f:
        f.write(content)
    print("Generated sample_access.log successfully!")
