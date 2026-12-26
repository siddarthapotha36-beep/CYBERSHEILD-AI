# CYBERSHEILD AI — All-in-One Cybersecurity Suite

A beginner-friendly, zero-install cybersecurity web application built with **HTML5, CSS3, and Vanilla JavaScript**. Everything runs **100% locally in your Chrome browser** — no Node.js, no Python, no backend server, and no files ever leave your computer!

## Features Included
1. **Network Traffic Analyzer** (`index.html` → *Traffic Analyzer*)
   - Real-time simulated packet capture with 5 switchable attack scenarios:
     - Enterprise Live Monitor
     - DDoS SYN Flood Attack
     - DNS Tunneling Exfiltration
     - Port Scan Reconnaissance
     - SSH Brute-Force Campaign
   - Drag & drop real `.csv`, `.json`, `.ndjson`, or `.log` network files.
   - Live Throughput chart, Protocol Breakdown donut, Animated Network Topology map, Top Ports chart, filterable packet table, and clickable Packet Inspector drawer with hex dump.
2. **Malware Detection Lab** (*Malware Lab*)
   - Drop **any** file (processed safely in browser memory — never executed or uploaded!) or paste text/script snippets.
   - Computes real **SHA-256 hash**, **Shannon entropy**, magic-byte header verification, double-extension/spoof checks, PDF script tags, and YARA-style malware rules.
   - Includes safe one-click demo samples (including the harmless EICAR antivirus test signature).
3. **Phishing Detection Shield** (*Phishing Shield*)
   - Scans suspicious URLs, emails, and SMS messages.
   - Detects lookalike/typosquatting domains (e.g., `paypa1`, `g00gle`), Punycode (`xn--`), raw IPs, `@` redirect tricks, risky TLDs, urgent language, fake prizes, and credential/OTP requests.
4. **Cyber Attack Detection & AI Copilot** (*Attack Alerts*)
   - Aggregates live network intrusion alerts (SQLi, XSS, Port Scan, DDoS, SSH Brute Force, DNS Tunneling).
   - Includes a **Raw Security Log Scanner** mapped to **MITRE ATT&CK** technique IDs.
   - Interactive **AI Security Assistant** that answers questions using the live capture data.
   - Built-in **Firewall IP Quarantine** manager and **JSON / CSV Report Export**.

## How to Run in Google Chrome (Step-by-Step for Beginners)
1. Open the folder `CYBERSHEILDAI` on your computer.
2. Find the file named **`index.html`**.
3. **Right-click** `index.html` → choose **Open with** → click **Google Chrome** (or simply double-click `index.html` if Chrome is your default browser).
4. That's it! Click **Launch Live Analyzer** or use the top menu to explore all 4 security tools.

## Project Structure
```text
CYBERSHEILDAI/
├── index.html          # Main website & all security dashboards
├── styles.css          # Dark SOC theme & responsive layout
├── assets/
│   └── logo.svg        # CYBERSHEILD AI shield vector logo
├── js/
│   ├── data.js         # Network packet simulator & attack scenarios
│   ├── analyzer.js     # Client-side packet & anomaly analysis engine
│   ├── scanners.js     # Malware, Phishing & Cyber Attack detection engines
│   ├── charts.js       # High-DPI interactive HTML5 Canvas charts & topology
│   └── app.js          # UI controller, file uploads, AI chat & report export
├── .gitignore
└── README.md
```

> **Note:** For real-world production monitoring, always pair educational/client-side dashboards like this with verified OS antivirus tools, hardware firewalls, and dedicated packet capture sensors (e.g., Wireshark / Suricata).
