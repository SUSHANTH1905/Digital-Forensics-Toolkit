# 🛡️ Digital Forensics Toolkit (DFIR Workspace)

[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-success?style=for-the-badge&logo=github)](https://sushanth1905.github.io/Digital-Forensics-Toolkit/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Framework-009688?style=for-the-badge&logo=fastapi)](https://fastapi.tiangolo.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Enterprise%20v14-red?style=for-the-badge)](https://attack.mitre.org/)
[![Tests](https://img.shields.io/badge/Tests-44%20Passing-brightgreen?style=for-the-badge)](tests/)

An advanced **Digital Forensics and Incident Response (DFIR)** investigation platform. It automates system telemetry acquisition, correlates cross-artifact behaviors against the MITRE ATT&CK matrix, provides tamper-evident chain-of-custody tracking, and features plain-English executive triage powered by offline Machine Learning and generative AI copilots.

---

## 🌐 Live Interactive Demo
Try the full application directly in your browser without any installation:
👉 **[https://sushanth1905.github.io/Digital-Forensics-Toolkit/](https://sushanth1905.github.io/Digital-Forensics-Toolkit/)**  
*(Click **"🚀 Explore Live Demo"** on the sign-in page for instant, zero-setup access!)*

---

## 🌟 Key Features

### 1. 🔍 Comprehensive Forensic Telemetry Acquisition
* **Browser History**: Extracts and timestamps Chrome, Edge, and Chromium browsing trails, download history, and active search queries.
* **USB & Removable Storage**: Audits USB device connections, serial numbers, hardware IDs, and last-connected timestamps via the Windows Registry.
* **Windows Event Logs (`.evtx`)**: Offline parser and live collector for Security, System, and Application logs (Logon 4624, Privilege Escalation 4720/4732, Audit Cleared 1102, Service Creation 7045).
* **PowerShell Command Auditing**: Recovers PowerShell console history (`ConsoleHost_history.txt`), identifies Base64 payloads, and flags obfuscated commands.
* **Execution & Persistence**: Audits Registry Autoruns, Scheduled Tasks, Windows Prefetch (`.pf`), and LNK shortcut target forensics.
* **Carver & Threat Scanner**: Forensic file carving for deleted artifacts and directory-level YARA signature scanning.

### 2. 🧠 ATT&CK Correlation Engine & AI Triage
* **MITRE ATT&CK Mapping**: Evaluates ~25 heuristic rules across Execution, Persistence, Defense Evasion, Discovery, and Exfiltration.
* **Offline Forensic ML**: Built-in `scikit-learn` IsolationForest temporal burst detection for automated anomaly identification with zero cloud dependency.
* **Interactive AI Copilot**: Optional conversational assistant (Gemini, OpenAI, Anthropic, or local Ollama) to answer examiner queries in natural language.
* **Plain-English Executive Summaries**: Translates dense forensic telemetry and high heuristic scores into clear, human-understandable verdicts and recommended remediation steps.

### 3. 🔒 Tamper-Evident Cryptographic Chain of Custody
* **Hash-Chained Audit Ledger**: Every acquisition and examiner annotation is cryptographically linked with SHA-256 hashes (`Entry[N].hash = SHA256(Entry[N].data + Entry[N-1].hash)`).
* **One-Click Integrity Verification**: Re-hashes all evidence artifacts against recorded custody hashes to detect any post-acquisition tampering.

### 4. 📄 Professional Forensic Reporting & Exports
* **Hashed PDF Reports**: Generates formal executive forensic reports containing full case metadata, findings, and custody ledgers.
* **Data Interchange**: Timeline CSV export, STIX 2.1 Threat Intel bundles, and complete case manifest archives.

---

## 📁 Project Architecture

```text
Digital-Forensics-Toolkit/
├── webapp/
│   ├── backend/               # FastAPI REST API & Forensic Engine
│   │   ├── app.py             # Route handlers & background job orchestrator
│   │   ├── database.py        # SQLite WAL storage & hash-chain ledger
│   │   ├── intel.py           # MITRE ATT&CK rule engine & correlation
│   │   ├── security.py        # PBKDF2 hashing & JWT authorization
│   │   ├── demo_data.py       # Realistic synthetic insider-threat scenario
│   │   └── requirements.txt   # Backend dependencies
│   └── frontend/
│       └── index.html         # Modern SPA (Zero-build, cyber theme)
├── tests/                     # Automated test suites (pytest)
│   ├── verify_full_system.py  # 11-module full verification harness
│   ├── test_webapp.py         # Backend API, RBAC, and hash chain tests
│   ├── test_toolkit.py        # Standalone forensic collector tests
│   └── test_ai.py             # Copilot & triage evaluation
├── browser_history.py         # Chrome/Edge artifact collectors
├── usb_history.py             # Windows Registry USB enumerator
├── event_logs.py              # Windows EVTX log parser
├── powershell_history.py      # PowerShell history investigator
├── lnk_parser.py              # Shortcut forensics
├── file_carver.py             # File recovery carver
├── yara_scanner.py            # YARA signature scanner
├── report_generator.py        # Hashed PDF generation
├── main.py                    # Terminal CLI entry point
├── gui.py                     # Desktop GUI (Tkinter) entry point
└── index.html                 # GitHub Pages live web app deployment
```

---

## 🚀 Quick Start (Local Setup)

### 1. Prerequisites
* Python 3.10, 3.11, 3.12, 3.13, or 3.14
* Windows OS (for live collectors; demo mode works on Linux/macOS)

### 2. Clone the Repository
```bash
git clone https://github.com/SUSHANTH1905/Digital-Forensics-Toolkit.git
cd Digital-Forensics-Toolkit
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
pip install -r webapp/backend/requirements-backend.txt
```

### 4. Launch the Web Application
```bash
cd webapp/backend
python -m uvicorn app:app --host 0.0.0.0 --port 8080 --reload
```
Open **[http://localhost:8080](http://localhost:8080)** in your browser.

> **First Run**: Log in using `admin` (or click **Create account** to register a new investigator account).

---

## 🧪 Running Automated Tests

Run the full automated test suite:
```bash
python -m pytest tests/ -v -p no:zarr
```

Run the end-to-end 11-module system verification:
```bash
python tests/verify_full_system.py
```

---

## ⚙️ Environment Variables (Optional)

| Variable | Description |
|---|---|
| `DFT_DB` | Path to custom SQLite database file (default: `toolkit.db`) |
| `DFT_SECRET` | Secret key used for signing JWT analyst session tokens |
| `DFT_ADMIN_PASSWORD` | Predefined password for the initial `admin` account |
| `GEMINI_API_KEY` | Optional API key for Google Gemini generative triage |
| `OPENAI_API_KEY` | Optional API key for OpenAI GPT triage |
| `OLLAMA_HOST` | Local Ollama endpoint (e.g. `http://localhost:11434`) |

---

## 📄 License
This project is licensed under the [MIT License](LICENSE).
Developed for incident response teams, security analysts, and digital forensic examiners.
