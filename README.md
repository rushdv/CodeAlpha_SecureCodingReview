# CodeAlpha_SecureCodingReview

![Security Audit](https://img.shields.io/badge/Security-Code%20Review-red)
![Static Analyzer](https://img.shields.io/badge/SAST-Bandit%20Engine-blue)
![Python](https://img.shields.io/badge/Python-3.14-green)
![Framework](https://img.shields.io/badge/Framework-Flask-black)
![Test Status](https://img.shields.io/badge/Pytest-9%2F9%20Passed-brightgreen)
![Remediation](https://img.shields.io/badge/Remediation-100%25%20High%2FMed%20Fixed-success)

Security code review, automated static analysis (SAST), manual inspection, and vulnerability remediation project for a healthcare web application (CodeAlpha Cybersecurity Internship - Task 3).

---

## 📌 Project Overview

This repository demonstrates a complete, industry-standard **Secure Code Review and Remediation Pipeline** on a Python/Flask web application (CareFirst Clinic Portal). The audit assesses common security flaws aligned with the **OWASP Top 10** and **CWE (Common Weakness Enumeration)**, followed by implementing production-grade defensive controls.

### Evaluated Vulnerability Types
1. **CWE-89 / OWASP A03:** SQL Injection (Authentication Bypass & EHR Patient Records)
2. **CWE-78 / OWASP A03:** OS Command Injection (Remote Code Execution in Diagnostic Ping Utility)
3. **CWE-79 / OWASP A03:** Cross-Site Scripting (Stored in Profile Bio & Reflected in Search)
4. **CWE-22 / OWASP A01:** Path Traversal / Arbitrary File Read (Sensitive Hospital Backup Exfiltration)
5. **CWE-327 / OWASP A02:** Broken Cryptography (Unsalted MD5 Password Hashes)
6. **CWE-798 & CWE-489:** Security Misconfiguration (Hardcoded JWT/Session Keys, Debug Mode Active)
7. **CWE-352 / CWE-1004:** Broken Access Control (Missing CSRF Tokens, Insecure Cookie Attributes)

---

## 📁 Repository Architecture

```text
CodeAlpha_SecureCodingReview/
├── vulnerable_app/              # Audited legacy target exhibiting OWASP Top 10 flaws
│   ├── app.py                   # Vulnerable Flask endpoints (SQLi, RCE, Path Traversal)
│   ├── config.py                # Insecure settings (hardcoded keys, debug=True)
│   ├── database.py              # Raw string-concatenated SQL queries & MD5
│   ├── secret_hospital_backup.txt # Target file for Path Traversal PoC
│   ├── uploads/                 # Public document directory
│   └── templates/               # Unescaped templates (| safe)
├── secure_app/                  # Remediated, hardened production-grade application
│   ├── app.py                   # Sanitized inputs, subprocess list execution, CSP headers
│   ├── config.py                # Environment-based secrets, debug=False, secure cookies
│   ├── database.py              # Parameterized queries (prepared statements), Bcrypt
│   ├── uploads/                 # Controlled uploads directory
│   └── templates/               # Contextually escaped templates & CSRF protection
├── audit/                       # Automated SAST review & exploit simulation pipeline
│   ├── run_audit.py             # Bandit runner script & comparative matrix generator
│   ├── exploit_demo.py          # Standalone external exploit verification tool
│   └── reports/                 # Generated audit artifacts
│       ├── vulnerable_report.json
│       ├── secure_report.json
│       └── audit_summary.md
├── docs/                        # Formal documentation
│   ├── SECURITY_AUDIT_REPORT.md # Comprehensive security audit findings report
│   └── SECURE_CODING_GUIDELINES.md # Developer security guidelines & best practices
├── tests/
│   └── test_security.py         # Automated Pytest suite verifying exploits and fixes
├── requirements.txt             # Python project dependencies
└── README.md                    # Project documentation
```

---

## 📊 Security Audit Findings Matrix (Before vs After)

| Vulnerability Severity | Baseline (`vulnerable_app`) | Hardened (`secure_app`) | Remediation Status |
| :--- | :---: | :---: | :---: |
| 🔴 **HIGH Severity** (Critical Risks) | **3** | **0** | **100% RESOLVED** |
| 🟡 **MEDIUM Severity** (Moderate Risks) | **8** | **0** | **100% RESOLVED** |
| 🟢 **LOW Severity** (Informational) | **2** | **3** | Reviewed / Hardened |
| **TOTAL ISSUES** | **13** | **3** | **SECURED** |

---

## 🚀 Getting Started

### 1. Prerequisites
- Python 3.9+ (tested on Python 3.14)
- Git

### 2. Installation
Clone the repository and set up a virtual environment:
```bash
git clone https://github.com/your-username/CodeAlpha_SecureCodingReview.git
cd CodeAlpha_SecureCodingReview

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## 🛠️ Usage & Verification

### 1. Run Automated SAST Audit Pipeline
Execute the automated static analysis pipeline that scans both codebases using **Bandit** and prints the comparison matrix:
```bash
python audit/run_audit.py
```
This automatically updates:
- `audit/reports/vulnerable_report.json`
- `audit/reports/secure_report.json`
- `audit/reports/audit_summary.md`

### 2. Run Automated External Exploit Demonstrations
Run the external attack simulator that tests all 4 major exploit vectors (SQLi, Command Injection, Path Traversal, XSS) against the vulnerable baseline versus the remediated target:
```bash
python audit/exploit_demo.py
```
This tool demonstrates:
- **SQLi:** Extracting administrative session tokens via `' OR '1'='1` / `admin' --`.
- **Command Injection:** Executing arbitrary host system commands via the ICU telemetry ping interface.
- **Path Traversal:** Stealing confidential hospital credentials and backup keys (`secret_hospital_backup.txt`).
- **XSS:** Executing unescaped script payloads versus safe contextual HTML entity encoding.

### 3. Run Automated Security Test Suite
Run the full automated test suite verifying both exploitability and patch effectiveness:
```bash
pytest tests/test_security.py -v
```
All **9 test cases** pass with a 100% success rate.

### 4. Run Healthcare Applications Interactively

#### Run Vulnerable Application (Port 5000):
```bash
python vulnerable_app/app.py
```
Open your browser at `http://localhost:5000`:
- **Patient Directory (`/search`):** Query clinical records or inject SQL payloads.
- **Medical Records (`/records`):** View official clinical reference guides and test path traversal via URL parameter (`/download?file=../secret_hospital_backup.txt`).
- **Telemetry Gateway (`/telemetry`):** Test diagnostic ping connectivity.

#### Run Remediated Application (Port 5001):
```bash
python secure_app/app.py
```
Open your browser at `http://localhost:5001`:
- Test the same endpoints; observe that inputs are strictly validated, parameterized, and all attack attempts are blocked.

---

## 📄 Formal Documentation

Detailed security deliverables are available in the `docs/` folder:
- 📑 **[Security Audit Report](docs/SECURITY_AUDIT_REPORT.md)**: Formal audit report with CVSS scoring, CWE IDs, PoC payloads, vulnerable vs remediated code snippets, and remediation verification.
- 📘 **[Secure Coding Guidelines](docs/SECURE_CODING_GUIDELINES.md)**: Developer best practices covering input validation, output encoding, password hashing, and secure configuration.

---

## 🎥 LinkedIn Video Presentation Guide

For the internship video submission on LinkedIn:
1. **Introduction (15s):** State your name, CodeAlpha Cyber Security Internship, and Task 3: Secure Coding Review.
2. **Methodology (20s):** Explain selecting a Python Flask application and auditing it using Bandit SAST and manual code review against OWASP Top 10.
3. **Execution Demo (45s):**
   - Run `python audit/run_audit.py` to display the Bandit scan and the before-vs-after risk reduction matrix in the terminal.
   - Run `pytest tests/test_security.py -v` showing automated exploit verification and patch defense.
4. **Remediation Highlight (20s):** Highlight parameterized queries, Bcrypt password hashing, safe subprocess execution, and canonical path checks.
5. **Conclusion (10s):** Reference the GitHub repository link and tag `@CodeAlpha`.

---

## 📜 License
This project is developed for educational and academic security training purposes under CodeAlpha.
