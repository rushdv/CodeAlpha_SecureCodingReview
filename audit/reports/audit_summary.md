# CodeAlpha Secure Coding Review - SAST Comparative Summary Report

**Audit Date:** 2026-11-29 03:57:05  
**Audited Target:** CareFirst Clinic Management System (Python / Flask)  
**Static Analysis Engine:** Bandit (Python AST Static Security Analyzer)  

---

## 1. Executive Summary

| Severity Level | Vulnerable Target (Baseline) | Hardened Target (Remediated) | Risk Reduction (%) |
| :--- | :---: | :---: | :---: |
| 🔴 **HIGH** | 3 | 0 | 100.0% |
| 🟡 **MEDIUM** | 8 | 0 | 100.0% |
| 🟢 **LOW** | 2 | 3 | N/A |
| **TOTAL** | **13** | **3** | **76.9%** |

---

## 2. Identified Vulnerabilities in Baseline (`vulnerable_app/`)

The automated SAST scan detected **13 total issues** in the baseline application:

### 1. [LOW] blacklist (CWE-78)
- **File:** `vulnerable_app/app.py` (Line 13)
- **Confidence:** HIGH
- **Description:** Consider possible security implications associated with the subprocess module.

### 2. [HIGH] start_process_with_a_shell (CWE-78)
- **File:** `vulnerable_app/app.py` (Line 110)
- **Confidence:** HIGH
- **Description:** Starting a process with a shell, possible injection detected, security issue.

### 3. [HIGH] flask_debug_true (CWE-94)
- **File:** `vulnerable_app/app.py` (Line 137)
- **Confidence:** MEDIUM
- **Description:** A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code.

### 4. [MEDIUM] hardcoded_bind_all_interfaces (CWE-605)
- **File:** `vulnerable_app/app.py` (Line 137)
- **Confidence:** MEDIUM
- **Description:** Possible binding to all interfaces.

### 5. [LOW] hardcoded_password_string (CWE-259)
- **File:** `vulnerable_app/config.py` (Line 10)
- **Confidence:** MEDIUM
- **Description:** Possible hardcoded password: 'hardcoded_super_secret_jwt_and_session_token_key_12345'

### 6. [HIGH] hashlib (CWE-327)
- **File:** `vulnerable_app/database.py` (Line 24)
- **Confidence:** HIGH
- **Description:** Use of weak MD5 hash for security. Consider usedforsecurity=False

### 7. [MEDIUM] hardcoded_sql_expressions (CWE-89)
- **File:** `vulnerable_app/database.py` (Line 59)
- **Confidence:** MEDIUM
- **Description:** Possible SQL injection vector through string-based query construction.

### 8. [MEDIUM] hardcoded_sql_expressions (CWE-89)
- **File:** `vulnerable_app/database.py` (Line 60)
- **Confidence:** MEDIUM
- **Description:** Possible SQL injection vector through string-based query construction.

### 9. [MEDIUM] hardcoded_sql_expressions (CWE-89)
- **File:** `vulnerable_app/database.py` (Line 61)
- **Confidence:** MEDIUM
- **Description:** Possible SQL injection vector through string-based query construction.

### 10. [MEDIUM] hardcoded_sql_expressions (CWE-89)
- **File:** `vulnerable_app/database.py` (Line 76)
- **Confidence:** LOW
- **Description:** Possible SQL injection vector through string-based query construction.

### 11. [MEDIUM] hardcoded_sql_expressions (CWE-89)
- **File:** `vulnerable_app/database.py` (Line 88)
- **Confidence:** LOW
- **Description:** Possible SQL injection vector through string-based query construction.

### 12. [MEDIUM] hardcoded_sql_expressions (CWE-89)
- **File:** `vulnerable_app/database.py` (Line 98)
- **Confidence:** LOW
- **Description:** Possible SQL injection vector through string-based query construction.

### 13. [MEDIUM] hardcoded_sql_expressions (CWE-89)
- **File:** `vulnerable_app/database.py` (Line 106)
- **Confidence:** LOW
- **Description:** Possible SQL injection vector through string-based query construction.

---

## 3. Post-Remediation Verification (`secure_app/`)

Following the secure code review and implementation of OWASP defensive controls:
- **High Severity Vulnerabilities:** 0 (Resolved 100%)
- **Medium Severity Vulnerabilities:** 0 (Resolved 100%)
- **Residual Findings:** Low-severity informational checks only.
- **Defenses Applied:**
  - Prepared statements / parameterized SQL queries.
  - Safe subprocess execution with strict RFC regex input validation.
  - Password hashing migrated from MD5 to Bcrypt (rounds=12).
  - Secure path validation using `secure_filename` and canonical `commonpath`.
  - Comprehensive HTTP Security Headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options).
  - Anti-CSRF synchronizer tokens for state modifications.
