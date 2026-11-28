"""
Security Verification Test Suite
CodeAlpha Cybersecurity Internship - Task 3: Secure Coding Review

Automated tests validating:
1. Proof-of-Concept (PoC) exploitability on 'vulnerable_app'.
2. Effective mitigation and defensive barriers on 'secure_app'.
"""

import os
import sys
import re
import pytest

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from vulnerable_app.app import app as vuln_flask_app
from secure_app.app import app as sec_flask_app

@pytest.fixture
def vuln_client():
    vuln_flask_app.config["TESTING"] = True
    return vuln_flask_app.test_client()

@pytest.fixture
def secure_client():
    sec_flask_app.config["TESTING"] = True
    return sec_flask_app.test_client()

def get_csrf_token(client):
    """Helper to extract CSRF token from page HTML."""
    res = client.get("/login")
    match = re.search(r'name="csrf_token"\s+value="([a-zA-Z0-9]+)"', res.get_data(as_text=True))
    if match:
        return match.group(1)
    return ""

# --- 1. SQL Injection Verification ---
def test_sqli_authentication_bypass_vulnerable(vuln_client):
    """
    Verify that vulnerable_app allows authentication bypass via SQL Injection.
    Payload: admin' --
    """
    response = vuln_client.post("/login", data={
        "username": "admin' --",
        "password": "arbitrary_wrong_password"
    }, follow_redirects=True)
    
    assert response.status_code == 200
    assert b"Logged in: admin" in response.data or b"Welcome back" in response.data

def test_sqli_authentication_bypass_secure_fails(secure_client):
    """
    Verify that secure_app neutralizes SQL Injection using parameterized queries.
    Payload: admin' --
    """
    token = get_csrf_token(secure_client)
    response = secure_client.post("/login", data={
        "username": "admin' --",
        "password": "arbitrary_wrong_password",
        "csrf_token": token
    }, follow_redirects=True)
    
    assert b"Invalid username or password" in response.data
    assert b"Logged in:" not in response.data

# --- 2. OS Command Injection Verification ---
def test_command_injection_vulnerable(vuln_client):
    """
    Verify that vulnerable_app executes injected shell commands.
    Payload: 127.0.0.1; echo POC_VULN_CONFIRMED
    """
    response = vuln_client.post("/tools", data={
        "host": "127.0.0.1; echo POC_VULN_CONFIRMED"
    })
    assert response.status_code == 200
    assert b"POC_VULN_CONFIRMED" in response.data

def test_command_injection_secure_blocked(secure_client):
    """
    Verify that secure_app validates input format and rejects shell metacharacters.
    Payload: 127.0.0.1; echo POC_VULN_CONFIRMED
    """
    token = get_csrf_token(secure_client)
    response = secure_client.post("/tools", data={
        "host": "127.0.0.1; echo POC_VULN_CONFIRMED",
        "csrf_token": token
    })
    assert response.status_code == 200
    # Command was not executed (no Execution Output block rendered)
    assert b"Execution Output:" not in response.data
    assert b"Validation Error: Hostname or IP contains disallowed characters" in response.data

# --- 3. Path Traversal Verification ---
def test_path_traversal_vulnerable(vuln_client):
    """
    Verify that vulnerable_app leaks files outside upload directory via path traversal.
    Payload: /download?file=../secret_hospital_backup.txt
    """
    response = vuln_client.get("/download?file=../secret_hospital_backup.txt")
    assert response.status_code == 200
    assert b"CONFIDENTIAL INTERNAL HOSPITAL BACKUP" in response.data

def test_path_traversal_secure_blocked(secure_client):
    """
    Verify that secure_app prevents directory traversal using canonicalization and secure_filename.
    Payload: /download?file=../secret_hospital_backup.txt
    """
    response = secure_client.get("/download?file=../secret_hospital_backup.txt")
    assert response.status_code in (403, 404)
    assert b"CONFIDENTIAL INTERNAL HOSPITAL BACKUP" not in response.data

# --- 4. Cross-Site Scripting (XSS) Verification ---
def test_xss_protection_secure(secure_client):
    """
    Verify that secure_app neutralizes reflected XSS payloads via contextual escaping.
    Payload: <script>alert(1)</script>
    """
    payload = "<script>alert(1)</script>"
    response = secure_client.get(f"/search?q={payload}")
    assert response.status_code == 200
    assert b"<script>alert(1)</script>" not in response.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in response.data

# --- 5. Security Headers Verification ---
def test_security_headers_secure(secure_client):
    """
    Verify that secure_app returns defensive HTTP response headers.
    """
    response = secure_client.get("/")
    assert response.status_code == 200
    assert "Content-Security-Policy" in response.headers
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "X-XSS-Protection" in response.headers

# --- 6. CSRF Token Validation ---
def test_csrf_protection_secure(secure_client):
    """
    Verify that state-changing POST requests without a valid CSRF token are rejected with 403 Forbidden.
    """
    response = secure_client.post("/login", data={
        "username": "admin",
        "password": "Password123"
    })
    assert response.status_code == 403
    assert b"CSRF token validation failed" in response.data
