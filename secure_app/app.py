"""
Hardened & Secure Clinic Web Application
Remediated Version complying with OWASP Top 10 and Secure Coding Standards.

Remediations applied:
- CWE-89 (SQLi): Parameterized Queries across all database operations
- CWE-78 (OS Command Injection): Strict IP/host format validation & safe subprocess without shell
- CWE-79 (XSS): Context-aware auto-escaping enabled, removal of unsafe rendering, CSP headers
- CWE-22 (Path Traversal): secure_filename + canonical path containment verification
- CWE-798 & CWE-489: Config loaded via environment, debug disabled, secure cookie flags
- CWE-327 (Weak Crypto): Salted Bcrypt algorithm with work factor
- CWE-352 (CSRF): Synchronizer token pattern implemented for state-changing POST requests
"""

import os
import re
import ipaddress
import secrets
import subprocess
from flask import Flask, request, render_template, redirect, url_for, session, send_file, abort
from werkzeug.utils import secure_filename
try:
    from . import config, database
except (ImportError, ValueError):
    import config
    import database

template_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
app = Flask(__name__, template_folder=template_dir)
app.config.from_object(config)

# Ensure database is initialized
with app.app_context():
    database.init_db()

# --- Security Headers & Defenses ---
@app.after_request
def set_security_headers(response):
    """
    Apply defensive HTTP response headers (Defense-in-Depth).
    """
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' https://cdn.jsdelivr.net; "
        "script-src 'self' https://cdn.jsdelivr.net; "
        "font-src 'self' https://cdn.jsdelivr.net; "
        "object-src 'none'; "
        "base-uri 'self';"
    )
    return response

# --- CSRF Protection Helper ---
@app.before_request
def csrf_protect():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    
    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not token or not secrets.compare_digest(token, session.get("csrf_token", "")):
            abort(403, description="CSRF token validation failed.")

@app.context_processor
def inject_csrf_token():
    return dict(csrf_token=session.get("csrf_token", ""))

# --- Routes ---
@app.route("/")
def index():
    user = None
    if "username" in session:
        user = database.get_user_by_username(session["username"])
    return render_template("index.html", user=user)

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        
        # Remediation: CWE-89 Parameterized query and Bcrypt verification
        user = database.query_user_login(username, password)
        if user:
            # Protect against session fixation
            session.clear()
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["csrf_token"] = secrets.token_hex(16)
            return redirect(url_for("index"))
        else:
            # Generic error message to prevent username enumeration
            error = "Invalid username or password entered."
            
    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/search", methods=["GET"])
def search():
    query = request.args.get("q", "").strip()
    results = []
    if query:
        # Remediation: CWE-89 Parameterized query
        results = database.search_patients(query)
    
    # Remediation: CWE-79 Safe rendering with automatic Jinja2 contextual escaping
    return render_template("search.html", query=query, results=results)

@app.route("/profile", methods=["GET", "POST"])
def profile():
    if "username" not in session:
        return redirect(url_for("login"))
    
    message = None
    if request.method == "POST":
        bio = request.form.get("bio", "").strip()
        # Enforce reasonable size limit to prevent resource exhaustion
        if len(bio) > 1000:
            bio = bio[:1000]
        # Remediation: CWE-89 Parameterized Update & CWE-79 Contextual Escaping
        database.update_user_bio(session["username"], bio)
        message = "Profile updated securely!"
        
    user = database.get_user_by_username(session["username"])
    return render_template("profile.html", user=user, message=message)

def is_valid_host(target: str) -> bool:
    """
    Validates whether input is a valid IPv4, IPv6, or safe domain name.
    """
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        # Allow safe alphanumeric hostnames (e.g., localhost, google.com)
        hostname_regex = r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$"
        return bool(re.match(hostname_regex, target)) and len(target) <= 253

@app.route("/records")
def records():
    docs = [
        {"name": "clinic_policy_2026.txt", "title": "CareFirst Operational Policy 2026", "category": "Administrative"},
        {"name": "lab_reference_ranges.txt", "title": "Clinical Lab Diagnostic Standards", "category": "Clinical"},
        {"name": "compliance_audit_hipaa.txt", "title": "HIPAA Record Compliance Memorandum", "category": "Compliance"}
    ]
    return render_template("records.html", documents=docs)

@app.route("/telemetry", methods=["GET", "POST"])
@app.route("/tools", methods=["GET", "POST"])
def telemetry():
    output = None
    target_host = ""
    error = None
    
    if request.method == "POST":
        target_host = request.form.get("host", "").strip()
        
        # Remediation: CWE-78 Strict Input Validation
        if not is_valid_host(target_host):
            error = "Validation Error: Hostname or IP contains disallowed characters or invalid format."
        else:
            try:
                # Remediation: CWE-78 Execute command safely without shell=True as discrete arguments
                result = subprocess.run(
                    ["ping", "-c", "1", target_host],
                    shell=False,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                output = result.stdout or result.stderr
            except subprocess.TimeoutExpired:
                error = "Execution timed out (5s limit)."
            except Exception as e:
                error = f"Safe execution error: {str(e)}"
                
    return render_template("telemetry.html", output=output, host=target_host, error=error)

@app.route("/download")
def download_file():
    """
    Remediation for CWE-22:
    1. Sanitize filename using secure_filename()
    2. Enforce canonical path validation using commonpath to prevent directory escape.
    """
    filename = request.args.get("file", "").strip()
    if not filename:
        return "Filename parameter is required.", 400
    
    # Strip any directory navigation components (e.g., ../ or /)
    safe_name = secure_filename(filename)
    if not safe_name:
        return "Invalid filename provided.", 400
    
    upload_dir = os.path.abspath(app.config["UPLOAD_FOLDER"])
    requested_path = os.path.abspath(os.path.join(upload_dir, safe_name))
    
    # Path Traversal Check: Ensure resolved path resides strictly within UPLOAD_FOLDER
    if os.path.commonpath([upload_dir, requested_path]) != upload_dir:
        abort(403, description="Access Denied: Path traversal detected.")
        
    if os.path.isfile(requested_path):
        return send_file(requested_path, as_attachment=True)
    else:
        return "Requested file not found in document directory.", 404

if __name__ == "__main__":
    # Hardened local binding with debug explicitly set to False
    app.run(host="127.0.0.1", port=5001, debug=False)
