"""
Vulnerable Clinic Web Application
WARNING: This application contains intentional vulnerabilities for SAST & Code Review audit:
- CWE-89: SQL Injection (Login, Search, Profile Update)
- CWE-78: OS Command Injection (Network Diagnostic Utility)
- CWE-79: Cross-Site Scripting (Unescaped Bio Rendering & Search Echo)
- CWE-22: Path Traversal (Arbitrary File Read)
- CWE-798: Hardcoded Secrets & Insecure Cookie settings
- CWE-327: Weak Password Hashing (MD5)
"""

import os
import subprocess
from flask import Flask, request, render_template, redirect, url_for, session, send_file, Response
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
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        
        # CWE-327: Weak MD5 hash
        password_hash = database.hash_password(password)
        
        # CWE-89: SQL Injection authentication bypass
        user = database.query_user_login(username, password_hash)
        if user:
            session["username"] = user["username"]
            session["role"] = user["role"]
            return redirect(url_for("index"))
        else:
            error = f"Invalid credentials for user: {username}"
            
    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/search", methods=["GET"])
def search():
    query = request.args.get("q", "")
    results = []
    if query:
        # CWE-89: SQL Injection via search query
        try:
            results = database.search_patients(query)
        except Exception:
            results = []
    
    # CWE-79: Reflected XSS vulnerability via raw HTML output
    return render_template("search.html", query=query, results=results)

@app.route("/profile", methods=["GET", "POST"])
def profile():
    if "username" not in session:
        return redirect(url_for("login"))
    
    message = None
    if request.method == "POST":
        bio = request.form.get("bio", "")
        # CWE-89: Update SQL injection & CWE-79 Stored XSS
        database.update_user_bio(session["username"], bio)
        message = "Profile updated successfully!"
        
    user = database.get_user_by_username(session["username"])
    return render_template("profile.html", user=user, message=message)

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
    if request.method == "POST":
        target_host = request.form.get("host", "")
        # CWE-78: OS Command Injection via shell concatenation
        try:
            command = f"ping -c 1 {target_host}"
            pipe = os.popen(command)
            output = pipe.read()
        except Exception as e:
            output = f"Execution error: {str(e)}"
            
    return render_template("telemetry.html", output=output, host=target_host)

@app.route("/download")
def download_file():
    """
    CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
    Vulnerable: Directly joining unsanitized user parameter to directory path.
    Example payload: /download?file=../secret_hospital_backup.txt
    """
    filename = request.args.get("file", "")
    if not filename:
        return "Filename required", 400
    
    file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    
    if os.path.exists(file_path):
        return send_file(file_path, as_attachment=True)
    else:
        return f"File not found: {file_path}", 404

if __name__ == "__main__":
    # CWE-489: Flask app running with debug=True and bound to all interfaces
    app.run(host="0.0.0.0", port=5000, debug=True)
