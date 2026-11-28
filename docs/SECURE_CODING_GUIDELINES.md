# Secure Coding Guidelines & Best Practices

**Organization:** CodeAlpha Cyber Security Internship  
**Topic:** Developer & Auditor Secure Coding Standards (Python / Web Applications)  
**Standard Compliance:** OWASP Secure Coding Practices & CWE Top 25  

---

## 1. Input Validation and Defense against Injection

### 1.1 SQL Injection Prevention
- **Rule:** Never construct SQL queries via string concatenation, string formatting (f-strings), or interpolation with untrusted input.
- **Enforcement:** Always use parameterized queries (prepared statements) or a mature Object Relational Mapper (ORM) such as SQLAlchemy.
```python
# [INSECURE]
cursor.execute(f"SELECT * FROM users WHERE username = '{user_input}';")

# [SECURE]
cursor.execute("SELECT * FROM users WHERE username = ?", (user_input,))
```

### 1.2 OS Command Injection Prevention
- **Rule:** Avoid executing operating system commands via shell. If system operations are required, prefer built-in Python library equivalents (e.g., `os`, `shutil`, `socket`).
- **Enforcement:** When `subprocess` is indispensable, set `shell=False`, pass arguments strictly as an immutable list, and validate user input against strict whitelists before execution.
```python
# [INSECURE]
os.popen(f"ping -c 1 {host}")

# [SECURE]
import ipaddress, subprocess

ipaddress.ip_address(host)  # Validates syntax
subprocess.run(["ping", "-c", "1", host], shell=False, check=True)
```

---

## 2. Output Encoding and Cross-Site Scripting (XSS)

- **Rule:** All untrusted user data rendered in HTML, JavaScript, CSS, or URL contexts must be contextually encoded.
- **Enforcement:**
  - Never disable Jinja2's auto-escaping mechanism using the `| safe` filter unless explicitly sanitized with a DOMPurify/Bleach library.
  - Implement a strict Content Security Policy (CSP) header on all HTTP responses.
```python
# Set defensive HTTP headers on every response
@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self';"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response
```

---

## 3. Cryptography & Password Storage

- **Rule:** Never use obsolete or broken hash algorithms (MD5, SHA-1, DES) for sensitive data or password storage.
- **Enforcement:**
  - Use adaptive, salted key-derivation functions: **Argon2id** or **Bcrypt** with an appropriate computational work factor (e.g. bcrypt rounds >= 12).
  - Use constant-time comparison (`secrets.compare_digest` or `bcrypt.checkpw`) to prevent side-channel timing attacks.
```python
# [SECURE PASSWORD HASHING]
import bcrypt

salt = bcrypt.gensalt(rounds=12)
hashed_pw = bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")
```

---

## 4. Path Traversal & File Handling

- **Rule:** Never allow user input to directly form filesystem paths.
- **Enforcement:**
  - Strip directory navigation components (`../`, `..\\`) using `werkzeug.utils.secure_filename`.
  - Validate that the canonical resolved path stays within the designated upload/document directory using `os.path.commonpath`.
```python
safe_name = secure_filename(user_filename)
resolved_path = os.path.abspath(os.path.join(UPLOAD_DIR, safe_name))

if os.path.commonpath([UPLOAD_DIR, resolved_path]) != UPLOAD_DIR:
    raise PermissionError("Path traversal attack detected.")
```

---

## 5. Session Management & CSRF Defense

- **Rule:** Protect user sessions against hijacking, fixation, and cross-site request forgery.
- **Enforcement:**
  - Mark session cookies with `HttpOnly`, `Secure` (in HTTPS), and `SameSite=Lax` or `Strict`.
  - Regenerate session identifiers upon privilege escalation / login.
  - Require anti-CSRF synchronizer tokens for all state-changing requests (POST, PUT, DELETE).

---

## 6. Secure Configuration & Secret Management

- **Rule:** Never commit credentials, API keys, or private certificates to version control repositories.
- **Enforcement:**
  - Store secrets in environment variables (`.env` files ignored by `.gitignore`).
  - Disable debug mode (`DEBUG = False`) in production environments.
  - Bind services to localhost (`127.0.0.1`) unless external network exposure is intentionally configured behind a reverse proxy.

---

## 7. Static Code Analysis in CI/CD Pipeline

- Run automated static security linters on every commit:
```bash
bandit -r app/ -ll -f screen
```
- Fail builds if any High or Medium severity vulnerabilities are detected.
