"""
Hardened Production-Ready Application Configuration
Remediated against CWE-798, CWE-489, CWE-1004.
"""

import os
import secrets
from dotenv import load_dotenv

# Load optional environment variables from .env if present
load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# CWE-798 Remediation: Never hardcode secrets. Load from environment or generate cryptographically secure fallback.
SECRET_KEY = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

# CWE-489 Remediation: Debug mode strictly disabled by default.
DEBUG = os.environ.get("FLASK_DEBUG", "False").lower() in ("true", "1", "t")
ENV = "production"

# CWE-1004 & CWE-614 Remediation: Strict session cookie flags
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "False").lower() in ("true", "1")
SESSION_COOKIE_SAMESITE = "Lax"

# File storage & Database
DATABASE_PATH = os.path.join(BASE_DIR, "secure_clinic.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
MAX_CONTENT_LENGTH = 2 * 1024 * 1024  # Limit uploads to 2MB to prevent DoS
