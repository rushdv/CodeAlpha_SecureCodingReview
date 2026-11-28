"""
Vulnerable Application Configuration
WARNING: This configuration file contains intentional security misconfigurations
for educational audit and security review purposes.
"""

import os

# CWE-798: Use of Hard-coded Credentials / Sensitive Data
SECRET_KEY = "hardcoded_super_secret_jwt_and_session_token_key_12345"

# CWE-489: Active Debug Code in Production
DEBUG = True
ENV = "development"

# CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag
SESSION_COOKIE_HTTPONLY = False
SESSION_COOKIE_SECURE = False
SESSION_COOKIE_SAMESITE = None

# Database settings
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "vulnerable_clinic.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
