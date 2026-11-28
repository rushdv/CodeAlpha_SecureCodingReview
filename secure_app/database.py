"""
Remediated Secure Database Layer
Remediated against:
- CWE-89 (SQL Injection) via Parameterized Queries / Prepared Statements
- CWE-327 (Broken Crypto) via Industry-standard Bcrypt Hashing with Work Factor
"""

import sqlite3
import bcrypt

try:
    from .config import DATABASE_PATH
except (ImportError, ValueError):
    from config import DATABASE_PATH

def get_db():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def hash_password(password: str) -> str:
    """
    Remediation for CWE-327:
    Uses salted Bcrypt with a computational work factor (cost 12).
    Resistant to rainbow table attacks and GPU brute-forcing.
    """
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")

def verify_password(password: str, hashed_password: str) -> bool:
    """
    Constant-time comparison preventing timing attacks.
    """
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL,
        bio TEXT,
        email TEXT
    );
    """)
    
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS patients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        diagnosis TEXT NOT NULL,
        ssn TEXT NOT NULL,
        created_by TEXT NOT NULL
    );
    """)
    
    # Check if seeded
    cursor.execute("SELECT COUNT(*) FROM users;")
    if cursor.fetchone()[0] == 0:
        admin_hash = hash_password("Admin@12345")
        doctor_hash = hash_password("DoctorPass99")
        alice_hash = hash_password("AliceKey2026")
        
        # CWE-89 Remediation: Parameterized INSERT queries
        cursor.execute(
            "INSERT INTO users (username, password, role, bio, email) VALUES (?, ?, ?, ?, ?)",
            ("admin", admin_hash, "administrator", "Chief System Administrator", "admin@clinic.local")
        )
        cursor.execute(
            "INSERT INTO users (username, password, role, bio, email) VALUES (?, ?, ?, ?, ?)",
            ("dr_smith", doctor_hash, "doctor", "Senior Cardiologist", "smith@clinic.local")
        )
        cursor.execute(
            "INSERT INTO users (username, password, role, bio, email) VALUES (?, ?, ?, ?, ?)",
            ("alice", alice_hash, "patient", "Registered Patient", "alice@gmail.com")
        )
        
        cursor.execute(
            "INSERT INTO patients (name, diagnosis, ssn, created_by) VALUES (?, ?, ?, ?)",
            ("John Doe", "Acute Arrhythmia", "987-65-4321", "dr_smith")
        )
        cursor.execute(
            "INSERT INTO patients (name, diagnosis, ssn, created_by) VALUES (?, ?, ?, ?)",
            ("Jane Roe", "Chronic Hypertension", "123-45-6789", "dr_smith")
        )
        conn.commit()
    conn.close()

def query_user_login(username: str, password_candidate: str):
    """
    Remediation for CWE-89:
    Uses parameterized query to safely retrieve user record by username,
    then evaluates password hash using constant-time verification.
    """
    conn = get_db()
    cursor = conn.cursor()
    
    # Safe parameterized query: user input is treated strictly as data, not code
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    
    if user and verify_password(password_candidate, user["password"]):
        return user
    return None

def search_patients(search_term: str):
    """
    Remediation for CWE-89:
    Uses parameterized query with explicit LIKE parameter binding.
    """
    conn = get_db()
    cursor = conn.cursor()
    pattern = f"%{search_term}%"
    cursor.execute(
        "SELECT * FROM patients WHERE name LIKE ? OR diagnosis LIKE ?",
        (pattern, pattern)
    )
    results = cursor.fetchall()
    conn.close()
    return results

def update_user_bio(username: str, bio: str):
    """
    Remediation for CWE-89:
    Uses parameterized UPDATE query.
    """
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE users SET bio = ? WHERE username = ?",
        (bio, username)
    )
    conn.commit()
    conn.close()

def get_user_by_username(username: str):
    """
    Remediation for CWE-89:
    Uses parameterized SELECT query.
    """
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    return user
