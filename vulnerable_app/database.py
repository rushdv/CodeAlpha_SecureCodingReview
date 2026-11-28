"""
Vulnerable Database Layer
WARNING: Contains intentional SQL Injection flaws and Weak Cryptographic Hashing.
"""

import sqlite3
import hashlib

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
    CWE-327: Use of a Broken or Risky Cryptographic Algorithm (MD5).
    Insecure: MD5 without salting is susceptible to rainbow table lookups.
    """
    return hashlib.md5(password.encode("utf-8")).hexdigest()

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
    
    # Seed default users
    cursor.execute("SELECT COUNT(*) FROM users;")
    if cursor.fetchone()[0] == 0:
        admin_pass = hash_password("Admin@12345")
        doctor_pass = hash_password("DoctorPass99")
        alice_pass = hash_password("AliceKey2026")

        # Insert initial data
        cursor.execute(f"INSERT INTO users (username, password, role, bio, email) VALUES ('admin', '{admin_pass}', 'administrator', 'Chief System Administrator', 'admin@clinic.local')")
        cursor.execute(f"INSERT INTO users (username, password, role, bio, email) VALUES ('dr_smith', '{doctor_pass}', 'doctor', 'Senior Cardiologist', 'smith@clinic.local')")
        cursor.execute(f"INSERT INTO users (username, password, role, bio, email) VALUES ('alice', '{alice_pass}', 'patient', 'Registered Patient', 'alice@gmail.com')")
        
        cursor.execute("INSERT INTO patients (name, diagnosis, ssn, created_by) VALUES ('John Doe', 'Acute Arrhythmia', '987-65-4321', 'dr_smith')")
        cursor.execute("INSERT INTO patients (name, diagnosis, ssn, created_by) VALUES ('Jane Roe', 'Chronic Hypertension', '123-45-6789', 'dr_smith')")
        conn.commit()
    conn.close()

def query_user_login(username: str, password_hash: str):
    """
    CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection').
    Vulnerable: Direct concatenation of unsanitized user inputs.
    """
    conn = get_db()
    cursor = conn.cursor()
    # Direct raw string formatting leads to authentication bypass: e.g. admin' --
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password_hash}';"
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()
    return user

def search_patients(search_term: str):
    """
    CWE-89: SQL Injection in search functionality.
    """
    conn = get_db()
    cursor = conn.cursor()
    query = f"SELECT * FROM patients WHERE name LIKE '%{search_term}%' OR diagnosis LIKE '%{search_term}%';"
    cursor.execute(query)
    results = cursor.fetchall()
    conn.close()
    return results

def update_user_bio(username: str, bio: str):
    conn = get_db()
    cursor = conn.cursor()
    # CWE-89 in update statement
    query = f"UPDATE users SET bio = '{bio}' WHERE username = '{username}';"
    cursor.executescript(query)
    conn.commit()
    conn.close()

def get_user_by_username(username: str):
    conn = get_db()
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}';"
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()
    return user
