import yara
import hashlib
import os
import sqlite3
import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_logs.db')

# Dummy YARA Rule for student project purposes
# It flags files containing the word "malicious_payload" or "cmd.exe"
YARA_RULES = """
rule SuspiciousExecutable {
    meta:
        description = "Detects suspicious executable indicators"
    strings:
        $a = "cmd.exe" nocase
        $b = "malicious_payload" nocase
        $c = "Invoke-Mimikatz" nocase
    condition:
        any of them
}
"""

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def generate_hashes(filepath):
    """Generates MD5 and SHA256 hashes of a file."""
    if not os.path.exists(filepath):
        return None, None
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            md5.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha256.hexdigest()

def scan_file(filepath):
    """Scans a file against YARA rules and logs if suspicious."""
    if not os.path.exists(filepath):
        return False
        
    rules = yara.compile(source=YARA_RULES)
    matches = rules.match(filepath)
    
    if matches:
        md5, _ = generate_hashes(filepath)
        conn = get_db_connection()
        c = conn.cursor()
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        c.execute('''
            INSERT INTO alerts (timestamp, severity, message, source, related_table)
            VALUES (?, ?, ?, ?, ?)
        ''', (timestamp, "Critical", f"YARA Match: {matches[0].rule} in {filepath}", "YARA Scanner", "file_activity"))
        conn.commit()
        conn.close()
        return True
    return False

def scan_database_files():
    """Scans files listed in the file_activity database table."""
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT DISTINCT file_path FROM file_activity WHERE is_executable = 1")
    files = c.fetchall()
    conn.close()
    
    flagged: int = 0
    for file_tuple in files:
        filepath = file_tuple[0]
        # Since this is a student project, we simulate scanning by checking path name 
        # instead of actual disk presence mapping
        if "malware" in filepath.lower() or "cmd.exe" in filepath.lower():
            conn = get_db_connection()
            c = conn.cursor()
            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            c.execute('''
                INSERT INTO alerts (timestamp, severity, message, source, related_table)
                VALUES (?, ?, ?, ?, ?)
            ''', (timestamp, "Critical", f"YARA Match (Simulated): Suspicious Executable in {filepath}", "YARA Scanner", "file_activity"))
            conn.commit()
            conn.close()
            flagged += 1
            
    return flagged

if __name__ == "__main__":
    print("Running YARA Scanner on Executable Files from Database...")
    flagged = scan_database_files()
    print(f"Flagged {flagged} malicious files.")
