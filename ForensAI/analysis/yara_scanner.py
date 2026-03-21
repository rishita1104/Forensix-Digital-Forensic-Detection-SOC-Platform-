import sqlite3
import os
import datetime
import hashlib

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_data.db')

# Mock Yara rules for demonstration
MOCK_YARA_RULES = [
    {"rule_name": "Suspicious_Executable", "condition": lambda path: str(path).lower().endswith(('.exe', '.bat', '.ps1', '.sh'))},
    {"rule_name": "Known_Ransomware_Extension", "condition": lambda path: str(path).lower().endswith(('.cry', '.encrypted', '.locked', '.wannacry'))},
    {"rule_name": "Suspicious_Temp_Dir", "condition": lambda path: r"\\Temp\\" in str(path) or "/tmp/" in str(path)}
]

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def scan_files_with_yara(case_id="DF-2026-01"):
    """
    Simulates scanning files with YARA rules.
    In a real implementation, this would use `import yara` and compile actual rules.
    """
    conn = get_db_connection()
    c = conn.cursor()
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alerts_generated = 0
    
    c.execute("SELECT id, file_path, action FROM file_activity WHERE case_id=?", (case_id,))
    files = c.fetchall()
    
    for f in files:
        f_id, f_path, f_action = f
        if not f_path: continue
        
        for rule in MOCK_YARA_RULES:
            if rule["condition"](f_path):
                severity = "High" if "Ransomware" in rule["rule_name"] else "Medium"
                msg = f"YARA Match ({rule['rule_name']}) on file: {f_path} ({f_action})"
                
                # Check for duplicates
                c.execute("SELECT id FROM alerts WHERE related_table='file_activity' AND related_id=? AND message=?", (f_id, msg))
                if not c.fetchone():
                    c.execute('''
                        INSERT INTO alerts (timestamp, severity, message, source, related_table, related_id, case_id)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    ''', (timestamp, severity, msg, "YARA Scanner", "file_activity", f_id, case_id))
                    alerts_generated += 1

    conn.commit()
    conn.close()
    return alerts_generated

def mock_populate_file_activity(case_id="DF-2026-01"):
    """Helper to mock some file activity for testing the scanner, including hash generation."""
    conn = get_db_connection()
    c = conn.cursor()
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    mock_files = [
        ("C:\\Windows\\System32\\svchost.exe", "READ", True),
        ("C:\\Users\\admin\\AppData\\Local\\Temp\\malicious_payload.exe", "CREATED", True),
        ("C:\\Users\\admin\\Documents\\important_doc.encrypted", "CREATED", False)
    ]
    for path, action, is_exec in mock_files:
        # Generate a mock SHA256 hash based on the file path to simulate hashing
        mock_hash = hashlib.sha256(path.encode()).hexdigest()
        c.execute("INSERT INTO file_activity (timestamp, file_path, action, is_executable, file_hash, case_id) VALUES (?, ?, ?, ?, ?, ?)",
                  (ts, path, action, is_exec, mock_hash, case_id))
    conn.commit()
    conn.close()

if __name__ == "__main__":
    print("Populating mock file activity...")
    mock_populate_file_activity()
    print("Running YARA scanner...")
    alerts = scan_files_with_yara()
    print(f"YARA Scanner generated {alerts} alerts.")
