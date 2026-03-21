import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), 'forensic_data.db')

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    c = conn.cursor()

    # Cases Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            investigator TEXT,
            description TEXT,
            status TEXT,
            threat_score INTEGER
        )
    ''')

    # Login Logs Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            username TEXT,
            status TEXT,
            ip_address TEXT,
            case_id TEXT,
            FOREIGN KEY(case_id) REFERENCES cases(id)
        )
    ''')

    # Installed Apps Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS installed_apps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            app_name TEXT,
            version TEXT,
            publisher TEXT,
            case_id TEXT,
            FOREIGN KEY(case_id) REFERENCES cases(id)
        )
    ''')
    
    # Running Processes Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS processes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            pid INTEGER,
            name TEXT,
            username TEXT,
            cpu_percent REAL,
            memory_percent REAL,
            status TEXT,
            case_id TEXT,
            FOREIGN KEY(case_id) REFERENCES cases(id)
        )
    ''')

    # File System Activity Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS file_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            file_path TEXT,
            action TEXT,
            is_executable BOOLEAN,
            file_hash TEXT,
            case_id TEXT,
            FOREIGN KEY(case_id) REFERENCES cases(id)
        )
    ''')

    # USB Device History Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS usb_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            device_name TEXT,
            vendor_id TEXT,
            product_id TEXT,
            serial_number TEXT,
            action TEXT,
            case_id TEXT,
            FOREIGN KEY(case_id) REFERENCES cases(id)
        )
    ''')

    # Browser History Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS browser_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            browser_name TEXT,
            url TEXT,
            title TEXT,
            visit_time TEXT,
            case_id TEXT,
            FOREIGN KEY(case_id) REFERENCES cases(id)
        )
    ''')

    # Network Packets Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS network_packets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            source_ip TEXT,
            dest_ip TEXT,
            source_port INTEGER,
            dest_port INTEGER,
            protocol TEXT,
            packet_size INTEGER,
            case_id TEXT,
            FOREIGN KEY(case_id) REFERENCES cases(id)
        )
    ''')

    # Threat Alerts Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            severity TEXT,
            message TEXT,
            source TEXT,
            related_table TEXT,
            related_id INTEGER,
            case_id TEXT,
            FOREIGN KEY(case_id) REFERENCES cases(id)
        )
    ''')

    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_db()
    print("Forensix Database initialized successfully.")
