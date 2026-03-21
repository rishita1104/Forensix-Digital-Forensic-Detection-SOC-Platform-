import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), 'forensic_logs.db')

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    c = conn.cursor()

    # Login Logs Table
    c.execute('''
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            username TEXT,
            login_time TEXT,
            status TEXT,
            ip_address TEXT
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
            status TEXT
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
            file_hash TEXT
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
            action TEXT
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
            visit_time TEXT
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
            packet_size INTEGER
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
            related_id INTEGER
        )
    ''')

    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_db()
    print("Database initialized successfully.")
