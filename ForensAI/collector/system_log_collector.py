import psutil
import sqlite3
import os
import datetime
import socket

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_data.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def collect_system_logs(case_id="DF-2026-01"):
    """Collects running processes, logins and mocked installed apps."""
    conn = get_db_connection()
    c = conn.cursor()
    
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    count: int = 0
    
    for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent', 'status']):
        try:
            info = proc.info
            c.execute('''
                INSERT INTO processes (timestamp, pid, name, username, cpu_percent, memory_percent, status, case_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (timestamp, info['pid'], info['name'], info['username'], info['cpu_percent'], info['memory_percent'], info['status'], case_id))
            count += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass
            
    # Mock installed apps for demo purposes
    apps = [("Google Chrome", "121.0.1", "Google LLC"), ("Visual Studio Code", "1.89", "Microsoft"), ("Notepad++", "8.5", "Don Ho")]
    for app in apps:
        c.execute('INSERT INTO installed_apps (timestamp, app_name, version, publisher, case_id) VALUES (?, ?, ?, ?, ?)',
                  (timestamp, app[0], app[1], app[2], case_id))
    
    # Mock system login log
    c.execute('INSERT INTO login_logs (timestamp, username, status, ip_address, case_id) VALUES (?, ?, ?, ?, ?)',
              (timestamp, "SystemAdmin", "SUCCESS", "127.0.0.1", case_id))
            
    conn.commit()
    conn.close()
    return count

def collect_system_info():
    """Returns basic system information as a dictionary."""
    return {
        "hostname": socket.gethostname(),
        "ip_address": socket.gethostbyname(socket.gethostname()),
        "os": os.name,
        "cpu_cores": psutil.cpu_count(logical=True),
        "total_memory_gb": round(psutil.virtual_memory().total / (1024 ** 3), 2)
    }

if __name__ == "__main__":
    print("Collecting system logs...")
    collected = collect_system_logs()
    print(f"Collected {collected} processes and related artifacts.")
