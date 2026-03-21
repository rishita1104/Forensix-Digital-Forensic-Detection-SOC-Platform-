import psutil
import sqlite3
import os
import datetime
import socket

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_logs.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def collect_running_processes():
    """Collects running processes and stores them in the DB."""
    conn = get_db_connection()
    c = conn.cursor()
    
    count: int = 0
    for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent', 'status']):
        try:
            info = proc.info
            # store local timestamp
            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            c.execute('''
                INSERT INTO processes (timestamp, pid, name, username, cpu_percent, memory_percent, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (timestamp, info['pid'], info['name'], info['username'], info['cpu_percent'], info['memory_percent'], info['status']))
            count += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass
            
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
    print("Collecting running processes...")
    collected = collect_running_processes()
    print(f"Collected {collected} processes.")
