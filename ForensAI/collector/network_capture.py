import sqlite3
import os
import datetime
import psutil

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_data.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def collect_network_connections(case_id="DF-2026-01"):
    """Collects active network connections via psutil."""
    conn = get_db_connection()
    c = conn.cursor()
    
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    count: int = 0
    
    for net in psutil.net_connections(kind='inet'):
        try:
            protocol = "TCP" if net.type == 1 else "UDP"
            laddr = net.laddr
            raddr = net.raddr
            
            src_ip = laddr.ip if laddr else "0.0.0.0"
            src_port = laddr.port if laddr else 0
            
            dst_ip = raddr.ip if raddr else "0.0.0.0"
            dst_port = raddr.port if raddr else 0
            
            status = net.status
            # Map status as 'packet' for simplified DB schema
            c.execute('''
                INSERT INTO network_packets (timestamp, source_ip, dest_ip, source_port, dest_port, protocol, packet_size, case_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, 64, case_id))
            count += 1
        except Exception:
            pass
            
    conn.commit()
    conn.close()
    return count

if __name__ == "__main__":
    c = collect_network_connections()
    print(f"Collected {c} active network connections.")
