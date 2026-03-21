import sqlite3
import pandas as pd
import os

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_logs.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def build_timeline():
    """
    Aggregates events from all database tables chronologically 
    to reconstruct the investigation timeline.
    """
    conn = get_db_connection()
    timeline = []
    
    def fetch_and_append(query, event_type, desc_col_1, desc_col_2=None):
        df = pd.read_sql_query(query, conn)
        for _, row in df.iterrows():
            desc = str(row[desc_col_1])
            if desc_col_2:
                desc += f" - {row[desc_col_2]}"
            timeline.append({
                "Timestamp": row['timestamp'],
                "Event Type": event_type,
                "Description": desc
            })

    # Fetch Logins
    fetch_and_append("SELECT timestamp, username, status, ip_address FROM login_logs", 
                     "Login", "username", "status")
    
    # Fetch Files
    fetch_and_append("SELECT timestamp, file_path, action FROM file_activity", 
                     "File Actvity", "action", "file_path")
                     
    # Fetch Network Packets
    fetch_and_append("SELECT timestamp, source_ip, dest_ip, dest_port FROM network_packets", 
                     "Network Connection", "dest_ip", "dest_port")
                     
    # Fetch USB
    fetch_and_append("SELECT timestamp, device_name, action FROM usb_history", 
                     "USB Device", "action", "device_name")
                     
    # Fetch Alerts
    fetch_and_append("SELECT timestamp, severity, message FROM alerts", 
                     "Alert", "severity", "message")
                     
    conn.close()
    
    # Sort by timestamp
    timeline_df = pd.DataFrame(timeline)
    if not timeline_df.empty:
        timeline_df['Timestamp'] = pd.to_datetime(timeline_df['Timestamp'])
        timeline_df = timeline_df.sort_values(by="Timestamp", ascending=False)
        
    return timeline_df

if __name__ == "__main__":
    print("Building Timeline...")
    df = build_timeline()
    if not df.empty:
        print(f"Timeline constructed with {len(df)} events.")
        print(df.head(10))
