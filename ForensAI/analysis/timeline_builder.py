import sqlite3
import pandas as pd
import os

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_data.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def generate_timeline(case_id="DF-2026-01"):
    """
    Gathers key events from all artifact tables and sorts them chronologically.
    Returns a list of dictionaries with timestamp, event_type, description, and severity.
    """
    conn = get_db_connection()
    timeline = []
    
    # 1. Login Logs
    try:
        df = pd.read_sql_query("SELECT timestamp, username, status, ip_address FROM login_logs WHERE case_id=?", conn, params=(case_id,))
        for _, row in df.iterrows():
            severity = "Low" if row['status'] == "SUCCESS" else "Medium"
            desc = f"User Login: {row['username']} ({row['status']}) from IP {row['ip_address']}"
            timeline.append({'timestamp': row['timestamp'], 'event_type': 'Login', 'description': desc, 'severity': severity})
    except Exception: pass

    # 2. USB History
    try:
        df = pd.read_sql_query("SELECT timestamp, device_name, action FROM usb_history WHERE case_id=?", conn, params=(case_id,))
        for _, row in df.iterrows():
            severity = "Medium" # USB activity is always somewhat interesting in forensics
            desc = f"USB Device {row['action']}: {row['device_name']}"
            timeline.append({'timestamp': row['timestamp'], 'event_type': 'USB Activity', 'description': desc, 'severity': severity})
    except Exception: pass

    # 3. File Activity
    try:
        df = pd.read_sql_query("SELECT timestamp, file_path, action FROM file_activity WHERE case_id=?", conn, params=(case_id,))
        for _, row in df.iterrows():
            desc = f"File {row['action']}: {row['file_path']}"
            timeline.append({'timestamp': row['timestamp'], 'event_type': 'File System', 'description': desc, 'severity': 'Low'})
    except Exception: pass
    
    # 4. Browser History (sample a few to avoid clutter)
    try:
        df = pd.read_sql_query("SELECT timestamp, url, title FROM browser_history WHERE case_id=? LIMIT 50", conn, params=(case_id,))
        for _, row in df.iterrows():
            desc = f"Browser Visit: {row['title']} ({row['url']})"
            timeline.append({'timestamp': row['timestamp'], 'event_type': 'Web Browsing', 'description': desc, 'severity': 'Low'})
    except Exception: pass
    
    # 5. Alerts (Critical events)
    try:
        df = pd.read_sql_query("SELECT timestamp, severity, message, source FROM alerts WHERE case_id=?", conn, params=(case_id,))
        for _, row in df.iterrows():
            desc = f"ALERT ({row['source']}): {row['message']}"
            timeline.append({'timestamp': row['timestamp'], 'event_type': 'Threat Alert', 'description': desc, 'severity': row['severity']})
    except Exception: pass

    conn.close()
    
    # Sort by timestamp
    timeline_df = pd.DataFrame(timeline)
    if not timeline_df.empty:
        timeline_df['timestamp'] = pd.to_datetime(timeline_df['timestamp'])
        timeline_df = timeline_df.sort_values(by='timestamp')
        # Convert back to string for easy JSON serializability or Streamlit display
        timeline_df['timestamp'] = timeline_df['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
        return timeline_df.to_dict('records')
    return []

if __name__ == "__main__":
    events = generate_timeline()
    print(f"Generated {len(events)} timeline events.")
    for e in events[:5]: # print first 5
        print(f"[{e['timestamp']}] {e['severity']} - {e['event_type']}: {e['description']}")
