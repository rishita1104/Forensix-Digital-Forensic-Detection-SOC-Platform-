import sqlite3
import pandas as pd
import os
import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_data.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def analyze_threats(case_id="DF-2026-01"):
    """
    Centralized heuristic rules for threat detection.
    Detects port scanning, mass file operations, and known malicious IPs.
    """
    conn = get_db_connection()
    c = conn.cursor()
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alerts_generated: int = 0
    
    # 1. Detect Port Scanning (Connecting to many distinct ports rapidly)
    df_net = pd.read_sql_query("SELECT source_ip, dest_port FROM network_packets WHERE case_id=?", conn, params=(case_id,))
    if not df_net.empty:
        scan_counts = df_net.groupby('source_ip')['dest_port'].nunique()
        for ip, num_ports in scan_counts.items():
            if num_ports > 15:
                c.execute('INSERT INTO alerts (timestamp, severity, message, source, related_table, case_id) VALUES (?, ?, ?, ?, ?, ?)',
                          (timestamp, "High", f"Possible Port Scan from IP {ip} ({num_ports} unique ports)", "Heuristics", "network_packets", case_id))
                alerts_generated += 1
                
    # 2. Detect Data Exfiltration (Mass mass copying)
    df_files = pd.read_sql_query("SELECT action FROM file_activity WHERE action='COPIED' AND case_id=?", conn, params=(case_id,))
    if len(df_files) > 50:
        c.execute('INSERT INTO alerts (timestamp, severity, message, source, related_table, case_id) VALUES (?, ?, ?, ?, ?, ?)',
                  (timestamp, "Critical", f"Mass file copy detected ({len(df_files)} copied), likely exfiltration.", "Heuristics", "file_activity", case_id))
        alerts_generated += 1
        
    # 3. Detect Suspicious Browsing
    df_bw = pd.read_sql_query("SELECT url FROM browser_history WHERE case_id=?", conn, params=(case_id,))
    sus_urls = ["pastebin.com/raw", "mega.nz", "darkweb", "onion"]
    for idx, row in df_bw.iterrows():
        url_str = str(row['url']).lower()
        if any(s in url_str for s in sus_urls):
            c.execute('INSERT INTO alerts (timestamp, severity, message, source, related_table, case_id) VALUES (?, ?, ?, ?, ?, ?)',
                      (timestamp, "Medium", f"Suspicious URL visited: {row['url']}", "Heuristics", "browser_history", case_id))
            alerts_generated += 1

    conn.commit()
    conn.close()
    return alerts_generated

def update_case_threat_score(case_id="DF-2026-01"):
    """
    Calculates an overall threat score (0-100) based on all alerts for a case.
    """
    conn = get_db_connection()
    c = conn.cursor()
    
    c.execute("SELECT severity, COUNT(*) FROM alerts WHERE case_id=?", (case_id,))
    rows = c.fetchall()
    counts = {}
    for r in rows:
        if r[0]: counts[r[0]] = r[1]
    
    score: int = (counts.get('Critical', 0) * 20) + (counts.get('High', 0) * 10) + (counts.get('Medium', 0) * 5) + (counts.get('Low', 0) * 2)
    final_score = min(100, score)
    
    c.execute("UPDATE cases SET threat_score=? WHERE id=?", (final_score, case_id))
    conn.commit()
    conn.close()
    return final_score

if __name__ == "__main__":
    t = analyze_threats()
    s = update_case_threat_score()
    print(f"Generated {t} alerts. Case Threat Score: {s}/100")
