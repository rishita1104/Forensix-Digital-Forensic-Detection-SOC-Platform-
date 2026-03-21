import sqlite3
import os
import datetime
import random
import time

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_data.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def collect_browser_history(case_id="DF-2026-01"):
    """
    Simulates extracting browser history from local sqlite files (e.g., Chrome/Firefox).
    Real implementation would require closing the browser to unlock the DB and complex parsing.
    """
    conn = get_db_connection()
    c = conn.cursor()
    
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    browsers = ["Chrome", "Firefox", "Edge"]
    urls = [
        ("https://github.com", "GitHub: Let's build from here"),
        ("https://stackoverflow.com", "Stack Overflow"),
        ("http://pastebin.com/raw/malicious", "Pastebin - Raw"),
        ("https://mega.nz/file/unknown", "MEGA")
    ]
    
    count: int = 0
    for _ in range(5):
        b = random.choice(browsers)
        url, title = random.choice(urls)
        
        c.execute('''
            INSERT INTO browser_history (timestamp, browser_name, url, title, visit_time, case_id)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (timestamp, b, url, title, timestamp, case_id))
        count += 1
        
    conn.commit()
    conn.close()
    return count

if __name__ == "__main__":
    c = collect_browser_history()
    print(f"Collected {c} browser history records.")
