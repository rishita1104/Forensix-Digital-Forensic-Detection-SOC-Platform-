import sqlite3
import os
import datetime
import random

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_data.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

import subprocess

def get_connected_usbs():
    """Detect actual connected USB drives using WMIC."""
    try:
        # Check Win32_LogicalDisk for drivetype 2 (Removable)
        output = subprocess.check_output(
            ["wmic", "logicaldisk", "where", "drivetype=2", "get", "deviceid,volumename"],
            universal_newlines=True
        )
        lines = [line.strip() for line in output.split('\n') if line.strip() and "DeviceID" not in line]
        
        usbs = []
        for line in lines:
            parts = line.split(None, 1)
            device_id = parts[0]
            volume_name = parts[1] if len(parts) > 1 else "Unknown USB Device"
            usbs.append((device_id, volume_name))
        return usbs
    except Exception as e:
        return []

def monitor_usb(case_id="DF-2026-01"):
    """
    Monitors actual connected USB devices for Forensix.
    """
    conn = get_db_connection()
    c = conn.cursor()
    
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    connected_usbs = get_connected_usbs()
    
    if not connected_usbs:
        # Optionally, check database to see if we need to log REMOVED events, 
        # but for simplicity, just acknowledge no connected devices.
        conn.close()
        return "No USB devices connected."
        
    messages = []
    
    for device_id, volume_name in connected_usbs:
        serial = f"WIN-{device_id.replace(':', '')}"
        action = "DETECTED"
        device_name = f"Drive {device_id} {volume_name}".strip()
        vendor_id = "REAL"
        product_id = "USB"
        
        # Check if already logged recently to avoid spamming
        c.execute('''SELECT count(*) FROM usb_history WHERE device_name=? AND action=? AND case_id=?''', (device_name, action, case_id))
        if c.fetchone()[0] == 0:
            c.execute('''
                INSERT INTO usb_history (timestamp, device_name, vendor_id, product_id, serial_number, action, case_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (timestamp, device_name, vendor_id, product_id, serial, action, case_id))
            messages.append(f"{action} {device_name}")
        else:
            messages.append(f"ALREADY TRACKING {device_name}")
            
    conn.commit()
    conn.close()
    return "USB Status: " + ", ".join(messages)

if __name__ == "__main__":
    print(monitor_usb())
