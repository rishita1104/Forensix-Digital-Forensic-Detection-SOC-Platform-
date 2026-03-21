import sqlite3
import os
import datetime
import random

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_logs.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def monitor_usb():
    """
    Simulates monitoring of USB devices for a final-year project.
    Real implementation requires OS-specific registry or event log queries.
    """
    conn = get_db_connection()
    c = conn.cursor()
    
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    usb_vendors = [("SanDisk", "Cruzer Blade"), ("Kingston", "DataTraveler"), ("Samsung", "T7 Shield")]
    vendor, product = random.choice(usb_vendors)
    
    vendor_str = str(vendor)
    product_str = str(product)
    
    action = random.choice(["INSERTED", "REMOVED"])
    serial = f"USB{random.randint(1000, 9999)}"
    
    device_name = f"{vendor_str} {product_str}"
    vendor_id = vendor_str[:4].upper()
    product_id = product_str[:4].upper()
    
    c.execute('''
        INSERT INTO usb_history (timestamp, device_name, vendor_id, product_id, serial_number, action)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (timestamp, device_name, vendor_id, product_id, serial, action))
    
    conn.commit()
    conn.close()
    return f"Simulated USB Event: {action} {device_name} (Serial: {serial})"

if __name__ == "__main__":
    print("Running USB monitor...")
    result = monitor_usb()
    print(result)
