import sqlite3
import random
import time
from datetime import datetime, timedelta
import os
import hashlib

DB_PATH = os.path.join(os.path.dirname(__file__), 'database', 'forensic_logs.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def generate_random_time(start_days_ago=30):
    start_time = datetime.now() - timedelta(days=start_days_ago)
    random_seconds = random.randint(0, int(start_days_ago * 24 * 60 * 60))
    return (start_time + timedelta(seconds=random_seconds)).strftime("%Y-%m-%d %H:%M:%S")

def generate_test_data():
    conn = get_db_connection()
    c = conn.cursor()

    users = ["admin", "jsmith", "bwayne", "cclark", "pwatson"]
    ips = [f"192.168.1.{random.randint(2, 254)}" for _ in range(20)] + ["10.0.0.5", "172.16.0.10"]
    malicious_ips = ["185.15.54.12", "45.33.22.11", "91.212.89.55"]
    
    # 1. Login Logs
    print("Generating Login Logs...")
    for _ in range(500):
        t = generate_random_time()
        user = random.choice(users)
        status = random.choices(["SUCCESS", "FAILED"], weights=[0.85, 0.15])[0]
        # Introduce some anomalies (logins at 3 AM)
        if random.random() < 0.05:
            user = "admin"
            status = "FAILED"
            ip = random.choice(malicious_ips)
        else:
            ip = random.choice(ips)
        c.execute('INSERT INTO login_logs (timestamp, username, login_time, status, ip_address) VALUES (?, ?, ?, ?, ?)', 
                  (t, user, t, status, ip))

    # 2. File Activity
    print("Generating File Activity...")
    actions = ["CREATED", "MODIFIED", "DELETED", "ACCESSED", "COPIED"]
    files = ["C:\\Windows\\System32\\cmd.exe", "C:\\Users\\admin\\Documents\\passwords.txt", 
             "D:\\Backup\\archive.zip", "C:\\Temp\\malware_payload.exe", "C:\\Projects\\code.py"]
    for _ in range(800):
        t = generate_random_time()
        file = random.choice(files)
        action = random.choice(actions)
        is_exec = file.endswith(".exe")
        fhash = hashlib.md5(file.encode()).hexdigest() if random.random() > 0.5 else ""
        # Simulate mass copy
        if random.random() < 0.02:
            action = "COPIED"
            for _ in range(20):
                c.execute('INSERT INTO file_activity (timestamp, file_path, action, is_executable, file_hash) VALUES (?, ?, ?, ?, ?)', 
                          (t, file, action, is_exec, fhash))
        else:
            c.execute('INSERT INTO file_activity (timestamp, file_path, action, is_executable, file_hash) VALUES (?, ?, ?, ?, ?)', 
                      (t, file, action, is_exec, fhash))

    # 3. USB History
    print("Generating USB History...")
    usb_vendors = [("SanDisk", "Cruzer Blade"), ("Kingston", "DataTraveler"), ("Samsung", "T7 Shield"), ("Unknown", "RubberDucky")]
    for _ in range(50):
        t = generate_random_time()
        vendor, product = random.choice(usb_vendors)
        
        vendor_str = str(vendor)
        product_str = str(product)
        
        action = random.choice(["INSERTED", "REMOVED"])
        serial = f"USB{random.randint(1000, 9999)}"
        c.execute('INSERT INTO usb_history (timestamp, device_name, vendor_id, product_id, serial_number, action) VALUES (?, ?, ?, ?, ?, ?)',
                  (t, f"{vendor_str} {product_str}", vendor_str[:4].upper(), product_str[:4].upper(), serial, action))

    # 4. Network Packets
    print("Generating Network Packets...")
    protocols = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS"]
    for _ in range(1000):
        t = generate_random_time()
        src = random.choice(ips)
        dst = random.choice(ips + malicious_ips + ["8.8.8.8", "1.1.1.1"])
        sport = random.randint(1024, 65535)
        dport = random.choice([80, 443, 22, 21, 3389, random.randint(1024, 65535)])
        proto = random.choice(protocols)
        size = random.randint(40, 1500)
        
        # Simulate port scan
        if random.random() < 0.03:
            src = random.choice(malicious_ips)
            for p in range(20, 100):
                c.execute('INSERT INTO network_packets (timestamp, source_ip, dest_ip, source_port, dest_port, protocol, packet_size) VALUES (?, ?, ?, ?, ?, ?, ?)',
                          (t, src, dst, sport, p, "TCP", 64))
        else:
            c.execute('INSERT INTO network_packets (timestamp, source_ip, dest_ip, source_port, dest_port, protocol, packet_size) VALUES (?, ?, ?, ?, ?, ?, ?)',
                      (t, src, dst, sport, dport, proto, size))

    conn.commit()
    conn.close()
    print("Random test data generated successfully!")

if __name__ == "__main__":
    generate_test_data()
