import sqlite3
import os
import datetime
from scapy.all import sniff, IP, TCP, UDP

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_logs.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def packet_callback(packet):
    """Processes a single captured packet and stores it in the DB."""
    conn = get_db_connection()
    c = conn.cursor()
    
    if IP in packet:
        source_ip = packet[IP].src
        dest_ip = packet[IP].dst
        protocol = "OTHER"
        source_port = 0
        dest_port = 0
        
        if TCP in packet:
            protocol = "TCP"
            source_port = packet[TCP].sport
            dest_port = packet[TCP].dport
        elif UDP in packet:
            protocol = "UDP"
            source_port = packet[UDP].sport
            dest_port = packet[UDP].dport
            
        packet_size = len(packet)
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        c.execute('''
            INSERT INTO network_packets (timestamp, source_ip, dest_ip, source_port, dest_port, protocol, packet_size)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (timestamp, source_ip, dest_ip, source_port, dest_port, protocol, packet_size))
        
        conn.commit()
    conn.close()

def capture_packets(packet_count=10):
    """
    Captures a specified number of network packets.
    Requires administrative privileges to run properly on most systems.
    """
    try:
        # Sniff network packets
        sniff(prn=packet_callback, count=packet_count)
        return packet_count
    except Exception as e:
        print(f"Error capturing packets (May need Admin privileges): {e}")
        return 0

if __name__ == "__main__":
    print("Capturing 10 network packets...")
    captured = capture_packets(10)
    print(f"Captured {captured} packets.")
