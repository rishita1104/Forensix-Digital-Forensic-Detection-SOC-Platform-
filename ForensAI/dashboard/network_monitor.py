import streamlit as st
import pandas as pd
from scapy.all import sniff, IP, TCP, UDP
import threading
import time
import plotly.express as px

# Global packet store and tracking
packet_data = []
ip_count = {}

# Suspicious IPs (demo blacklist)
BLACKLIST_IPS = ["8.8.4.4", "1.1.1.1"]

# Threat detection logic
def analyze_packet(pkt):
    global ip_count
    
    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst
        proto = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "OTHER"

        threat = "LOW"

        # Rule 1: Blacklisted IP
        if dst in BLACKLIST_IPS or src in BLACKLIST_IPS:
            threat = "CRITICAL"

        # Rule 2: Suspicious port (e.g. 4444 used by Metasploit)
        if TCP in pkt and (pkt[TCP].dport == 4444 or pkt[TCP].sport == 4444):
            threat = "HIGH"
            
        # Rule 3: Detect port scanning (SYN packets)
        if TCP in pkt and pkt[TCP].flags == "S":
            threat = "HIGH"

        # Rule 4: Detect DDoS (too many packets from same IP)
        ip_count[src] = ip_count.get(src, 0) + 1
        if ip_count[src] > 50:
            threat = "CRITICAL"

        return {
            "Source IP": src,
            "Destination IP": dst,
            "Protocol": proto,
            "Threat": threat,
            "Time": time.strftime("%H:%M:%S")
        }

# Packet capture thread
def start_sniffing():
    def process(pkt):
        data = analyze_packet(pkt)
        if data:
            packet_data.append(data)
            # Keeping the list size manageable
            if len(packet_data) > 1000:
                packet_data.pop(0)

    # store=False helps prevent memory leaks during continuous sniffing
    sniff(prn=process, store=False)

# UI renderer
def render_network_monitor():
    st.markdown("<h1 style='text-align: center; border-bottom: 2px solid #38bdf8; padding-bottom: 10px;'>📡 Real-Time Network Threat Monitor</h1>", unsafe_allow_html=True)

    if "sniffing" not in st.session_state:
        st.session_state.sniffing = False

    col1, col2 = st.columns(2)

    # Start capture
    with col1:
        if st.button("▶ Start Monitoring", use_container_width=True):
            if not st.session_state.sniffing:
                st.session_state.sniffing = True
                thread = threading.Thread(target=start_sniffing, daemon=True)
                thread.start()
                st.success("Started live packet capture!")

    # Stop capture
    with col2:
        if st.button("⏹ Stop Monitoring", use_container_width=True):
            st.session_state.sniffing = False
            st.warning("Stopped monitoring")

    # Display data via embedded JS Payload
    import streamlit.components.v1 as components
    from dashboard.network_html import generate_network_html
    
    try:
        components.html(generate_network_html(st.session_state.sniffing), height=800, scrolling=True)
    except Exception as e:
        st.error(f"Failed to load Network Monitor JS Module: {e}")
