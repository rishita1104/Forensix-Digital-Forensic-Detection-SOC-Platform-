import streamlit as st
import sqlite3
import pandas as pd
import os
import sys

# Add parent dir to path to import modules
sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from dashboard.charts import plot_network_traffic, plot_login_status, plot_file_activity
from analysis.anomaly_detection import detect_anomalies, calculate_threat_score
from analysis.yara_scanner import scan_database_files
from analysis.timeline_builder import build_timeline
from collector.system_logs import collect_running_processes, collect_system_info
from collector.usb_monitor import monitor_usb

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_logs.db')

st.set_page_config(page_title="CyberTrace Forensics", layout="wide", page_icon="🕵️")

# Custom CSS for Colorful Cyberpunk Theme
st.markdown("""
<style>
    .stApp {
        background: linear-gradient(135deg, #0f0c29 0%, #302b63 50%, #24243e 100%);
        color: #ffffff;
    }
    h1, h2, h3 {
        color: #00ffff !important;
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        text-shadow: 0 0 10px rgba(0, 255, 255, 0.5);
    }
    .stMetric {
        background: rgba(255, 255, 255, 0.05);
        border-radius: 12px;
        padding: 15px;
        border-left: 5px solid #ff00ff;
        box-shadow: 0 4px 15px rgba(255, 0, 255, 0.15);
        backdrop-filter: blur(10px);
    }
    .stMetric label {
        color: #a29bfe !important;
        font-weight: bold;
    }
    .stMetric div[data-testid="stMetricValue"] {
        color: #00ffff !important;
        text-shadow: 0 0 8px rgba(0, 255, 255, 0.6);
    }
    div[data-testid="stSidebar"] {
        background: rgba(15, 12, 41, 0.95);
        border-right: 1px solid rgba(255, 0, 255, 0.3);
    }
    .stButton>button {
        background: linear-gradient(90deg, #ff00cc 0%, #3333ff 100%);
        border: none;
        color: white;
        font-weight: bold;
        border-radius: 8px;
        width: 100%;
        transition: all 0.3s ease;
    }
    .stButton>button:hover {
        transform: scale(1.02);
        box-shadow: 0 0 15px rgba(0, 255, 255, 0.5);
        color: white;
    }
    .threat-critical { color: #ff003c; font-weight: bold; }
    .threat-high { color: #ff5e00; font-weight: bold; }
    .threat-medium { color: #ffea00; font-weight: bold; }
    .threat-low { color: #00ff66; font-weight: bold; }
</style>
""", unsafe_allow_html=True)

st.title("🕵️ CyberTrace – Automated Digital Forensics Investigation")

# Sidebar
st.sidebar.header("Navigation")
page = st.sidebar.radio("Go to", ["Home Dashboard", "Evidence Viewer", "Threat Alerts", "Network Activity", "Investigation Timeline", "Report Generator"])

st.sidebar.markdown("---")
st.sidebar.header("Operations")
if st.sidebar.button("Collect Live Evidence"):
    with st.spinner("Collecting system processes..."):
        p_count = collect_running_processes()
        u_msg = monitor_usb()
    st.sidebar.success(f"Collected {p_count} processes. {u_msg}")

if st.sidebar.button("Run Threat Analysis"):
    with st.spinner("Running ML Anomaly Detection and YARA Rules..."):
        anomalies, accuracy = detect_anomalies()
        malware = scan_database_files()
    st.sidebar.success(f"Analysis Complete! Anomalies: {anomalies}, Malware: {malware}")
    st.sidebar.info(f"🧠 ML Model Confidence: {accuracy}%")

def get_db_connection():
    return sqlite3.connect(DB_PATH)

# ======================= HOME DASHBOARD =======================
if page == "Home Dashboard":
    st.header("Executive Summary")
    
    col1, col2, col3, col4, col5 = st.columns(5)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM login_logs")
    logins = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM file_activity")
    files = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM network_packets")
    packets = c.fetchone()[0]
    
    score = calculate_threat_score()
    # Dummy call to get current accuracy for display
    _, accuracy = detect_anomalies()
    
    conn.close()
    
    col1.metric("Total Logins", logins)
    col2.metric("File Ops", files)
    col3.metric("Net Packets", packets)
    col4.metric("Threat Score", f"{score}/100", delta_color="inverse")
    col5.metric("Model Accuracy", f"{accuracy}%")
    
    st.markdown("---")
    st.subheader("System Information")
    sys_info = collect_system_info()
    st.json(sys_info)

# ======================= EVIDENCE VIEWER =======================
elif page == "Evidence Viewer":
    st.header("Raw Evidence Explorer")
    conn = get_db_connection()
    
    tab1, tab2, tab3, tab4 = st.tabs(["Login Logs", "Processes", "File Activity", "USB History"])
    
    with tab1:
        st.dataframe(pd.read_sql_query("SELECT * FROM login_logs ORDER BY timestamp DESC LIMIT 100", conn), use_container_width=True)
    with tab2:
        st.dataframe(pd.read_sql_query("SELECT * FROM processes ORDER BY timestamp DESC LIMIT 100", conn), use_container_width=True)
    with tab3:
        st.dataframe(pd.read_sql_query("SELECT * FROM file_activity ORDER BY timestamp DESC LIMIT 100", conn), use_container_width=True)
    with tab4:
        st.dataframe(pd.read_sql_query("SELECT * FROM usb_history ORDER BY timestamp DESC LIMIT 100", conn), use_container_width=True)
        
    conn.close()

# ======================= THREAT ALERTS =======================
elif page == "Threat Alerts":
    st.header("Active Threat Alerts")
    conn = get_db_connection()
    df = pd.read_sql_query("SELECT timestamp, severity, message, source FROM alerts ORDER BY timestamp DESC", conn)
    conn.close()
    
    if df.empty:
        st.success("No active threats detected.")
    else:
        for _, row in df.iterrows():
            if row['severity'] == "Critical":
                st.error(f"[{row['timestamp']}] CRITICAL - {row['source']}: {row['message']}")
            elif row['severity'] == "High":
                st.warning(f"[{row['timestamp']}] HIGH - {row['source']}: {row['message']}")
            elif row['severity'] == "Medium":
                st.info(f"[{row['timestamp']}] MEDIUM - {row['source']}: {row['message']}")
            else:
                st.success(f"[{row['timestamp']}] LOW - {row['source']}: {row['message']}")

# ======================= NETWORK ACTIVITY =======================
elif page == "Network Activity":
    st.header("Network Traffic Analysis")
    col1, col2 = st.columns(2)
    with col1:
        st.plotly_chart(plot_network_traffic(), use_container_width=True)
    with col2:
        st.plotly_chart(plot_login_status(), use_container_width=True)
        
    st.markdown("---")
    st.plotly_chart(plot_file_activity(), use_container_width=True)

# ======================= INVESTIGATION TIMELINE =======================
elif page == "Investigation Timeline":
    st.header("Chronological Investigation Timeline")
    timeline_df = build_timeline()
    
    if timeline_df.empty:
        st.info("No events found to build a timeline.")
    else:
        st.dataframe(timeline_df, use_container_width=True, height=600)

# ======================= REPORT GENERATOR =======================
elif page == "Report Generator":
    st.header("Automated Forensic Report Generator")
    st.markdown("Generate comprehensive reports based on the collected evidence and analysis.")
    
    score = calculate_threat_score()
    case_id = st.text_input("Enter Case ID:", "CASE-2026-001")
    
    st.subheader("Export Options")
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("Generate PDF Report"):
            with st.spinner("Generating PDF..."):
                from reports.report_generator import generate_pdf_report
                pdf_path = generate_pdf_report(score, case_id)
                with open(pdf_path, "rb") as f:
                    st.download_button("Download PDF", f, file_name=f"CyberTrace_{case_id}.pdf")
    
    with col2:
        if st.button("Generate CSV Export (Alerts)"):
            with st.spinner("Exporting CSV..."):
                from reports.report_generator import generate_csv_report
                csv_path = generate_csv_report()
                with open(csv_path, "rb") as f:
                    st.download_button("Download CSV", f, file_name=f"alerts_{case_id}.csv")
                    
    with col3:
        if st.button("Generate JSON Export (Alerts)"):
            with st.spinner("Exporting JSON..."):
                from reports.report_generator import generate_json_report
                json_path = generate_json_report()
                with open(json_path, "rb") as f:
                    st.download_button("Download JSON", f, file_name=f"alerts_{case_id}.json")

