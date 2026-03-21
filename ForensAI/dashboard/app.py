import streamlit as st
import pandas as pd
import sqlite3
import os
import sys
import time
import random
import plotly.express as px
import plotly.graph_objects as go

# Add Forensix project root to Python path so local modules like 'dashboard' and 'analysis' resolve correctly
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.append(PROJECT_ROOT)

# Ensure existing imports work
try:
    from dashboard.charts import create_dynamic_threat_gauge, create_network_graph, create_timeline_chart
    from dashboard.alerts import render_threat_alerts
    from analysis.threat_scoring import update_case_threat_score, analyze_threats
    from analysis.timeline_builder import generate_timeline
    from analysis.anomaly_detection import detect_anomalies
    from analysis.yara_scanner import scan_files_with_yara
    from reports.report_generator import generate_pdf_report
    from dashboard.network_monitor import render_network_monitor
except ImportError:
    # Defining fallback stubs if imports fail during testing
    def create_dynamic_threat_gauge(high, med, crit): return "Gauge Error"
    def create_network_graph(df): return go.Figure()
    def create_timeline_chart(events): return go.Figure()
    def render_threat_alerts(df): st.warning("Alerts rendering unavailable.")
    def update_case_threat_score(case_id): return 50
    def analyze_threats(case_id): return 0
    def generate_timeline(case_id): return []
    def detect_anomalies(case_id): return 0
    def scan_files_with_yara(case_id): return 0
    def generate_pdf_report(case_id): return "report.pdf"
    def render_network_monitor(): st.error("Live Network Monitor module failed to load.")

st.set_page_config(page_title="Forensix SOC Dashboard", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

# --- 12. Theme Management & Dashboard Animations ---
LIGHT_THEME_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600;700&display=swap');
    
    .stApp { background: linear-gradient(135deg, #f0f4f8 0%, #d9e2ec 100%); color: #102a43; font-family: 'Inter', sans-serif; }
    [data-testid="stSidebar"] { background: rgba(255, 255, 255, 0.85); backdrop-filter: blur(10px); border-right: 1px solid rgba(209, 216, 224, 0.5); box-shadow: 4px 0 15px rgba(0,0,0,0.03); }
    h1, h2, h3, h4, .st-emotion-cache-10trblm { font-family: 'Inter', sans-serif !important; color: #243b53 !important; font-weight: 700; letter-spacing: -0.5px; }
    h1 { background: -webkit-linear-gradient(45deg, #0f52ba, #1e90ff); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
    .threat-critical { color: #d64545; font-weight: bold; background: rgba(214, 69, 69, 0.1); padding: 4px 8px; border-radius: 6px; display: inline-block; border: 1px solid rgba(214, 69, 69, 0.3); }
    .threat-high { color: #d97706; background: rgba(217, 119, 6, 0.1); padding: 4px 8px; border-radius: 6px; display: inline-block; border: 1px solid rgba(217, 119, 6, 0.3); }
    .threat-low { color: #10b981; background: rgba(16, 185, 129, 0.1); padding: 4px 8px; border-radius: 6px; display: inline-block; border: 1px solid rgba(16, 185, 129, 0.3); }
    div[data-testid="metric-container"] { background: rgba(255, 255, 255, 0.7); backdrop-filter: blur(8px); border: 1px solid rgba(255, 255, 255, 0.4); border-radius: 12px; padding: 5% 5% 5% 10%; box-shadow: 0 4px 20px rgba(0,0,0,0.05); border-left: 4px solid #3b82f6; transition: all 0.3s cubic-bezier(0.25, 0.8, 0.25, 1); }
    div[data-testid="metric-container"]:hover { transform: translateY(-5px); box-shadow: 0 10px 25px rgba(0,0,0,0.1); background: rgba(255, 255, 255, 0.9); }
    [data-testid="stMetricValue"] { font-family: 'Inter', sans-serif !important; color: #102a43 !important; font-weight: 700; font-size: 2.2rem; }
    hr { border-color: rgba(226, 232, 240, 0.8); }
    .custom-card { font-family: 'Inter', sans-serif; background: rgba(255, 255, 255, 0.8); backdrop-filter: blur(12px); padding: 24px; border-radius: 12px; border: 1px solid rgba(255, 255, 255, 0.5); box-shadow: 0 8px 32px rgba(31, 38, 135, 0.07); transition: transform 0.3s ease; }
    .custom-card:hover { transform: translateY(-3px); }
    .custom-card-text { font-size: 1.05em; line-height: 1.6; color: #486581; }
    .stButton>button { border-radius: 8px; font-weight: 600; transition: all 0.2s ease; background: #ffffff; border: 1px solid #e2e8f0; }
    .stButton>button:hover { border-color: #3b82f6; color: #3b82f6; transform: translateY(-1px); box-shadow: 0 4px 12px rgba(59, 130, 246, 0.15); }
</style>
"""

DARK_THEME_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;700&family=JetBrains+Mono:wght@400;500&display=swap');
    
    .stApp { background: #0b0e14; color: #f8fafc; font-family: 'Outfit', sans-serif; }
    [data-testid="stSidebar"] { background: rgba(22, 27, 34, 0.7); backdrop-filter: blur(16px); border-right: 1px solid rgba(0, 212, 255, 0.2); box-shadow: 4px 0 20px rgba(0,0,0,0.5); }
    h1, h2, h3, h4, .st-emotion-cache-10trblm { font-family: 'Outfit', sans-serif !important; color: #e2e8f0 !important; font-weight: 700; letter-spacing: 0.5px; }
    h1 { background: -webkit-linear-gradient(45deg, #00d4ff, #39ff14); -webkit-background-clip: text; -webkit-text-fill-color: transparent; text-shadow: 0 0 30px rgba(0, 212, 255, 0.2); }
    
    /* Header Heartbeat Animation */
    @keyframes heartbeat {
        0% { transform: scale(1); }
        10% { transform: scale(1.1); }
        20% { transform: scale(1); }
        30% { transform: scale(1.1); }
        40% { transform: scale(1); }
        100% { transform: scale(1); }
    }
    .heartbeat-icon { display: inline-block; animation: heartbeat 2s infinite; color: #39ff14; }

    @keyframes pulse-glow { 0% { transform: scale(1); box-shadow: 0 0 10px rgba(239, 68, 68, 0.4); } 50% { transform: scale(1.02); box-shadow: 0 0 20px rgba(239, 68, 68, 0.7); } 100% { transform: scale(1); box-shadow: 0 0 10px rgba(239, 68, 68, 0.4); } }
    .threat-critical { color: #ff3b3b; animation: pulse-glow 2s infinite; font-weight: bold; display: inline-block; background: rgba(153, 27, 27, 0.3); border: 1px solid rgba(239, 68, 68, 0.5); padding: 4px 8px; border-radius: 6px; box-shadow: 0 0 15px rgba(220, 38, 38, 0.3); }
    .threat-high { color: #fcd34d; background: rgba(146, 64, 14, 0.3); border: 1px solid rgba(245, 158, 11, 0.5); padding: 4px 8px; border-radius: 6px; }
    .threat-low { color: #39ff14; background: rgba(57, 255, 20, 0.1); border: 1px solid rgba(57, 255, 20, 0.3); padding: 4px 8px; border-radius: 6px; }
    
    div[data-testid="metric-container"] { background: rgba(22, 27, 34, 0.8); backdrop-filter: blur(12px); border: 1px solid rgba(0, 212, 255, 0.3); border-radius: 12px; padding: 5% 5% 5% 10%; box-shadow: 0 8px 32px rgba(0,0,0,0.6); border-left: 4px solid #00d4ff; transition: all 0.3s cubic-bezier(0.25, 0.8, 0.25, 1); position: relative; overflow: hidden; }
    div[data-testid="metric-container"]::before { content: ''; position: absolute; top: 0; left: -100%; width: 50%; height: 100%; background: linear-gradient(to right, transparent, rgba(0,212,255,0.1), transparent); transform: skewX(-20deg); transition: all 0.5s ease; }
    div[data-testid="metric-container"]:hover::before { left: 150%; }
    div[data-testid="metric-container"]:hover { transform: translateY(-5px); box-shadow: 0 12px 40px rgba(0,0,0,0.8); border-color: rgba(0, 212, 255, 0.7); }
    [data-testid="stMetricValue"] { font-family: 'JetBrains Mono', monospace !important; color: #00d4ff !important; font-weight: 500; font-size: 2.2rem; text-shadow: 0 0 15px rgba(0,212,255,0.3); }
    hr { border-color: rgba(51, 65, 85, 0.6); }
    
    /* Glassmorphism Cards */
    .custom-card { font-family: 'Outfit'; background: rgba(22, 27, 34, 0.8); backdrop-filter: blur(16px); padding: 24px; border-radius: 12px; border: 1px solid rgba(0, 212, 255, 0.2); box-shadow: 0 8px 32px rgba(0,0,0,0.6); transition: transform 0.3s ease, border-color 0.3s ease; }
    .custom-card:hover { transform: translateY(-3px); border-color: rgba(0, 212, 255, 0.5); box-shadow: 0 12px 40px rgba(0,0,0,0.8), 0 0 20px rgba(0,212,255,0.2); }
    .custom-card-text { font-size: 1.05em; line-height: 1.6; color: #94a3b8; }
    
    .stButton>button { border-radius: 8px; font-weight: 500; font-family: 'Outfit'; transition: all 0.2s ease; background: rgba(22, 27, 34, 0.8); border: 1px solid rgba(0, 212, 255, 0.5); color: #00d4ff; }
    .stButton>button:hover { border-color: #39ff14; color: #39ff14; transform: translateY(-2px); box-shadow: 0 0 15px rgba(57, 255, 20, 0.3); background: rgba(22, 27, 34, 1); }
    
    /* Search Dataframes */
    [data-testid="stDataFrame"] { border-radius: 8px; overflow: hidden; border: 1px solid rgba(0, 212, 255, 0.2); }
</style>
"""

if 'theme' not in st.session_state:
    st.session_state.theme = 'Dark Mode'

if st.session_state.theme == 'Light Mode':
    st.markdown(LIGHT_THEME_CSS, unsafe_allow_html=True)
else:
    st.markdown(DARK_THEME_CSS, unsafe_allow_html=True)

# --- Database & State Setup ---
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_data.db')

if 'case_id' not in st.session_state:
    st.session_state.case_id = "DF-2026-01"

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def fetch_table_data(table_name, limit=100):
    conn = get_db_connection()
    try:
        df = pd.read_sql_query(f"SELECT * FROM {table_name} WHERE case_id='{st.session_state.case_id}' ORDER BY timestamp DESC LIMIT {limit}", conn)
    except Exception:
        df = pd.DataFrame()
    conn.close()
    return df

# Helper to mock data if db is empty during testing
def get_mock_network_data():
    return pd.DataFrame({
        'Source_IP': ['192.168.1.10', '192.168.1.10', '192.168.1.12', '10.0.0.5'],
        'Dest_IP': ['8.8.4.4 (US - Suspicious Comm)', '5.2.73.109 (Netherlands)', '192.168.1.255', '8.8.8.8'],
        'Protocol': ['TCP', 'HTTPS', 'UDP', 'DNS'],
        'Threat_Score': [95, 80, 20, 5],
        'Lat': [38.90, 52.36, None, None],
        'Lon': [-77.03, 4.90, None, None]
    })

def main():
    st.sidebar.markdown("<h2 style='text-align: center;'>FORENSIX</h2><p style='text-align:center; color:#00ffc6;'>SOC DASHBOARD</p>", unsafe_allow_html=True)
    st.sidebar.markdown("---")
    
    # Theme Toggle
    theme_choice = st.sidebar.radio("UI Theme", ["Light Mode", "Dark Mode"], index=0 if st.session_state.theme == "Light Mode" else 1)
    if theme_choice != st.session_state.theme:
        st.session_state.theme = theme_choice
        st.rerun()
        
    st.sidebar.markdown("---")
    
    # --- 16. 8 Main Pages Navigation ---
    menu = st.sidebar.radio(
        "INVESTIGATION MODULES",
        [
            "1. SOC Overview Dashboard",
            "2. Evidence Collector",
            "3. Threat Analysis",
            "4. Network Monitor",
            "5. Timeline Investigation",
            "6. Evidence Explorer",
            "7. Case Manager",
            "8. Report Generator"
        ]
    )
    
    st.sidebar.markdown("---")
    
    # --- 14. Quick Action Buttons ---
    st.sidebar.subheader("⚡ Quick Actions")
    if st.sidebar.button("▶ Start Evidence Collection", use_container_width=True):
        st.sidebar.success("Collection initiated...")
    if st.sidebar.button("🔍 Run Threat Analysis", use_container_width=True):
        st.sidebar.success("Threat Scan running...")
    if st.sidebar.button("📡 Monitor Network", use_container_width=True):
        st.sidebar.success("Live capture started...")
    
    st.sidebar.markdown("---")
    st.sidebar.success(f"**Active Case:** {st.session_state.case_id}")

    # ==========================================
    # PAGE 1: SOC OVERVIEW DASHBOARD
    # ==========================================
    if menu == "1. SOC Overview Dashboard":
        # Multi-Panel SOC Dashboard Layout
        st.markdown("<h1 style='text-align: center; border-bottom: 2px solid #39ff14; padding-bottom: 10px;'>CYBER FORENSICS SOC DASHBOARD <span class='heartbeat-icon'>💓</span></h1>", unsafe_allow_html=True)
        
        import psutil
        
        cpu_usage = psutil.cpu_percent(interval=None)
        ram_usage = psutil.virtual_memory().percent
        process_count = len(psutil.pids())
        
        try:
            score = update_case_threat_score(st.session_state.case_id)
        except:
            score = 25  # Base healthy risk
            
        if cpu_usage > 85 or ram_usage > 90:
            score = max(score, 80)
            
        alerts_df = fetch_table_data("alerts")
        alerts_json = alerts_df.to_json(orient="records") if not alerts_df.empty else "[]"
        
        has_critical = False
        if not alerts_df.empty:
            has_critical = 'critical' in alerts_df['severity'].str.lower().values
            
        try:
            from dashboard.soc_html import generate_soc_overview_html
            import streamlit.components.v1 as components
            
            html_payload = generate_soc_overview_html(
                cpu_usage, ram_usage, process_count, 
                len(alerts_df) if not alerts_df.empty else 0, 
                has_critical, alerts_json
            )
            components.html(html_payload, height=850, scrolling=True)
        except Exception as e:
            st.error(f"Failed to load SOC Frontend: {e}")

    # ==========================================
    # PAGE 2: EVIDENCE COLLECTOR
    # ==========================================
    elif menu == "2. Evidence Collector":
        st.header("Active Evidence Collection")
        st.markdown("Initiate secure acquisition of volatile memory, logs, and state.")
        
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("#### Volatile Data")
            netstat = st.checkbox("Network Connections (netstat)", value=True)
            procs = st.checkbox("Running Processes", value=True)
            arp = st.checkbox("ARP Cache", value=True)
        with col2:
            st.markdown("#### Non-Volatile Data")
            evtx = st.checkbox("Windows Event Logs", value=True)
            usb = st.checkbox("USB Artifacts (Registry)", value=True)
            browser = st.checkbox("Browser Forensics", value=True)
            
        if st.button("Collect Selected Evidence", type="primary"):
            selected_items = []
            if netstat: selected_items.append("Network Connections")
            if procs: selected_items.append("Running Processes")
            if arp: selected_items.append("ARP Cache")
            if evtx: selected_items.append("Windows Event Logs")
            if usb: selected_items.append("USB Artifacts")
            if browser: selected_items.append("Browser Forensics")
            
            if len(selected_items) == 0:
                st.warning("Please select at least one artifact to collect.")
            else:
                try:
                    from dashboard.evidence_html import generate_evidence_html
                    import streamlit.components.v1 as components
                    st.info("Acquiring evidence securely...")
                    components.html(generate_evidence_html(selected_items), height=500, scrolling=True)
                except Exception as e:
                    st.error(f"Failed to load Evidence Hashing Module: {e}")

    # ==========================================
    # PAGE 3: THREAT ANALYSIS
    # ==========================================
    elif menu == "3. Threat Analysis":
        st.header("Heuristic & ML Threat Analysis")
        # --- 7. Suspicious Process Monitor ---
        st.markdown("### 🦠 Top Suspicious Running Processes")
        st.markdown("""
        <style>
        .tooltip { position: relative; display: inline-block; cursor: help; }
        .tooltip .tooltiptext { visibility: hidden; width: 220px; background-color: #1e293b; color: #00d4ff; text-align: center; border-radius: 6px; padding: 5px; position: absolute; z-index: 1; bottom: 125%; left: 50%; margin-left: -110px; opacity: 0; transition: opacity 0.3s; border: 1px solid #00d4ff; font-family: 'Outfit'; font-size: 0.85em; }
        .tooltip:hover .tooltiptext { visibility: visible; opacity: 1; }
        .ai-badge { background: rgba(57, 255, 20, 0.15); color: #39ff14; padding: 2px 6px; border-radius: 4px; font-size: 0.8em; border: 1px solid #39ff14; margin-left: 10px; }
        .risk-crit { color: #ff3b3b; font-weight: bold; }
        .risk-high { color: #fcd34d; font-weight: bold; }
        </style>
        """, unsafe_allow_html=True)
        try:
            from dashboard.threat_html import generate_threat_analysis_html
            import streamlit.components.v1 as components
            components.html(generate_threat_analysis_html(), height=420)
        except Exception as e:
            st.error(f"Failed to load Threat Analysis Module: {e}")
            
        st.markdown("#### Quick Isolation Actions")
        c1, c2, c3 = st.columns([1,1,2])
        with c1: st.button("Kill Process", type="primary")
        with c2: st.button("Suspend Thread")
        with c3: st.button("Dump Memory Map")

    # ==========================================
    # PAGE 4: NETWORK MONITOR
    # ==========================================
    elif menu == "4. Network Monitor":
        render_network_monitor()

    # ==========================================
    # PAGE 5: TIMELINE INVESTIGATION
    # ==========================================
    elif menu == "5. Timeline Investigation":
        st.header("Visual Attack Timeline")
        st.markdown("Reconstruct the attack story chronologically.")
        
        # --- 4. Visual Attack Timeline ---
        st.markdown("""
        <div class="custom-card">
            <div style="display: flex; justify-content: space-between; align-items: center; color: #2980b9; font-weight: bold;">
                <span>🔑 Login Log</span> ➜ 
                <span>💾 Access</span> ➜ 
                <span>📂 Files Copied</span> ➜ 
                <span style="color:#c0392b">🦠 Unknown Execution</span> ➜ 
                <span style="color:#d35400">🌐 IP Connection</span>
            </div>
            <div style="display: flex; justify-content: space-between; margin-top: 10px; color: #7f8c8d;">
                <span>10:01:23</span>
                <span>10:04:12</span>
                <span>10:05:00</span>
                <span>10:06:45</span>
                <span>10:08:11</span>
            </div>
        </div>
        """, unsafe_allow_html=True)
        st.markdown("<br>", unsafe_allow_html=True)
        
        try:
            events = generate_timeline(st.session_state.case_id)
            if events:
                fig = create_timeline_chart(events)
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("Insufficient data to plot dynamic timeline.")
        except:
             st.info("Interactive Timeline Chart rendering placeholder.")

    # ==========================================
    # PAGE 6: EVIDENCE EXPLORER
    # ==========================================
    elif menu == "6. Evidence Explorer":
        # --- 9. Investigation Workspace & 3. Interactive Evidence Explorer ---
        st.header("Investigation Workspace: Evidence Explorer")
        st.markdown("Search, filter, and correlate vast amounts of forensic data in real-time.")
        
        scol1, scol2, scol3 = st.columns([2, 1, 1])
        with scol1:
            search = st.text_input("🔍 Search logs (e.g., powershell, admin, 192.168.1.1)")
        with scol2:
            st.selectbox("Filter by Source", ["All", "File System", "Windows Log", "Hardware", "Task Manager"])
        with scol3:
            st.selectbox("Risk Level", ["All", "Critical", "Suspicious", "Normal"])
            
        mock_table = pd.DataFrame({
            "Evidence Type": ["Login Log", "USB Device", "File Copy", "Process"],
            "Time": ["10:01", "10:04", "10:05", "10:06"],
            "Source": ["Windows Log", "Hardware", "File System", "Task Manager"],
            "Status": ["Normal", "Suspicious", "Suspicious", "Critical"]
        })
        
        if search:
            mock_table = mock_table[mock_table.apply(lambda row: row.astype(str).str.contains(search, case=False).any(), axis=1)]
            
        st.dataframe(mock_table, use_container_width=True)

    # ==========================================
    # PAGE 7: CASE MANAGER
    # ==========================================
    elif menu == "7. Case Manager":
        # --- 10. Case Management Dashboard ---
        st.header("Forensic Case Management")
        
        try:
            conn = get_db_connection()
            db_cases = pd.read_sql_query("SELECT id as 'Case ID', status as 'Status', threat_score as 'Threat Score', investigator as 'Investigator', created_at as 'Created At' FROM cases ORDER BY created_at DESC", conn)
            conn.close()
        except:
            db_cases = pd.DataFrame()

        if db_cases.empty:
            db_cases = pd.DataFrame({
                "Case ID": ["DF-2026-01"],
                "Status": ["Investigating"],
                "Threat Score": [78],
                "Investigator": ["Admin"],
                "Created At": ["2026-03-17 10:00:00"]
            })
        
        c1, c2 = st.columns([2, 1])
        with c1:
            st.dataframe(db_cases, use_container_width=True)
        with c2:
            st.subheader("Manage Selected Case")
            selected_mgr_case = st.selectbox("Select case to manage", db_cases['Case ID'].tolist())
            
            if st.button("Load Case Session"):
                st.session_state.case_id = selected_mgr_case
                st.success(f"Switched active case to {selected_mgr_case}. Refreshing data...")
                time.sleep(1)
                st.rerun()

            try:
                combined_df_mgr = pd.DataFrame(generate_timeline(selected_mgr_case))
                if not combined_df_mgr.empty:
                    json_str_mgr = combined_df_mgr.to_json(orient="records")
                    st.download_button("📂 Export Case Archive (JSON)", data=json_str_mgr, file_name=f"archive_{selected_mgr_case}.json", mime="application/json", use_container_width=True)
                else:
                    st.button("📂 Export Case Archive (Empty)", disabled=True, use_container_width=True)
            except:
                st.button("📂 Export Case Archive (Unavailable)", disabled=True, use_container_width=True)
                
            if st.button("🔒 Mark as Closed", use_container_width=True):
                try:
                    conn = get_db_connection()
                    conn.execute("UPDATE cases SET status='Closed' WHERE id=?", (selected_mgr_case,))
                    conn.commit()
                    conn.close()
                    st.success(f"Case {selected_mgr_case} marked as Closed.")
                    time.sleep(1)
                    st.rerun()
                except Exception as e:
                    st.error(f"Failed to update database: {e}")

    # ==========================================
    # PAGE 8: REPORT GENERATOR
    # ==========================================
    elif menu == "8. Report Generator":
        # --- 11. Automated Forensic Report Preview ---
        st.header("Automated Forensic Report")
        
        st.markdown("""
        <div style="background-color: #f8fafc; color: #0f172a; padding: 30px; border-radius: 4px; font-family: 'Helvetica', sans-serif;">
            <h2 style="color: #0f172a; border-bottom: 2px solid #0f172a; padding-bottom: 10px;">DIGITAL FORENSIC REPORT</h2>
            <p><strong>Case ID:</strong> DF-2026-01</p>
            <p><strong>Threat Level:</strong> <span style="color: red; font-weight: bold;">HIGH (78%)</span></p>
            <br>
            <h4>Evidence Collected:</h4>
            <ul>
                <li>Login logs indicating anomalous lateral movement.</li>
                <li>USB activity (SanDisk Cruzer UUID detected).</li>
                <li>Network packets identifying remote command and control.</li>
            </ul>
            <h4>Detected Threats:</h4>
            <ul>
                <li>Suspicious off-hours login</li>
                <li>Data exfiltration via physical media</li>
                <li>Unknown executable execution from temp directory</li>
            </ul>
            <p style="text-align: right; color: #64748b; font-size: 0.8em; margin-top: 50px;">Generated automatically by Forensix Core</p>
        </div>
        """, unsafe_allow_html=True)
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        c1, c2, c3 = st.columns(3)
        with c1:
            try:
                pdf_path = generate_pdf_report(st.session_state.case_id)
                if os.path.exists(pdf_path):
                    with open(pdf_path, "rb") as pdf_file:
                        PDFbyte = pdf_file.read()
                    st.download_button(label="📄 Export to PDF", data=PDFbyte, file_name=os.path.basename(pdf_path), mime='application/octet-stream', use_container_width=True)
                else:
                    st.button("📄 Export to PDF (Unavailable)", disabled=True, use_container_width=True)
            except:
                st.button("📄 Export to PDF (Unavailable)", disabled=True, use_container_width=True)

        with c2:
            try:
                combined_df = pd.DataFrame(generate_timeline(st.session_state.case_id))
                if not combined_df.empty:
                    csv = combined_df.to_csv(index=False)
                    st.download_button("📊 Export to CSV", data=csv, file_name=f"case_{st.session_state.case_id}.csv", mime="text/csv", use_container_width=True)
                else:
                    st.button("📊 Export to CSV (Empty)", disabled=True, use_container_width=True)
            except:
                st.button("📊 Export to CSV (Unavailable)", disabled=True, use_container_width=True)

        with c3:
            try:
                combined_df = pd.DataFrame(generate_timeline(st.session_state.case_id))
                if not combined_df.empty:
                    json_str = combined_df.to_json(orient="records")
                    st.download_button("📥 Export Report (JSON)", data=json_str, file_name=f"case_{st.session_state.case_id}.json", mime="application/json", use_container_width=True)
                else:
                    st.button("📥 Export Report (JSON) (Empty)", disabled=True, use_container_width=True)
            except:
                st.button("📥 Export Report (JSON) (Unavailable)", disabled=True, use_container_width=True)

if __name__ == "__main__":
    main()
