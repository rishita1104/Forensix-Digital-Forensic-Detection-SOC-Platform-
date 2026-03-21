import streamlit as st
import pandas as pd

def render_threat_alerts(df_alerts):
    """
    Renders the threat detection panel with color-coded alerts based on severity.
    """
    st.markdown("### 🚨 Active Threat Alerts")
    
    if df_alerts.empty:
        st.success("No active threats detected. System is safe.")
        return

    # Sort by severity (Critical first)
    severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
    df_alerts = df_alerts.copy()
    df_alerts['order'] = df_alerts['severity'].map(severity_order)
    df_alerts = df_alerts.sort_values(by=['order', 'timestamp'], ascending=[True, False]).drop(columns=['order'])

    st.markdown("""
        <style>
        .alert-box {
            padding: 10px;
            border-radius: 5px;
            margin-bottom: 10px;
            font-family: 'Roboto Mono', monospace;
            border-left: 5px solid;
            color: #e5e7eb;
            background-color: #111827;
        }
        .critical { border-color: #ff3b3b; }
        .high { border-color: #ff3b3b; } /* Can use dark orange here if desired */
        .medium { border-color: #facc15; }
        .low { border-color: #00ff9c; }
        </style>
    """, unsafe_allow_html=True)

    for _, row in df_alerts.iterrows():
        sev = str(row['severity']).lower()
        icon = "🔴" if sev in ['critical', 'high'] else ("🟡" if sev == 'medium' else "🟢")
        
        # Apply CSS class
        css_class = "critical" if sev in ['critical', 'high'] else sev
        
        # Determine Resolution Recommendation based on Source or Message
        resolution = "Investigate the event logs and verify user intent."
        if row['source'] == "YARA Scanner":
            resolution = "Isolate the endpoint from the network. Quarantine the flagged file and initiate a full antivirus sweep."
        elif row['source'] == "ML Anomaly Detection":
            resolution = "Investigate the anomalous process. Terminate the process if unverified and review the user account initiating it."
        elif "Port Scan" in row['message'] or row['source'] == "Heuristics" and "IP" in row['message']:
            resolution = "Block the offending IP address at the firewall and close unnecessary exposed ports."
        elif "Mass file copy" in row['message']:
            resolution = "Immediate action required: Suspend user account and restrict network file shares to prevent data exfiltration."
        elif "Suspicious URL" in row['message']:
            resolution = "Block the domain at the DNS/Proxy level. Clear browser cache and run an endpoint sweep."
            
        st.markdown(f"""
            <div class="alert-box {css_class}">
                <strong>{icon} [{row['severity'].upper()}]</strong> - {row['message']}<br>
                <small style="color: #9ca3af;">Source: {row['source']} | Time: {row['timestamp']}</small>
                <hr style="margin-top: 5px; margin-bottom: 5px; border-color: #374151;">
                <span style="color: #60a5fa; font-size: 0.9em;"><strong>Suggested Resolution:</strong> {resolution}</span>
            </div>
        """, unsafe_allow_html=True)
