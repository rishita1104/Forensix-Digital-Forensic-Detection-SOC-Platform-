import streamlit as st, pandas as pd
from shared_state import init_state
from datetime import datetime, timedelta
import random
from utils.theme_config import get_theme

def render():
    init_state()
    T = get_theme(st.session_state.get("theme","dark"))
    
    st.markdown("## 📅 Timeline Investigation")
    st.caption("Chronological event reconstruction across all evidence sources.")

    # Auto-generate timeline from caseVault + threatAlerts
    events = []
    for entry in st.session_state.caseVault:
        events.append({"time": entry["timestamp"],
            "event": f"Evidence collected: {', '.join(entry['items'][:2])}...",
            "type": "Evidence", "severity": "INFO"})
    for alert in st.session_state.threatAlerts[:10]:
        events.append({"time": alert["time"],
            "event": alert["msg"], "type": "Alert",
            "severity": alert["level"]})

    if not events:
        # Show sample timeline if no real data yet
        base = datetime.now()
        samples = [
            ("Evidence Collection started", "Evidence", "INFO"),
            ("Port scan detected from 185.220.101.47", "Alert", "CRITICAL"),
            ("rundll32.exe high CPU spike", "Process", "HIGH"),
            ("USB device connected", "Device", "MEDIUM"),
            ("Browser history accessed", "File", "LOW"),
        ]
        for i, (msg, t, sev) in enumerate(samples):
            events.append({
                "time": (base - timedelta(minutes=i*7)).strftime("%H:%M:%S"),
                "event": msg, "type": t, "severity": sev
            })

    COLORS = {
        "CRITICAL": T["critical"],
        "HIGH":     T["high"],
        "MEDIUM":   T["medium"],
        "LOW":      T["low"],
        "INFO":     T["info"]
    }
    for ev in events:
        col1, col2 = st.columns([1, 5])
        with col1:
            st.markdown(
                f'<div style="color:{T["text_mut"]}; font-family:monospace; margin-top:5px;">'
                f'{ev["time"]}</div>', unsafe_allow_html=True)
        with col2:
            st.markdown(
                f'<span style="color:{COLORS.get(ev["severity"], "#fff")};">● </span>'
                f'<strong style="color:{T["text"]};">{ev["event"]}</strong>'
                f'<span style="margin-left:10px; font-size:0.8em; padding:2px 6px; border-radius:4px; border:1px solid {T["border"]}; color:{T["text_mut"]};">'
                f'{ev["type"]}</span>',
                unsafe_allow_html=True)
        st.divider()
