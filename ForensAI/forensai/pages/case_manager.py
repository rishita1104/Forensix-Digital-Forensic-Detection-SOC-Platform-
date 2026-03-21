import streamlit as st
from shared_state import init_state
from datetime import datetime
from utils.theme_config import get_theme

def render():
    init_state()
    T = get_theme(st.session_state.get("theme","dark"))
    
    st.markdown("## 📁 Case Manager")
    st.caption("Manage investigation cases and link evidence.")
    col1, col2 = st.columns([2,1])
    with col1:
        case_name = st.text_input("New Case Name",
            placeholder="e.g. Incident-2024-001")
        case_desc = st.text_area("Description", height=80,
            placeholder="Brief description of the incident...")
    with col2:
        severity  = st.selectbox("Severity",
            ["LOW","MEDIUM","HIGH","CRITICAL"])
        analyst   = st.text_input("Analyst Name",
            placeholder="Your name")
    if st.button("Create Case", type="primary"):
        if case_name:
            case = {"id": f"CASE-{len(st.session_state.cases)+1:04d}",
                    "name": case_name, "description": case_desc,
                    "severity": severity, "analyst": analyst,
                    "created": datetime.now().strftime(
                        "%Y-%m-%d %H:%M:%S"),
                    "evidence": st.session_state.caseVault.copy(),
                    "alerts":   st.session_state.threatAlerts[:5],
                    "status": "Open"}
            st.session_state.cases.append(case)
            st.session_state.activeCaseId = case["id"]
            st.success(f"Case {case['id']} created successfully.")
    if st.session_state.cases:
        st.divider()
        st.markdown(f"**{len(st.session_state.cases)} Active Cases**")
        for case in reversed(st.session_state.cases):
            COLORS = {
                "CRITICAL": T["critical"],
                "HIGH":     T["high"],
                "MEDIUM":   T["medium"],
                "LOW":      T["low"]
            }
            c_sz = COLORS[case["severity"]]
            st.markdown(
                f'<div style="background:{T["card"]}; padding:15px; border-radius:8px; border:1px solid {c_sz}; margin-bottom:10px;">'
                f'<strong style="color:{T["accent"]};">{case["id"]}</strong> — <span style="color:{T["text"]}">{case["name"]}</span>  '
                f'<span style="color:{c_sz}; font-size:0.8em; font-weight:bold;">[{case["severity"]}]</span><br>'
                f'<span style="color:{T["text_mut"]}; font-size:0.85em;">{case["created"]}</span><br>'
                f'<div style="margin-top:10px; color:{T["text"]};">{case["description"]}</div>'
                f'</div>',
                unsafe_allow_html=True)
