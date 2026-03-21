import streamlit as st
from utils.theme_config import get_theme, inject_global_css
from shared_state import init_state, refresh_system_metrics
from pages import (
    soc_dashboard, evidence_collector, threat_analysis,
    network_monitor, timeline, evidence_explorer,
    case_manager, report_generator
)

st.set_page_config(
    page_title="FORENSIX — SOC Dashboard",
    layout="wide",
    initial_sidebar_state="expanded"
)

T = get_theme(st.session_state.get("theme", "dark"))
st.markdown(inject_global_css(T), unsafe_allow_html=True)

init_state()
refresh_system_metrics()

with st.sidebar:
    st.markdown(
        f'<p style="color:{T["accent"]};font-weight:700;'
        f'font-size:16px;margin-bottom:2px">FORENSIX</p>',
        unsafe_allow_html=True
    )
    st.markdown(
        f'<p style="color:{T["accent"]};font-size:11px;'
        f'margin-top:-8px;letter-spacing:1px">'
        f'SOC DASHBOARD</p>',
        unsafe_allow_html=True
    )
    st.divider()

    # ── Theme toggle ───────────────────────────────────────
    st.markdown(
        f'<p style="color:{T["text_mut"]};font-size:11px;'
        f'letter-spacing:1px">UI THEME</p>',
        unsafe_allow_html=True
    )
    theme_choice = st.radio(
        "", ["Light Mode", "Dark Mode"],
        index=0 if st.session_state.get(
            "theme","dark")=="light" else 1,
        key="theme_radio",
        label_visibility="collapsed"
    )
    new_theme = "light" if theme_choice=="Light Mode" else "dark"

    # If theme changed → update state and rerun so
    # inject_global_css fires immediately with new colors
    if new_theme != st.session_state.get("theme","dark"):
        st.session_state.theme = new_theme
        st.rerun()

    st.divider()
    st.markdown(
        f'<p style="color:{T["text_mut"]};font-size:11px;'
        f'letter-spacing:1px">INVESTIGATION MODULES</p>',
        unsafe_allow_html=True
    )
    module = st.radio("", [
        "SOC Overview Dashboard",
        "Evidence Collector",
        "Threat Analysis",
        "Network Monitor",
        "Timeline Investigation",
        "Evidence Explorer",
        "Case Manager",
        "Report Generator",
    ], key="current_module",
       label_visibility="collapsed")
    st.session_state.currentModule = module
    st.divider()

    st.markdown(
        f'<b style="color:{T["text"]}">⚡ Quick Actions</b>',
        unsafe_allow_html=True
    )
    if st.button("► Start Evidence Collection",
                 use_container_width=True):
        st.session_state.currentModule = "Evidence Collector"
        st.rerun()

T = get_theme(st.session_state.get("theme","dark"))
st.markdown(inject_global_css(T), unsafe_allow_html=True)

PAGES = {
    "SOC Overview Dashboard":  soc_dashboard.render,
    "Evidence Collector":      evidence_collector.render,
    "Threat Analysis":         threat_analysis.render,
    "Network Monitor":         network_monitor.render,
    "Timeline Investigation":  timeline.render,
    "Evidence Explorer":       evidence_explorer.render,
    "Case Manager":            case_manager.render,
    "Report Generator":        report_generator.render,
}
PAGES[st.session_state.currentModule]()
