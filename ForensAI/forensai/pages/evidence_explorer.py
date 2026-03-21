import streamlit as st
from shared_state import init_state
from utils.theme_config import get_theme

def render():
    init_state()
    T = get_theme(st.session_state.get("theme","dark"))
    
    st.markdown("## 🔍 Evidence Explorer")
    st.caption("Browse and inspect all collected evidence items.")
    if not st.session_state.caseVault:
        st.info("No evidence collected yet. "
            "Go to Evidence Collector to start.")
        return
    for entry in reversed(st.session_state.caseVault):
        with st.expander(
            f"🗂 {entry['case_id']} — {entry['timestamp']}"
        ):
            st.markdown(f"**Items collected:** "
                f"{', '.join(entry['items'])}")
            st.code(f"SHA-256: {entry['sha256']}\n"
                    f"MD5:     {entry['md5']}", language="text")
            if st.button("Add to Active Case",
                         key=f"add_{entry['case_id']}"):
                st.session_state.activeCaseId = entry['case_id']
                st.success(f"Added to case {entry['case_id']}")
