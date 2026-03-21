import streamlit as st
import streamlit.components.v1 as components
from shared_state import init_state
from utils.hash_utils import generate_hashes
from utils.theme_config import get_theme

def render():
    init_state()
    T = get_theme(st.session_state.get("theme","dark"))
    
    st.markdown("## Active Evidence Collection")
    st.caption("Initiate secure acquisition of volatile memory, logs, and state.")

    EVIDENCE_ITEMS = {
        "Volatile": [
            "Network Connections (netstat)",
            "Running Processes",
            "ARP Cache",
        ],
        "Non-Volatile": [
            "Windows Event Logs",
            "USB Artifacts (Registry)",
            "Browser Forensics",
        ]
    }

    col1, col2 = st.columns(2)
    selected = []
    with col1:
        st.markdown("**Volatile Data**")
        for item in EVIDENCE_ITEMS["Volatile"]:
            if st.checkbox(item, value=True, key=f"ev_{item}"):
                selected.append(item)
    with col2:
        st.markdown("**Non-Volatile Data**")
        for item in EVIDENCE_ITEMS["Non-Volatile"]:
            if st.checkbox(item, value=True, key=f"ev_{item}"):
                selected.append(item)

    if st.button("Collect Selected Evidence",
                 type="primary", use_container_width=False):
        if not selected:
            st.error("Select at least one evidence item.")
        else:
            prog = st.progress(0)
            status = st.empty()
            for i, item in enumerate(selected):
                status.info(f"Collecting: {item}...")
                prog.progress(int((i+1)/len(selected)*0.9))
                import time; time.sleep(0.4)
            status.info(
                "Computing SHA-256 and MD5 hashes "
                "(Chain of Custody)..."
            )
            import time; time.sleep(0.5)
            prog.progress(100)

            # REAL hash generation via Python hashlib
            result = generate_hashes(selected)
            st.session_state.evidenceCollected  = True
            st.session_state.evidenceItems      = selected
            st.session_state.evidenceHashSHA256 = result["sha256"]
            st.session_state.evidenceHashMD5    = result["md5"]
            st.session_state.evidenceTimestamp  = result["timestamp"]
            st.session_state.caseVault.append(result)

            status.success(
                "✅ Evidence safely locked and hashed! "
                "Added to Case Vault."
            )
            st.code(
                f"SHA-256: {result['sha256']}\n"
                f"MD5:     {result['md5']}\n"
                f"Case ID: {result['case_id']}\n"
                f"Time:    {result['timestamp']}",
                language="text"
            )

    if st.session_state.caseVault:
        st.divider()
        st.markdown("**Case Vault** "
            f"({len(st.session_state.caseVault)} collections)")
        for entry in reversed(st.session_state.caseVault[-5:]):
            with st.expander(
                f"{entry['case_id']} — {entry['timestamp']}"
            ):
                st.code(
                    f"Items:   {', '.join(entry['items'])}\n"
                    f"SHA-256: {entry['sha256']}\n"
                    f"MD5:     {entry['md5']}",
                    language="text"
                )
