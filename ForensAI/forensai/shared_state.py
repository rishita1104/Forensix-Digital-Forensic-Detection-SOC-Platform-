# Every module imports from here. No module defines its own state.
import streamlit as st
import psutil, time, random
from datetime import datetime

def init_state():
    """Call at top of every page to ensure state exists."""
    defaults = {
        # Live system metrics
        "liveCPU":          0.0,
        "liveRAM":          0.0,
        "activeProcesses":  0,
        "loggedAlerts":     0,
        "sysRisk":          0,
        "netAnomalyCount":  0,

        # Evidence Collector
        "evidenceCollected":   False,
        "evidenceItems":       [],
        "evidenceHashSHA256":  "",
        "evidenceHashMD5":     "",
        "evidenceTimestamp":   "",
        "caseVault":           [],

        # Threat Analysis
        "processList": [
            {"name":"chrome.exe",     "pid":19556,
             "cpu":12, "elevated":False},
            {"name":"svchost.exe",    "pid":4412,
             "cpu":3,  "elevated":True},
            {"name":"python.exe",     "pid":9272,
             "cpu":8,  "elevated":False},
            {"name":"powershell.exe", "pid":7788,
             "cpu":5,  "elevated":True},
            {"name":"lsass.exe",      "pid":880,
             "cpu":1,  "elevated":True},
            {"name":"rundll32.exe",   "pid":3344,
             "cpu":22, "elevated":False},
        ],

        # Network Monitor
        "packetFeed":       [],
        "threatAlerts":     [],
        "resolvedAlerts":   [],
        "monitoringActive": False,

        # Case Manager
        "cases": [],
        "activeCaseId": None,

        # Timeline
        "timelineEvents": [],

        # Report
        "reportGenerated": False,
        "reportContent":   "",

        # UI
        "theme": "dark",
        "currentModule": "SOC Overview Dashboard",
        "aiInsightText": "No anomalies detected. System nominal.",
        "aiInsightLevel": "STANDBY",
        "aiConfidence": "Standby",
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


def refresh_system_metrics():
    """Update CPU/RAM/processes from psutil."""
    st.session_state.liveCPU = psutil.cpu_percent(interval=0.1)
    st.session_state.liveRAM = psutil.virtual_memory().percent
    st.session_state.activeProcesses = len(psutil.pids())

def compute_sys_risk():
    cpu    = st.session_state.liveCPU
    alerts = st.session_state.loggedAlerts
    net    = st.session_state.netAnomalyCount
    risk = round(
        (cpu / 100) * 30 +
        min(alerts / 50, 1) * 40 +
        min(net / 20, 1) * 30
    )
    st.session_state.sysRisk = risk
    return risk

def get_risk_color(risk):
    if risk >= 86: return "#ef4444"
    if risk >= 61: return "#f97316"
    if risk >= 31: return "#eab308"
    return "#22c55e"

def add_alert(msg, level="HIGH"):
    alert = {
        "id":        len(st.session_state.threatAlerts),
        "msg":       msg,
        "level":     level,
        "time":      datetime.now().strftime("%H:%M:%S"),
        "resolved":  False,
    }
    st.session_state.threatAlerts.insert(0, alert)
    st.session_state.loggedAlerts += 1
    if len(st.session_state.threatAlerts) > 50:
        st.session_state.threatAlerts.pop()

def acknowledge_alert(alert_id):
    for a in st.session_state.threatAlerts:
        if a["id"] == alert_id:
            a["resolved"] = True
            st.session_state.resolvedAlerts.insert(0, {
                **a,
                "resolvedAt": datetime.now().strftime("%H:%M:%S")
            })
    st.session_state.threatAlerts = [
        a for a in st.session_state.threatAlerts
        if not a["resolved"]
    ]
