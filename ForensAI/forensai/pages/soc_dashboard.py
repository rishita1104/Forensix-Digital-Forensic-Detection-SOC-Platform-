import streamlit as st
import streamlit.components.v1 as components
from shared_state import init_state, compute_sys_risk, get_risk_color
from utils.theme_config import get_theme

def render():
    init_state()
    T = get_theme(st.session_state.get("theme","dark"))
    
    cpu    = st.session_state.liveCPU
    ram    = st.session_state.liveRAM
    procs  = st.session_state.activeProcesses
    alerts = st.session_state.loggedAlerts
    risk   = compute_sys_risk()
    color  = get_risk_color(risk)

    # Pass Python values into JS as template variables
    components.html(f"""
    <style>
      body {{ background-color: transparent; color: {T["text"]}; font-family: sans-serif; }}
      .card {{ background: {T["card"]}; padding: 15px; border-radius: 8px; margin-bottom: 10px; border: 1px solid {T["border"]}; }}
      .row {{ display: flex; gap: 10px; }}
      .col {{ flex: 1; }}
      .val {{ font-size: 2em; color: {T["accent"]}; }}
      .pulse {{ color: {color}; }}
    </style>
    
    <div style="text-align:center; padding-bottom: 20px; border-bottom: 2px solid {T["low"]};">
      <h2 style="margin:0; color:{T['text']};">CYBER FORENSICS SOC DASHBOARD</h2>
    </div>

    <div class="row" style="margin-top: 20px;">
      <div class="col card">
        <div style="color: {T["text_mut"]}; font-size: 0.9em;">Live CPU Usage</div>
        <div class="val">{cpu}%</div>
      </div>
      <div class="col card">
        <div style="color: {T["text_mut"]}; font-size: 0.9em;">Live RAM Usage</div>
        <div class="val">{ram}%</div>
      </div>
      <div class="col card">
        <div style="color: {T["text_mut"]}; font-size: 0.9em;">Active Processes</div>
        <div class="val">{procs}</div>
        <div style="font-size: 0.8em; color: {T["low"]};">Live System</div>
      </div>
      <div class="col card">
        <div style="color: {T["text_mut"]}; font-size: 0.9em;">Logged Alerts</div>
        <div class="val">{alerts}</div>
      </div>
    </div>

    <div class="row">
      <div class="col card">
        <h3 style="color:{T['text']};">🎯 Global Threat Level</h3>
        <div style="text-align:center; font-size: 3em; font-weight: bold;" class="pulse">
        {risk}%
        </div>
        <div style="text-align:center; color:{T["text_mut"]};">SYS RISK</div>
      </div>
      <div class="col card" style="flex: 2;">
        <h3 style="color:{T['text']};">🧠 AI Investigation Insight</h3>
        <div style="border-left: 4px solid {T["low"]}; padding-left: 10px;">
          <strong style="color: {T["low"]};">STANDBY — monitoring...</strong>
        </div>
        <p style="color: {T["text_mut"]};">No anomalies detected. System nominal.</p>
        <p style="font-size: 0.8em; color: {T["text_mut"]};">AI Confidence Tracking: Standby</p>
      </div>
    </div>

    <div class="row">
      <div class="col card">
      <h3 style="color:{T['text']};">⚠️ Recent Alerts Panel</h3>
      <div style="color:{T["critical"]}; margin-bottom: 5px;">🚨 Active Threat Alerts</div>
      </div>
      <div class="col card">
      <h3 style="color:{T["low"]};">✅ Action Required</h3>
      </div>
    </div>
    """, height=820, scrolling=True)
