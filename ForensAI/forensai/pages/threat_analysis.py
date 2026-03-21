import streamlit as st
import streamlit.components.v1 as components
from shared_state import init_state
from utils.risk_engine import score_process, get_ai_insight
import json
from utils.theme_config import get_theme

def render():
    init_state()
    T = get_theme(st.session_state.get("theme","dark"))
    procs_json = json.dumps(st.session_state.processList)
    
    rows_html = ""
    for p in st.session_state.processList:
        level, color = score_process(p)
        _, insight = get_ai_insight(p)
        rows_html += f"""
        <tr>
          <td style="border-bottom: 1px solid {T["border"]}; padding: 8px;">{p['name']}</td>
          <td style="border-bottom: 1px solid {T["border"]}; padding: 8px;">{p['pid']}</td>
          <td style="border-bottom: 1px solid {T["border"]}; padding: 8px;">{p['cpu']}%</td>
          <td style="border-bottom: 1px solid {T["border"]}; padding: 8px; color: {color}; font-weight: bold;">{level}</td>
          <td style="border-bottom: 1px solid {T["border"]}; padding: 8px;">{insight}</td>
        </tr>
        """
        
    components.html(f"""
    <style>
      body {{ background-color: transparent; color: {T["text"]}; font-family: sans-serif; }}
      table {{ width: 100%; border-collapse: collapse; background: {T["card"]}; border-radius: 8px; overflow: hidden; }}
      th {{ text-align: left; padding: 10px; border-bottom: 2px solid {T["border"]}; color: {T["accent"]}; }}
      .btn {{ padding: 8px 15px; border: 1px solid {T["accent"]}; border-radius: 4px; background: transparent; color: {T["accent"]}; cursor: pointer; }}
      .btn:hover {{ background: {T["accent"]}; color: {T["bg"]}; }}
      .btn-danger {{ border-color: {T["critical"]}; color: {T["critical"]}; }}
      .btn-danger:hover {{ background: {T["critical"]}; color: #fff; }}
    </style>
    
    <h3 style="color:{T['text']};">🐛 Heuristic & ML Threat Analysis</h3>
    <p style="color: {T["text_mut"]};">Top suspicious running processes</p>
    
    <table>
      <tr>
        <th>Live Process Name</th>
        <th>PID</th>
        <th>CPU %</th>
        <th>Live Risk Level</th>
        <th>AI Insight</th>
      </tr>
      {rows_html}
    </table>

    <div style="margin-top: 20px; display: flex; gap: 10px;">
      <button class="btn btn-danger">Kill Process</button>
      <button class="btn">Suspend Thread</button>
      <button class="btn">Dump Memory Map</button>
    </div>
    """, height=560, scrolling=True)
