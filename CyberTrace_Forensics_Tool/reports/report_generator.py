import sqlite3
import pandas as pd
from fpdf import FPDF
import datetime
import os
import json

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_logs.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def generate_pdf_report(score, case_id="CASE-001"):
    conn = get_db_connection()
    df_alerts = pd.read_sql_query("SELECT timestamp, severity, message, source FROM alerts ORDER BY timestamp DESC LIMIT 20", conn)
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM login_logs")
    logins = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM file_activity")
    files = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM network_packets")
    packets = c.fetchone()[0]
    conn.close()

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, txt="CyberTrace Automated Digital Forensics Report", ln=True, align='C')
    pdf.ln(10)
    
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(200, 10, txt=f"Case ID: {case_id}", ln=True)
    pdf.cell(200, 10, txt=f"Date Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True)
    pdf.cell(200, 10, txt=f"Overall Threat Score: {score}/100", ln=True)
    pdf.ln(10)
    
    pdf.set_font("Arial", 'B', 14)
    pdf.cell(200, 10, txt="Evidence Summary", ln=True)
    pdf.set_font("Arial", '', 12)
    pdf.cell(200, 10, txt=f"- Total Login Events Logged: {logins}", ln=True)
    pdf.cell(200, 10, txt=f"- Total File Activities Tracked: {files}", ln=True)
    pdf.cell(200, 10, txt=f"- Total Network Packets Captured: {packets}", ln=True)
    pdf.ln(10)
    
    pdf.set_font("Arial", 'B', 14)
    pdf.cell(200, 10, txt="Top Threats & Anomalies Detected", ln=True)
    pdf.set_font("Arial", '', 10)
    if df_alerts.empty:
        pdf.cell(200, 10, txt="No immediate threats detected.", ln=True)
    else:
        for _, row in df_alerts.iterrows():
            txt = f"[{row['timestamp']}] {row['severity']} - {row['source']}: {row['message']}"
            pdf.multi_cell(0, 10, txt=txt)
            
    pdf.ln(5)
    pdf.set_font("Arial", 'B', 14)
    pdf.cell(200, 10, txt="Recommended Actions", ln=True)
    pdf.set_font("Arial", '', 12)
    if score > 70:
        pdf.cell(200, 10, txt="- Isolate the affected host from the network immediately.", ln=True)
        pdf.cell(200, 10, txt="- Revoke user credentials and force password resets.", ln=True)
        pdf.cell(200, 10, txt="- Run comprehensive antivirus and anti-malware scans.", ln=True)
    elif score > 30:
        pdf.cell(200, 10, txt="- Monitor suspicious accounts for further anomalous activity.", ln=True)
        pdf.cell(200, 10, txt="- Review firewall rules to block suspicious IPs.", ln=True)
    else:
        pdf.cell(200, 10, txt="- Continue normal monitoring procedures.", ln=True)
        
    pdf_path = os.path.join(os.path.dirname(__file__), f"report_{case_id}.pdf")
    pdf.output(pdf_path)
    return pdf_path

def generate_csv_report():
    conn = get_db_connection()
    df = pd.read_sql_query("SELECT * FROM alerts", conn)
    conn.close()
    csv_path = os.path.join(os.path.dirname(__file__), "alerts_export.csv")
    df.to_csv(csv_path, index=False)
    return csv_path

def generate_json_report():
    conn = get_db_connection()
    df = pd.read_sql_query("SELECT * FROM alerts", conn)
    conn.close()
    json_path = os.path.join(os.path.dirname(__file__), "alerts_export.json")
    df.to_json(json_path, orient='records', indent=4)
    return json_path
