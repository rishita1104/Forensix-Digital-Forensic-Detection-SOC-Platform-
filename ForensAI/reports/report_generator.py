import os
import sqlite3
import pandas as pd
import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_data.db')
from analysis.timeline_builder import generate_timeline
from analysis.threat_scoring import update_case_threat_score

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def generate_csv_report(case_id="DF-2026-01"):
    """
    Generates a massive CSV containing the combined timeline and threats for the case.
    """
    out_dir = os.path.join(os.path.dirname(__file__), 'output')
    os.makedirs(out_dir, exist_ok=True)
    
    events = generate_timeline(case_id)
    df = pd.DataFrame(events)
    
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(out_dir, f"Forensix_Report_{case_id}_{timestamp}.csv")
    
    if not df.empty:
        df.to_csv(filepath, index=False)
        return filepath
    return None

def fetch_report_summary(case_id="DF-2026-01"):
    """
    Returns a dictionary summary for generating reports in the UI or exporting manually.
    """
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM alerts WHERE case_id=?", (case_id,))
    alert_count = c.fetchone()[0]
    score = update_case_threat_score(case_id)
    
    summary = {
        "case_id": case_id,
        "threat_score": score,
        "total_alerts": alert_count,
        "exported_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    conn.close()
    return summary

from fpdf import FPDF
import pandas as pd

def generate_pdf_report(case_id="DF-2026-01"):
    """
    Generates a PDF report containing a highly structured summary of the forensic investigation.
    """
    out_dir = os.path.join(os.path.dirname(__file__), 'output')
    os.makedirs(out_dir, exist_ok=True)
    
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(out_dir, f"Forensix_Report_{case_id}_{timestamp}.pdf")
    
    summary = fetch_report_summary(case_id)
    events = generate_timeline(case_id)
    
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    
    # Title
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, txt="Forensix Digital Forensic Report", ln=True, align='C')
    pdf.ln(10)
    
    # Summary Info
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(200, 10, txt=f"Case ID: {summary['case_id']}", ln=True, align='L')
    pdf.cell(200, 10, txt=f"Report Generated: {summary['exported_at']}", ln=True, align='L')
    pdf.cell(200, 10, txt=f"Overall Threat Score: {summary['threat_score']}/100", ln=True, align='L')
    pdf.cell(200, 10, txt=f"Total Alerts Detected: {summary['total_alerts']}", ln=True, align='L')
    pdf.ln(10)
    
    # Evidence Highlights (From Timeline)
    pdf.set_font("Arial", 'B', 14)
    pdf.cell(200, 10, txt="Critical & High Priority Evidence Highlights:", ln=True, align='L')
    pdf.set_font("Arial", size=10)
    
    critical_events = [e for e in events if e['severity'] in ['High', 'Critical']]
    
    if critical_events:
        for event in critical_events[:15]: # Show top 15 critical events in summary
            safe_desc = event['description'].encode('latin-1', 'replace').decode('latin-1')
            pdf.multi_cell(0, 10, txt=f"[{event['timestamp']}] {event['severity']} - {safe_desc}")
    else:
         pdf.cell(200, 10, txt="No Critical or High intensity events recorded.", ln=True, align='L')
            
    pdf.output(filepath)
    return filepath

if __name__ == "__main__":
    fp_csv = generate_csv_report()
    fp_pdf = generate_pdf_report()
    print(f"Report exported to CSV: {fp_csv}")
    print(f"Report exported to PDF: {fp_pdf}")
