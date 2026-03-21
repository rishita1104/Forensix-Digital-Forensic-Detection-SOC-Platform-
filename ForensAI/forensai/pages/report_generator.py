import streamlit as st, io
from shared_state import init_state
from utils.theme_config import get_theme, severity_color, severity_bg
from datetime import datetime

def generate_pdf(report_data: dict, theme_mode: str) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors as rc
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer,
        Table, TableStyle, HRFlowable
    )
    from utils.theme_config import get_theme
    import io

    T    = get_theme(theme_mode)
    def c(h): return rc.HexColor(h)

    BG   = c(T["bg"])
    CARD = c(T["card"])
    BDR  = c(T["border"])
    TEXT = c(T["text"])
    MUT  = c(T["text_mut"])
    ACC  = c(T["accent"])
    CRIT = c(T["critical"])
    HIGH = c(T["high"])
    MED  = c(T["medium"])
    LOW  = c(T["low"])
    SEV  = {
        "CRITICAL": CRIT, "HIGH": HIGH,
        "MEDIUM":   MED,  "LOW":  LOW
    }

    # ── FIX: ps() does NOT set textColor in defaults.
    #    Every caller passes textColor explicitly.
    def ps(name, text_color=None, **kw):
        return ParagraphStyle(
            name,
            fontName   = kw.pop("fontName",   "Helvetica"),
            fontSize   = kw.pop("fontSize",   9),
            leading    = kw.pop("leading",    13),
            textColor  = text_color if text_color else TEXT,
            backColor  = BG,
            **kw
        )

    # ── Define all styles using explicit text_color= ──────
    S_TITLE = ps("title",
        text_color  = ACC,
        fontSize    = 20,
        leading     = 26,
        fontName    = "Helvetica-Bold",
        spaceAfter  = 2
    )
    S_SEC = ps("sec",
        text_color  = ACC,
        fontSize    = 12,
        leading     = 16,
        fontName    = "Helvetica-Bold",
        spaceBefore = 12,
        spaceAfter  = 4
    )
    S_BODY = ps("body",
        text_color  = TEXT,
        fontSize    = 9,
        leading     = 13,
        spaceAfter  = 3
    )
    S_MONO = ps("mono",
        text_color  = ACC,
        fontSize    = 8,
        leading     = 12,
        fontName    = "Courier",
        spaceAfter  = 2
    )
    S_MUT = ps("mut",
        text_color  = MUT,
        fontSize    = 8,
        leading     = 11
    )
    S_CTR = ps("ctr",
        text_color  = MUT,
        fontSize    = 8,
        alignment   = 1
    )
    S_HDR_R = ps("hdr_r",
        text_color  = TEXT,
        fontSize    = 11,
        leading     = 16,
        fontName    = "Helvetica-Bold",
        alignment   = 2
    )

    def col_head(i, label):
        return Paragraph(label, ps(
            f"ch{i}",
            text_color = ACC,
            fontSize   = 8,
            fontName   = "Helvetica-Bold"
        ))

    def sev_para(name, level):
        return Paragraph(level, ps(
            name,
            text_color = SEV.get(level, TEXT),
            fontSize   = 8,
            fontName   = "Helvetica-Bold"
        ))

    now    = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    risk   = report_data.get("sysRisk", 0)
    risk_c = (CRIT if risk >= 86 else HIGH if risk >= 61
              else MED if risk >= 31 else LOW)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        rightMargin=18*mm, leftMargin=18*mm,
        topMargin=16*mm,   bottomMargin=16*mm,
        title="FORENSIX Cyber Forensics Report"
    )
    story = []

    # ── Header banner ──────────────────────────────────────
    hd = Table([[
        Paragraph("FORENSIX", S_TITLE),
        Paragraph(
            f"CYBER FORENSICS REPORT<br/>"
            f"<font size='8'>Generated: {now}</font>",
            S_HDR_R
        )
    ]], colWidths=[85*mm, 87*mm])
    hd.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,-1), CARD),
        ("BOX",          (0,0),(-1,-1), 0.5, BDR),
        ("VALIGN",       (0,0),(-1,-1), "MIDDLE"),
        ("LEFTPADDING",  (0,0),(-1,-1), 10),
        ("RIGHTPADDING", (0,0),(-1,-1), 10),
        ("TOPPADDING",   (0,0),(-1,-1), 10),
        ("BOTTOMPADDING",(0,0),(-1,-1), 10),
    ]))
    story += [hd, Spacer(1, 6*mm)]

    # ── Executive Summary ──────────────────────────────────
    story.append(Paragraph("Executive Summary", S_SEC))
    story.append(HRFlowable(
        width="100%", thickness=0.5,
        color=BDR, spaceAfter=4
    ))
    rl_label = ("CRITICAL" if risk >= 86 else
                "HIGH"     if risk >= 61 else
                "MEDIUM"   if risk >= 31 else "LOW")
    sum_rows = [
        [col_head(0,"Metric"),
         col_head(1,"Value"),
         col_head(2,"Status")],
        [Paragraph("System Risk",    S_BODY),
         Paragraph(f"{risk}%",       ps("rv",
             text_color=risk_c, fontSize=9,
             fontName="Helvetica-Bold")),
         sev_para("rs0", rl_label)],
        [Paragraph("Alerts Logged",  S_BODY),
         Paragraph(str(report_data.get("loggedAlerts",0)),
             S_BODY),
         Paragraph("—", S_MUT)],
        [Paragraph("Evidence Collections", S_BODY),
         Paragraph(
             str(len(report_data.get("caseVault",[]))),
             S_BODY),
         Paragraph("—", S_MUT)],
        [Paragraph("Active Cases",   S_BODY),
         Paragraph(
             str(len(report_data.get("cases",[]))),
             S_BODY),
         Paragraph("—", S_MUT)],
        [Paragraph("Analyst",        S_BODY),
         Paragraph(
             report_data.get("analyst","SOC Analyst"),
             S_BODY),
         Paragraph("—", S_MUT)],
    ]
    sum_tbl = Table(sum_rows, colWidths=[80*mm,40*mm,52*mm])
    sum_tbl.setStyle(TableStyle([
        ("BACKGROUND",    (0,0),(-1,0),  CARD),
        ("ROWBACKGROUNDS",(0,1),(-1,-1), [BG, CARD]),
        ("BOX",           (0,0),(-1,-1), 0.5, BDR),
        ("INNERGRID",     (0,0),(-1,-1), 0.2, BDR),
        ("TOPPADDING",    (0,0),(-1,-1), 4),
        ("BOTTOMPADDING", (0,0),(-1,-1), 4),
        ("LEFTPADDING",   (0,0),(-1,-1), 7),
    ]))
    story += [sum_tbl, Spacer(1, 5*mm)]

    # ── Evidence Collected ─────────────────────────────────
    vault = report_data.get("caseVault", [])
    if vault:
        story.append(Paragraph("Evidence Collected", S_SEC))
        story.append(HRFlowable(
            width="100%", thickness=0.5,
            color=BDR, spaceAfter=4
        ))
        for entry in vault:
            ev_rows = [
                [Paragraph("Case ID",   S_MUT),
                 Paragraph(entry.get("case_id","—"),
                     ps("ci", text_color=ACC,
                        fontSize=9,
                        fontName="Helvetica-Bold"))],
                [Paragraph("Time",      S_MUT),
                 Paragraph(
                     entry.get("timestamp","—"), S_BODY)],
                [Paragraph("Items",     S_MUT),
                 Paragraph(
                     ", ".join(entry.get("items",[])),
                     S_BODY)],
                [Paragraph("SHA-256",   S_MUT),
                 Paragraph(
                     entry.get("sha256","—"), S_MONO)],
                [Paragraph("MD5",       S_MUT),
                 Paragraph(
                     entry.get("md5","—"), S_MONO)],
            ]
            ev_tbl = Table(ev_rows,
                           colWidths=[28*mm, 144*mm])
            ev_tbl.setStyle(TableStyle([
                ("BACKGROUND",   (0,0),(-1,-1), CARD),
                ("BOX",          (0,0),(-1,-1), 0.5, BDR),
                ("INNERGRID",    (0,0),(-1,-1), 0.2, BDR),
                ("TOPPADDING",   (0,0),(-1,-1), 4),
                ("BOTTOMPADDING",(0,0),(-1,-1), 4),
                ("LEFTPADDING",  (0,0),(-1,-1), 8),
                ("VALIGN",       (0,0),(-1,-1), "TOP"),
            ]))
            story += [ev_tbl, Spacer(1, 3*mm)]

    # ── Threat Alerts ──────────────────────────────────────
    alerts = report_data.get("threatAlerts", [])
    if alerts:
        story.append(Paragraph("Threat Alerts", S_SEC))
        story.append(HRFlowable(
            width="100%", thickness=0.5,
            color=BDR, spaceAfter=4
        ))
        al_rows = [[
            col_head(0,"Time"),
            col_head(1,"Level"),
            col_head(2,"Message")
        ]]
        for a in alerts[:20]:
            lvl = a.get("level","INFO")
            al_rows.append([
                Paragraph(a.get("time","—"), S_BODY),
                sev_para(f"al{a.get('id',0)}", lvl),
                Paragraph(a.get("msg","—"),   S_BODY),
            ])
        al_tbl = Table(al_rows,
                       colWidths=[25*mm,22*mm,125*mm])
        al_tbl.setStyle(TableStyle([
            ("BACKGROUND",    (0,0),(-1,0),  CARD),
            ("ROWBACKGROUNDS",(0,1),(-1,-1), [BG, CARD]),
            ("BOX",           (0,0),(-1,-1), 0.5, BDR),
            ("INNERGRID",     (0,0),(-1,-1), 0.2, BDR),
            ("TOPPADDING",    (0,0),(-1,-1), 4),
            ("BOTTOMPADDING", (0,0),(-1,-1), 4),
            ("LEFTPADDING",   (0,0),(-1,-1), 6),
            ("VALIGN",        (0,0),(-1,-1), "TOP"),
        ]))
        story += [al_tbl, Spacer(1, 5*mm)]

    # ── Process Risk Summary ───────────────────────────────
    story.append(Paragraph("Process Risk Summary", S_SEC))
    story.append(HRFlowable(
        width="100%", thickness=0.5,
        color=BDR, spaceAfter=4
    ))
    SUSP = ['rundll32','powershell','lsass',
            'mshta','wscript','mimikatz','netcat']
    pr_rows = [[
        col_head(0,"Process"), col_head(1,"PID"),
        col_head(2,"CPU%"),    col_head(3,"Risk"),
        col_head(4,"AI Insight")
    ]]
    for p in report_data.get("processList", []):
        s = 0
        n = p["name"].lower()
        if any(x in n for x in SUSP): s += 60
        if p["cpu"] > 70:              s += 20
        if p.get("elevated", False):   s += 20
        rl = ("CRITICAL" if s >= 70 else
              "HIGH"     if s >= 40 else
              "MEDIUM"   if s >= 20 else "LOW")
        ins = (
            "High CPU DLL — injection risk"
            if "rundll32" in n and p["cpu"] > 15 else
            "Elevated shell — review history"
            if "powershell" in n and p.get("elevated") else
            "Credential store — monitor dumps"
            if "lsass" in n else
            "No anomalies detected"
        )
        pr_rows.append([
            Paragraph(p["name"], ps(
                "pn", text_color=TEXT,
                fontSize=8, fontName="Courier")),
            Paragraph(str(p["pid"]),     S_BODY),
            Paragraph(f"{p['cpu']:.1f}%",S_BODY),
            sev_para(f"prl{p['pid']}", rl),
            Paragraph(ins, ps(
                "pi", text_color=MUT,
                fontSize=7, leading=10)),
        ])
    pr_tbl = Table(pr_rows,
        colWidths=[36*mm,16*mm,16*mm,22*mm,82*mm])
    pr_tbl.setStyle(TableStyle([
        ("BACKGROUND",    (0,0),(-1,0),  CARD),
        ("ROWBACKGROUNDS",(0,1),(-1,-1), [BG, CARD]),
        ("BOX",           (0,0),(-1,-1), 0.5, BDR),
        ("INNERGRID",     (0,0),(-1,-1), 0.2, BDR),
        ("TOPPADDING",    (0,0),(-1,-1), 4),
        ("BOTTOMPADDING", (0,0),(-1,-1), 4),
        ("LEFTPADDING",   (0,0),(-1,-1), 6),
        ("VALIGN",        (0,0),(-1,-1), "TOP"),
    ]))
    story += [pr_tbl, Spacer(1, 6*mm)]

    # ── Footer ─────────────────────────────────────────────
    story.append(HRFlowable(
        width="100%", thickness=0.5,
        color=BDR, spaceAfter=3
    ))
    story.append(Paragraph(
        f"FORENSIX Cyber Forensics Platform  •  "
        f"Report ID: RPT-"
        f"{datetime.now().strftime('%Y%m%d%H%M%S')}  •  "
        f"CONFIDENTIAL",
        S_CTR
    ))

    doc.build(story)
    return buf.getvalue()


def render():
    init_state()
    T = get_theme(st.session_state.get("theme","dark"))

    st.markdown(f"""
    <style>
      .rpt-header{{background:{T['card']};
        border:1px solid {T['border']};
        border-radius:12px;padding:18px 22px;
        margin-bottom:18px;
        display:flex;justify-content:space-between;
        align-items:center}}
      .rpt-title{{font-size:20px;font-weight:700;
        color:{T['accent']};letter-spacing:2px}}
      .rpt-sub{{font-size:11px;color:{T['text_mut']};
        margin-top:3px}}
      .met-grid{{display:grid;
        grid-template-columns:repeat(4,1fr);
        gap:10px;margin-bottom:18px}}
      .met-card{{background:{T['card']};
        border:1px solid {T['border']};
        border-radius:10px;padding:12px 14px;
        text-align:center}}
      .met-val{{font-size:24px;font-weight:700;
        color:{T['accent']}}}
      .met-lbl{{font-size:10px;color:{T['text_mut']};
        text-transform:uppercase;letter-spacing:1px;
        margin-top:3px}}
      .sec-title{{font-size:13px;font-weight:600;
        color:{T['accent']};letter-spacing:1px;
        margin:16px 0 8px;
        border-bottom:1px solid {T['border']};
        padding-bottom:5px}}
      .ev-card{{background:{T['card']};
        border:1px solid {T['border']};
        border-radius:8px;padding:12px 16px;
        margin-bottom:8px}}
      .ev-row{{display:flex;gap:10px;font-size:11.5px;
        margin-bottom:5px;align-items:flex-start}}
      .ev-lbl{{color:{T['text_mut']};min-width:68px;
        font-size:10px;flex-shrink:0;padding-top:1px}}
      .hash{{font-family:'Courier New',monospace;
        font-size:10.5px;color:{T['accent']};
        word-break:break-all}}
      .ptbl{{width:100%;border-collapse:collapse;
        font-size:11.5px}}
      .ptbl th{{color:{T['accent']};padding:8px 10px;
        text-align:left;
        border-bottom:1px solid {T['border']};
        font-size:10px;background:{T['card']}}}
      .ptbl td{{padding:8px 10px;
        border-bottom:1px solid {T['border']};
        color:{T['text']}}}
      .ptbl tr:hover td{{background:{T['card']}}}
      .badge{{padding:2px 8px;border-radius:4px;
        font-size:10px;font-weight:600}}
      .CRITICAL{{background:{T['critical_bg']};
        color:{T['critical']}}}
      .HIGH{{background:{T['high_bg']};color:{T['high']}}}
      .MEDIUM{{background:{T['medium_bg']};
        color:{T['medium']}}}
      .LOW{{background:{T['low_bg']};color:{T['low']}}}
      .al-row{{display:flex;gap:10px;align-items:center;
        padding:7px 10px;border-radius:6px;
        margin-bottom:5px;font-size:11.5px;
        background:{T['card']};
        border:1px solid {T['border']}}}
      .empty-state{{background:{T['card']};
        border:1px solid {T['border']};
        border-radius:12px;padding:48px;
        text-align:center;margin-top:24px}}
      .dl-row{{display:flex;gap:10px;
        margin-bottom:16px;flex-wrap:wrap}}
    </style>
    """, unsafe_allow_html=True)

    st.markdown(f"""
    <div class="rpt-header">
      <div>
        <div class="rpt-title">📄 REPORT GENERATOR</div>
        <div class="rpt-sub">
          Generate and export styled forensic reports
        </div>
      </div>
      <div style="font-size:11px;color:{T['text_mut']}">
        {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
      </div>
    </div>
    """, unsafe_allow_html=True)

    risk   = st.session_state.get("sysRisk",0)
    risk_c = (T["critical"] if risk>=86 else T["high"]
              if risk>=61 else T["medium"] if risk>=31
              else T["low"])
    st.markdown(f"""
    <div class="met-grid">
      <div class="met-card">
        <div class="met-val" style="color:{risk_c}">
          {risk}%</div>
        <div class="met-lbl">System Risk</div>
      </div>
      <div class="met-card">
        <div class="met-val">
          {st.session_state.get("loggedAlerts",0)}</div>
        <div class="met-lbl">Alerts Logged</div>
      </div>
      <div class="met-card">
        <div class="met-val">
          {len(st.session_state.get("caseVault",[]))}</div>
        <div class="met-lbl">Collections</div>
      </div>
      <div class="met-card">
        <div class="met-val">
          {len(st.session_state.get("cases",[]))}</div>
        <div class="met-lbl">Active Cases</div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    gen = st.button("⚡ Generate Report",
                    type="primary")
    if gen:
        st.session_state.reportGenerated = True

    if st.session_state.get("reportGenerated"):
        rd = {
            "sysRisk":      risk,
            "loggedAlerts": st.session_state.get(
                "loggedAlerts",0),
            "caseVault":    st.session_state.get(
                "caseVault",[]),
            "cases":        st.session_state.get("cases",[]),
            "threatAlerts": st.session_state.get(
                "threatAlerts",[]),
            "processList":  st.session_state.get(
                "processList",[]),
        }
        c1,c2,c3 = st.columns(3)
        with c1:
            st.download_button("⬇ Dark PDF",
                data=generate_pdf(rd,"dark"),
                file_name=f"forensix_dark_"
                    f"{datetime.now():%Y%m%d%H%M%S}.pdf",
                mime="application/pdf",
                use_container_width=True)
        with c2:
            st.download_button("⬇ Light PDF",
                data=generate_pdf(rd,"light"),
                file_name=f"forensix_light_"
                    f"{datetime.now():%Y%m%d%H%M%S}.pdf",
                mime="application/pdf",
                use_container_width=True)
        with c3:
            txt = (f"FORENSIX REPORT\n{'='*40}\n"
                f"Risk: {risk}%  "
                f"Alerts: {rd['loggedAlerts']}\n\n")
            for e in rd["caseVault"]:
                txt += (f"Case: {e['case_id']}\n"
                    f"SHA256: {e['sha256']}\n"
                    f"MD5: {e['md5']}\n\n")
            st.download_button("⬇ TXT",
                data=txt,
                file_name=f"forensix_"
                    f"{datetime.now():%Y%m%d%H%M%S}.txt",
                mime="text/plain",
                use_container_width=True)

        st.divider()

        if rd["caseVault"]:
            st.markdown(
                '<div class="sec-title">'
                'EVIDENCE COLLECTED</div>',
                unsafe_allow_html=True)
            for e in rd["caseVault"]:
                st.markdown(f"""
                <div class="ev-card">
                  <div class="ev-row">
                    <span class="ev-lbl">Case ID</span>
                    <span style="color:{T['accent']};
                      font-weight:600">
                      {e.get('case_id','—')}</span>
                  </div>
                  <div class="ev-row">
                    <span class="ev-lbl">Time</span>
                    <span style="color:{T['text']}">
                      {e.get('timestamp','—')}</span>
                  </div>
                  <div class="ev-row">
                    <span class="ev-lbl">Items</span>
                    <span style="color:{T['text']}">
                      {', '.join(e.get('items',[]))}</span>
                  </div>
                  <div class="ev-row">
                    <span class="ev-lbl">SHA-256</span>
                    <span class="hash">
                      {e.get('sha256','—')}</span>
                  </div>
                  <div class="ev-row">
                    <span class="ev-lbl">MD5</span>
                    <span class="hash">
                      {e.get('md5','—')}</span>
                  </div>
                </div>
                """, unsafe_allow_html=True)

        SUSP=['rundll32','powershell','lsass','mshta']
        rows_html=""
        for p in rd["processList"]:
            s=0;n=p["name"].lower()
            if any(x in n for x in SUSP):s+=60
            if p["cpu"]>70:s+=20
            if p.get("elevated",False):s+=20
            rl=("CRITICAL" if s>=70 else "HIGH" if s>=40
                else "MEDIUM" if s>=20 else "LOW")
            ins=("DLL injection risk"
                 if "rundll32" in n and p["cpu"]>15
                 else "Elevated shell"
                 if "powershell" in n
                 else "Cred store monitor"
                 if "lsass" in n else "Nominal")
            rows_html+=f"""
            <tr>
              <td style="font-family:'Courier New',monospace">
                {p['name']}</td>
              <td style="color:{T['text_mut']}">
                {p['pid']}</td>
              <td>{p['cpu']:.1f}%</td>
              <td><span class="badge {rl}">{rl}</span></td>
              <td style="color:{T['text_mut']};
                font-size:11px">{ins}</td>
            </tr>"""
        st.markdown(f"""
        <div class="sec-title">PROCESS RISK SUMMARY</div>
        <table class="ptbl">
          <thead><tr>
            <th>Process</th><th>PID</th><th>CPU%</th>
            <th>Risk</th><th>Insight</th>
          </tr></thead>
          <tbody>{rows_html}</tbody>
        </table>
        """, unsafe_allow_html=True)
    else:
        st.markdown(f"""
        <div class="empty-state">
          <div style="font-size:40px;margin-bottom:10px">
            📄</div>
          <div style="font-size:16px;font-weight:600;
            color:{T['text']};margin-bottom:8px">
            No report generated yet</div>
          <div style="font-size:12px;color:{T['text_mut']}">
            Click Generate Report above</div>
        </div>
        """, unsafe_allow_html=True)
