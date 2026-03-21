from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table,
    TableStyle, HRFlowable
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from datetime import datetime
import io

# ── Colour palette matching FORENSIX dark theme ──────────────
C_BG       = colors.HexColor('#0d1117')
C_CARD     = colors.HexColor('#1a2332')
C_CYAN     = colors.HexColor('#00e5cc')
C_WHITE    = colors.white
C_MUTED    = colors.HexColor('#94a3b8')
C_CRITICAL = colors.HexColor('#ef4444')
C_HIGH     = colors.HexColor('#f97316')
C_MEDIUM   = colors.HexColor('#eab308')
C_LOW      = colors.HexColor('#22c55e')
C_INFO     = colors.HexColor('#3b82f6')
C_BORDER   = colors.HexColor('#2d3f55')


def severity_color(level: str):
    return {
        'CRITICAL': C_CRITICAL,
        'HIGH':     C_HIGH,
        'MEDIUM':   C_MEDIUM,
        'LOW':      C_LOW,
        'INFO':     C_INFO,
    }.get(level.upper(), C_MUTED)


def generate_pdf(
    sys_risk:    int,
    logged_alerts: int,
    case_vault:  list,
    threat_alerts: list,
    process_list: list,
    cases:       list,
    analyst:     str = "SOC Analyst"
) -> bytes:
    """
    Returns PDF as bytes. Call with st.download_button().
    All arguments come directly from st.session_state.
    """
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=15*mm, rightMargin=15*mm,
        topMargin=12*mm,  bottomMargin=12*mm,
    )

    styles = getSampleStyleSheet()
    story  = []

    # ── Helper styles ─────────────────────────────────────────
    def S(name, **kw):
        return ParagraphStyle(name, **kw)

    H1 = S('H1', fontSize=22, textColor=C_CYAN,
            fontName='Helvetica-Bold', alignment=TA_CENTER,
            spaceAfter=2)
    H2 = S('H2', fontSize=13, textColor=C_CYAN,
            fontName='Helvetica-Bold', spaceBefore=10,
            spaceAfter=4)
    H3 = S('H3', fontSize=10, textColor=C_WHITE,
            fontName='Helvetica-Bold', spaceAfter=2)
    BODY = S('BODY', fontSize=9, textColor=C_WHITE,
             fontName='Helvetica', leading=14)
    MUTED = S('MUTED', fontSize=8, textColor=C_MUTED,
              fontName='Helvetica', leading=12)
    CENTER = S('CENTER', fontSize=9, textColor=C_MUTED,
               fontName='Helvetica', alignment=TA_CENTER)

    # ── Header bar ────────────────────────────────────────────
    header_data = [[
        Paragraph('FORENSIX', S('', fontSize=20,
            textColor=C_CYAN, fontName='Helvetica-Bold')),
        Paragraph('CYBER FORENSICS SOC REPORT',
            S('', fontSize=10, textColor=C_MUTED,
              fontName='Helvetica', alignment=TA_CENTER)),
        Paragraph(
            datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            S('', fontSize=9, textColor=C_MUTED,
              fontName='Helvetica'))
    ]]
    header_tbl = Table(header_data,
        colWidths=[55*mm, 90*mm, 45*mm])
    header_tbl.setStyle(TableStyle([
        ('BACKGROUND',  (0,0),(-1,-1), C_CARD),
        ('ROWPADDING',  (0,0),(-1,-1), 8),
        ('LINEBELOW',   (0,0),(-1,-1), 1.5, C_CYAN),
        ('VALIGN',      (0,0),(-1,-1), 'MIDDLE'),
    ]))
    story.append(header_tbl)
    story.append(Spacer(1, 8*mm))

    # ── Executive Summary ─────────────────────────────────────
    story.append(Paragraph('Executive Summary', H2))
    story.append(HRFlowable(width='100%', thickness=0.5,
        color=C_BORDER))
    story.append(Spacer(1, 3*mm))

    risk_col = severity_color(
        'CRITICAL' if sys_risk >= 86 else
        'HIGH'     if sys_risk >= 61 else
        'MEDIUM'   if sys_risk >= 31 else 'LOW'
    )
    risk_label = f'{sys_risk}%'
    summary_data = [
        ['Metric',                'Value'],
        ['System Risk',           risk_label],
        ['Total Alerts Logged',   str(logged_alerts)],
        ['Evidence Collections',  str(len(case_vault))],
        ['Active Cases',          str(len(cases))],
        ['Analyst',               analyst],
        ['Generated',
            datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
    ]
    sum_tbl = Table(summary_data,
        colWidths=[90*mm, 100*mm])
    sum_tbl.setStyle(TableStyle([
        ('BACKGROUND',   (0,0), (-1,0),  C_CARD),
        ('TEXTCOLOR',    (0,0), (-1,0),  C_CYAN),
        ('FONTNAME',     (0,0), (-1,0),  'Helvetica-Bold'),
        ('FONTSIZE',     (0,0), (-1,-1), 9),
        ('TEXTCOLOR',    (0,1), (-1,-1), C_WHITE),
        ('FONTNAME',     (0,1), (-1,-1), 'Helvetica'),
        ('BACKGROUND',   (0,2), (-1,2),  colors.HexColor('#111827')),
        ('BACKGROUND',   (0,4), (-1,4),  colors.HexColor('#111827')),
        ('BACKGROUND',   (0,6), (-1,6),  colors.HexColor('#111827')),
        ('ROWPADDING',   (0,0), (-1,-1), 5),
        ('GRID',         (0,0), (-1,-1), 0.5, C_BORDER),
        ('TEXTCOLOR',    (1,1), (1,1),   risk_col),
        ('FONTNAME',     (1,1), (1,1),   'Helvetica-Bold'),
    ]))
    story.append(sum_tbl)
    story.append(Spacer(1, 6*mm))

    # ── Evidence Collected ────────────────────────────────────
    story.append(Paragraph('Evidence Collected', H2))
    story.append(HRFlowable(width='100%', thickness=0.5,
        color=C_BORDER))
    story.append(Spacer(1, 3*mm))

    if case_vault:
        ev_data = [['Case ID', 'Timestamp',
                    'Items', 'SHA-256 (truncated)', 'MD5']]
        for entry in case_vault:
            ev_data.append([
                entry.get('case_id', '-'),
                entry.get('timestamp', '-'),
                '\n'.join(entry.get('items', [])),
                entry.get('sha256', '')[:32] + '...',
                entry.get('md5', '')[:16] + '...',
            ])
        ev_tbl = Table(ev_data,
            colWidths=[28*mm, 32*mm, 48*mm, 34*mm, 28*mm],
            repeatRows=1)
        ev_tbl.setStyle(TableStyle([
            ('BACKGROUND',  (0,0), (-1,0),  C_CARD),
            ('TEXTCOLOR',   (0,0), (-1,0),  C_CYAN),
            ('FONTNAME',    (0,0), (-1,0),  'Helvetica-Bold'),
            ('FONTSIZE',    (0,0), (-1,-1), 8),
            ('TEXTCOLOR',   (0,1), (-1,-1), C_WHITE),
            ('FONTNAME',    (0,1), (-1,-1), 'Helvetica'),
            ('ROWPADDING',  (0,0), (-1,-1), 4),
            ('GRID',        (0,0), (-1,-1), 0.5, C_BORDER),
            ('VALIGN',      (0,0), (-1,-1), 'TOP'),
            ('BACKGROUND',
                (0,2),(-1,2), colors.HexColor('#111827')),
            ('BACKGROUND',
                (0,4),(-1,4), colors.HexColor('#111827')),
            ('TEXTCOLOR',   (3,1), (3,-1), C_CYAN),
            ('TEXTCOLOR',   (4,1), (4,-1), C_CYAN),
        ]))
        story.append(ev_tbl)
    else:
        story.append(Paragraph('No evidence collected yet.',
            MUTED))
    story.append(Spacer(1, 6*mm))

    # ── Threat Alerts ─────────────────────────────────────────
    story.append(Paragraph('Threat Alerts', H2))
    story.append(HRFlowable(width='100%', thickness=0.5,
        color=C_BORDER))
    story.append(Spacer(1, 3*mm))

    if threat_alerts:
        al_data = [['Time', 'Level', 'Alert Message']]
        for a in threat_alerts[:20]:
            lvl = a.get('level', 'INFO')
            al_data.append([
                a.get('time', '-'),
                lvl,
                a.get('msg', '-'),
            ])
        al_tbl = Table(al_data,
            colWidths=[22*mm, 22*mm, 146*mm],
            repeatRows=1)
        style_cmds = [
            ('BACKGROUND',  (0,0), (-1,0),  C_CARD),
            ('TEXTCOLOR',   (0,0), (-1,0),  C_CYAN),
            ('FONTNAME',    (0,0), (-1,0),  'Helvetica-Bold'),
            ('FONTSIZE',    (0,0), (-1,-1), 8),
            ('TEXTCOLOR',   (0,1), (-1,-1), C_WHITE),
            ('FONTNAME',    (0,1), (-1,-1), 'Helvetica'),
            ('ROWPADDING',  (0,0), (-1,-1), 4),
            ('GRID',        (0,0), (-1,-1), 0.5, C_BORDER),
        ]
        for i, a in enumerate(threat_alerts[:20], start=1):
            lvl = a.get('level','INFO')
            style_cmds.append(
                ('TEXTCOLOR', (1,i),(1,i), severity_color(lvl))
            )
            style_cmds.append(
                ('FONTNAME', (1,i),(1,i), 'Helvetica-Bold')
            )
            if i % 2 == 0:
                style_cmds.append(
                    ('BACKGROUND',(0,i),(-1,i),
                     colors.HexColor('#111827'))
                )
        al_tbl.setStyle(TableStyle(style_cmds))
        story.append(al_tbl)
    else:
        story.append(Paragraph(
            'No threat alerts logged in this session.', MUTED))
    story.append(Spacer(1, 6*mm))

    # ── Process Risk Summary ──────────────────────────────────
    story.append(Paragraph('Process Risk Summary', H2))
    story.append(HRFlowable(width='100%', thickness=0.5,
        color=C_BORDER))
    story.append(Spacer(1, 3*mm))

    SUSPICIOUS = ['rundll32','powershell','wscript',
                  'cscript','mshta','mimikatz','netcat']

    def quick_risk(p):
        s = 0
        if any(x in p['name'].lower() for x in SUSPICIOUS):
            s += 60
        if p.get('cpu', 0) > 70: s += 20
        if p.get('elevated', False): s += 20
        if s >= 70: return 'CRITICAL'
        if s >= 40: return 'HIGH'
        if s >= 20: return 'MEDIUM'
        return 'LOW'

    pr_data = [['Process Name', 'PID',
                'CPU %', 'Elevated', 'Risk Level']]
    for p in process_list:
        risk = quick_risk(p)
        pr_data.append([
            p.get('name', '-'),
            str(p.get('pid', '-')),
            f"{p.get('cpu', 0):.1f}%",
            'Yes' if p.get('elevated') else 'No',
            risk,
        ])
    pr_tbl = Table(pr_data,
        colWidths=[55*mm, 25*mm, 25*mm, 25*mm, 60*mm],
        repeatRows=1)
    pr_style = [
        ('BACKGROUND',  (0,0), (-1,0),  C_CARD),
        ('TEXTCOLOR',   (0,0), (-1,0),  C_CYAN),
        ('FONTNAME',    (0,0), (-1,0),  'Helvetica-Bold'),
        ('FONTSIZE',    (0,0), (-1,-1), 9),
        ('TEXTCOLOR',   (0,1), (-1,-1), C_WHITE),
        ('FONTNAME',    (0,1), (-1,-1), 'Helvetica'),
        ('ROWPADDING',  (0,0), (-1,-1), 5),
        ('GRID',        (0,0), (-1,-1), 0.5, C_BORDER),
    ]
    for i, p in enumerate(process_list, start=1):
        risk = quick_risk(p)
        pr_style.append(
            ('TEXTCOLOR', (4,i),(4,i), severity_color(risk))
        )
        pr_style.append(
            ('FONTNAME', (4,i),(4,i), 'Helvetica-Bold')
        )
        if i % 2 == 0:
            pr_style.append(
                ('BACKGROUND',(0,i),(-1,i),
                 colors.HexColor('#111827'))
            )
    pr_tbl.setStyle(TableStyle(pr_style))
    story.append(pr_tbl)
    story.append(Spacer(1, 8*mm))

    # ── Footer ────────────────────────────────────────────────
    story.append(HRFlowable(width='100%',
        thickness=1, color=C_CYAN))
    story.append(Spacer(1, 3*mm))
    story.append(Paragraph(
        f'FORENSIX SOC Platform  ·  '
        f'Analyst: {analyst}  ·  '
        f'Classification: CONFIDENTIAL  ·  '
        f'{datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
        CENTER
    ))

    # ── Build PDF ─────────────────────────────────────────────
    doc.build(story)
    return buf.getvalue()
