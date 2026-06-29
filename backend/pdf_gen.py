import os
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.enums import TA_CENTER, TA_LEFT

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "..", "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# Color palette
C_BG       = colors.HexColor("#0D1117")
C_PANEL    = colors.HexColor("#161B22")
C_BORDER   = colors.HexColor("#30363D")
C_ACCENT   = colors.HexColor("#58A6FF")
C_GREEN    = colors.HexColor("#3FB950")
C_YELLOW   = colors.HexColor("#D29922")
C_RED      = colors.HexColor("#F85149")
C_PURPLE   = colors.HexColor("#BC8CFF")
C_TEXT     = colors.HexColor("#E6EDF3")
C_MUTED    = colors.HexColor("#8B949E")

LEVEL_COLORS = {
    "LOW": C_GREEN,
    "MEDIUM": C_YELLOW,
    "HIGH": C_RED,
    "CRITICAL": C_PURPLE,
}

def _styles():
    styles = getSampleStyleSheet()
    return {
        "h1": ParagraphStyle("h1", fontSize=20, fontName="Helvetica-Bold",
                              textColor=C_ACCENT, spaceAfter=4),
        "h2": ParagraphStyle("h2", fontSize=13, fontName="Helvetica-Bold",
                              textColor=C_ACCENT, spaceBefore=14, spaceAfter=4),
        "h3": ParagraphStyle("h3", fontSize=10, fontName="Helvetica-Bold",
                              textColor=C_TEXT, spaceBefore=6, spaceAfter=2),
        "body": ParagraphStyle("body", fontSize=9, fontName="Helvetica",
                               textColor=C_TEXT, leading=14),
        "mono": ParagraphStyle("mono", fontSize=8, fontName="Courier",
                               textColor=C_GREEN, leading=12),
        "muted": ParagraphStyle("muted", fontSize=8, fontName="Helvetica",
                                textColor=C_MUTED),
        "center": ParagraphStyle("center", fontSize=9, fontName="Helvetica",
                                 textColor=C_TEXT, alignment=TA_CENTER),
        "label": ParagraphStyle("label", fontSize=8, fontName="Helvetica-Bold",
                                textColor=C_MUTED, leading=10),
    }

def _hr(color=C_BORDER):
    return HRFlowable(width="100%", thickness=1, color=color, spaceAfter=6, spaceBefore=6)

def _tbl(data, col_widths, style_cmds):
    base_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), C_PANEL),
        ("TEXTCOLOR", (0, 0), (-1, -1), C_TEXT),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_BG, C_PANEL]),
        ("GRID", (0, 0), (-1, -1), 0.5, C_BORDER),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    t = Table(data, colWidths=col_widths)
    t.setStyle(TableStyle(base_cmds + style_cmds))
    return t


def generate_report(evidence_id: int, evidence_filename: str, case_title: str,
                    investigator: str, findings: list, timeline: list,
                    iocs: dict, risk: dict, correlation: dict) -> str:

    filename = f"report_evidence_{evidence_id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
    filepath = os.path.join(REPORTS_DIR, filename)

    doc = SimpleDocTemplate(
        filepath, pagesize=A4,
        leftMargin=1.8*cm, rightMargin=1.8*cm,
        topMargin=1.8*cm, bottomMargin=1.8*cm,
    )

    st = _styles()
    story = []
    pw = doc.width

    # ── Header ──────────────────────────────────────────────────────────────
    story.append(Paragraph("⟨ FORENSIGHT AI ⟩", st["h1"]))
    story.append(Paragraph("Digital Forensic Investigation Report", st["muted"]))
    story.append(_hr(C_ACCENT))
    meta = [
        ["Evidence ID", str(evidence_id), "Case", case_title],
        ["Filename", evidence_filename, "Investigator", investigator],
        ["Generated", datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"), "", ""],
    ]
    story.append(_tbl(meta, [pw*0.15, pw*0.35, pw*0.15, pw*0.35], [
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("TEXTCOLOR", (0, 0), (0, -1), C_MUTED),
        ("TEXTCOLOR", (2, 0), (2, -1), C_MUTED),
        ("SPAN", (1, 2), (3, 2)),
    ]))
    story.append(Spacer(1, 12))

    # ── Risk Badge ──────────────────────────────────────────────────────────
    story.append(Paragraph("RISK ASSESSMENT", st["h2"]))
    level = risk.get("level", "LOW")
    score = risk.get("score", 0)
    lvl_color = LEVEL_COLORS.get(level, C_GREEN)
    badge_data = [
        ["RISK LEVEL", "SCORE", "CORRELATED CASES"],
        [level, f"{score} / 100", str(len(correlation.get("correlated_cases", [])))],
    ]
    badge_tbl = Table(badge_data, colWidths=[pw/3]*3)
    badge_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), C_PANEL),
        ("BACKGROUND", (0, 1), (-1, 1), C_BG),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 22),
        ("TEXTCOLOR", (0, 0), (-1, 0), C_MUTED),
        ("TEXTCOLOR", (0, 1), (0, 1), lvl_color),
        ("TEXTCOLOR", (1, 1), (1, 1), C_ACCENT),
        ("TEXTCOLOR", (2, 1), (2, 1), C_TEXT),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, C_BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    story.append(badge_tbl)
    story.append(Spacer(1, 12))

    # ── Forensic Findings ────────────────────────────────────────────────────
    story.append(Paragraph("THREAT ANALYSIS", st["h2"]))
    if findings:
        for f in findings:
            story.append(Paragraph(f"▸ {f['category']}", st["h3"]))
            story.append(Paragraph(f"<b>Finding:</b> {f['finding']}", st["body"]))
            story.append(Paragraph(f"<b>Indicator:</b> {f['indicator']}", st["body"]))
            story.append(Paragraph(f"<b>Recommendation:</b> {f['recommendation']}", st["body"]))
            story.append(Spacer(1, 4))
    else:
        story.append(Paragraph("No threat indicators detected.", st["muted"]))

    # ── IOC Table ────────────────────────────────────────────────────────────
    story.append(Paragraph("INDICATORS OF COMPROMISE", st["h2"]))
    ioc_rows = [["Category", "Artifacts"]]
    for cat, items in iocs.items():
        if items:
            display = ", ".join(str(i) for i in items[:10])
            if len(items) > 10:
                display += f" (+{len(items)-10} more)"
            ioc_rows.append([cat.replace("_", " ").title(), display])
    if len(ioc_rows) > 1:
        story.append(_tbl(ioc_rows, [pw*0.25, pw*0.75], [
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("TEXTCOLOR", (0, 0), (0, -1), C_ACCENT),
            ("WORDWRAP", (1, 0), (1, -1), True),
        ]))
    else:
        story.append(Paragraph("No IOCs extracted.", st["muted"]))

    story.append(Spacer(1, 8))

    # ── Timeline ─────────────────────────────────────────────────────────────
    story.append(Paragraph("EVENT TIMELINE", st["h2"]))
    tl_rows = [["Timestamp", "Event"]]
    for ev in timeline[:20]:
        tl_rows.append([ev.get("timestamp", ""), ev.get("description", "")])
    story.append(_tbl(tl_rows, [pw*0.25, pw*0.75], [
        ("FONTNAME", (0, 0), (0, -1), "Courier"),
        ("TEXTCOLOR", (0, 1), (0, -1), C_GREEN),
    ]))
    story.append(Spacer(1, 8))

    # ── Correlation ──────────────────────────────────────────────────────────
    story.append(Paragraph("CROSS-CASE CORRELATION", st["h2"]))
    corr_cases = correlation.get("correlated_cases", [])
    corr_level = correlation.get("threat_level", "LOW")
    story.append(Paragraph(
        f"Correlation Threat Level: <b>{corr_level}</b>  |  Total matches: {correlation.get('total_matches', 0)}",
        st["body"]
    ))
    if corr_cases:
        for cc in corr_cases:
            story.append(Paragraph(
                f"Investigation #{cc['investigation_id']} — {cc['match_count']} shared artifact(s)",
                st["h3"]
            ))
            for field, vals in cc.get("matches", {}).items():
                story.append(Paragraph(f"  {field}: {', '.join(str(v) for v in vals)}", st["mono"]))
    else:
        story.append(Paragraph("No cross-case correlations found.", st["muted"]))

    story.append(Spacer(1, 8))

    # ── Risk Breakdown ───────────────────────────────────────────────────────
    story.append(Paragraph("RISK SCORING BREAKDOWN", st["h2"]))
    bd = risk.get("breakdown", {})
    if bd:
        bd_rows = [["Keyword", "Occurrences", "Score Contribution"]]
        for kw, info in bd.items():
            bd_rows.append([kw, str(info["count"]), f"+{info['contribution']}"])
        story.append(_tbl(bd_rows, [pw*0.5, pw*0.25, pw*0.25], [
            ("TEXTCOLOR", (2, 1), (2, -1), C_RED),
            ("FONTNAME", (2, 1), (2, -1), "Helvetica-Bold"),
        ]))
    else:
        story.append(Paragraph("No risk keywords matched.", st["muted"]))

    # ── Footer ───────────────────────────────────────────────────────────────
    story.append(Spacer(1, 16))
    story.append(_hr())
    story.append(Paragraph(
        "This report was generated automatically by ForenSight AI. "
        "All findings are based on rule-based keyword and pattern analysis. "
        "Human review is required before use in legal or compliance proceedings.",
        st["muted"]
    ))

    doc.build(story)
    return filename
