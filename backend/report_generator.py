from collections import OrderedDict
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.colors import HexColor
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

try:
    from scanner.security_score import get_risk_label
except ImportError:  # keep the report usable on its own
    def get_risk_label(score):
        if score >= 90:
            return "Low Risk"
        if score >= 70:
            return "Moderate Risk"
        if score >= 40:
            return "High Risk"
        return "Critical Risk"


# ==========================================================
# DEVGUARD AI V4 PDF REPORT GENERATOR
# ==========================================================

_base = getSampleStyleSheet()

title_style = ParagraphStyle("DGTitle", parent=_base["Heading1"], alignment=TA_CENTER,
                             textColor=HexColor("#2563EB"))
heading_style = ParagraphStyle("DGHeading", parent=_base["Heading2"],
                               textColor=HexColor("#7C3AED"), spaceBefore=10)
subheading_style = ParagraphStyle("DGSub", parent=_base["BodyText"], fontName="Helvetica-Bold",
                                  fontSize=11, spaceBefore=8, spaceAfter=3)
normal_style = _base["BodyText"]
small_style = ParagraphStyle("DGSmall", parent=_base["BodyText"], fontSize=8.5, leading=11,
                             textColor=HexColor("#475569"))
cell_style = ParagraphStyle("DGCell", parent=_base["BodyText"], fontSize=8.5, leading=10.5)
cell_head_style = ParagraphStyle("DGCellHead", parent=cell_style, fontName="Helvetica-Bold",
                                 textColor=colors.white)
code_style = ParagraphStyle("DGCode", parent=_base["BodyText"], fontName="Courier", fontSize=8,
                            leading=10, backColor=HexColor("#F1F5F9"), borderPadding=3,
                            leftIndent=6, rightIndent=6, spaceBefore=2, spaceAfter=4,
                            wordWrap="CJK")
notice_style = ParagraphStyle("DGNotice", parent=_base["BodyText"], textColor=HexColor("#991B1B"),
                              backColor=HexColor("#FEF2F2"), borderColor=HexColor("#FCA5A5"),
                              borderWidth=0.5, borderPadding=6, spaceAfter=8)

SEVERITY_HEX = {"critical": "#7F1D1D", "high": "#DC2626", "medium": "#EA580C", "low": "#16A34A"}
VERDICT_LABEL = {
    "real": "Confirmed by AI",
    "false_positive": "Likely false positive",
    "uncertain": "Needs manual review",
}


# ----------------------------------------------------------
# Escaping helpers
# ----------------------------------------------------------
# ReportLab's Paragraph parses its input as a small XML dialect, so every
# dynamic value (especially source code containing <, > or &) must be escaped
# before it is placed inside a Paragraph string.

# The built-in PDF fonts only cover Western European characters. Anything else
# (Telugu, Hindi, emoji, ...) would print as black boxes, so it is shown as "?"
# and the report says how many characters were affected.
_replaced = [0]


def _latin(text):
    out = []
    for ch in str(text):
        try:
            ch.encode("cp1252")
            out.append(ch)
        except UnicodeEncodeError:
            out.append("?")
            _replaced[0] += 1
    return "".join(out)


def esc(value):
    """Escape a plain (single-line) dynamic value for safe use inside a Paragraph."""
    if value is None:
        return ""
    return xml_escape(_latin(value))


def esc_code(value):
    """Escape a multi-line code snippet and convert newlines to <br/>."""
    if value is None:
        return ""
    return xml_escape(_latin(value)).replace("\n", "<br/>")


def sev_hex(level):
    return SEVERITY_HEX.get((level or "").lower(), "#16A34A")


def sev_markup(level):
    return f"<font color='{sev_hex(level)}'><b>{esc(level)}</b></font>"


def verdict_text(issue):
    return VERDICT_LABEL.get(issue.get("ai_verdict"), "-")


def count_by_severity(issues):
    counts = OrderedDict((k, 0) for k in ("High", "Medium", "Low"))
    for i in issues:
        sev = (i.get("severity") or "Low").title()
        sev = "High" if sev == "Critical" else sev
        counts[sev if sev in counts else "Low"] += 1
    return counts


# ----------------------------------------------------------
# Tables
# ----------------------------------------------------------

def issue_table(title, findings, show_verdict=False):
    elements = [Paragraph(esc(title), heading_style), Spacer(1, 0.08 * inch)]

    if not findings:
        elements.append(Paragraph("No issues found in this category.", normal_style))
        elements.append(Spacer(1, 0.15 * inch))
        return elements

    head = ["Type", "Severity", "File", "Line"] + (["AI check"] if show_verdict else [])
    data = [[Paragraph(h, cell_head_style) for h in head]]
    for issue in findings:
        row = [
            Paragraph(esc(issue.get("type")), cell_style),
            Paragraph(sev_markup(issue.get("severity")), cell_style),
            Paragraph(esc(issue.get("file")), cell_style),
            Paragraph(esc(issue.get("line") if issue.get("line") is not None else "-"), cell_style),
        ]
        if show_verdict:
            row.append(Paragraph(esc(verdict_text(issue)), cell_style))
        data.append(row)

    widths = [1.8, 0.75, 1.95, 0.5, 1.25] if show_verdict else [2.2, 0.85, 2.5, 0.6]
    table = Table(data, colWidths=[w * inch for w in widths], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), HexColor("#2563EB")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [HexColor("#F8FAFC"), colors.white]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(table)
    elements.append(Spacer(1, 0.2 * inch))
    return elements


# ----------------------------------------------------------
# Detailed findings
# ----------------------------------------------------------

def scanner_details(findings):
    """Scanner findings grouped by type: the explanation and fix are shown once
    per type, then every location with its code and AI check."""
    elements = [Paragraph("Scanner Findings - Explanations and Fixes", heading_style),
                Spacer(1, 0.08 * inch)]
    if not findings:
        elements.append(Paragraph("No findings available.", normal_style))
        return elements

    groups = OrderedDict()
    for issue in findings:
        groups.setdefault(issue.get("type") or "Unknown", []).append(issue)

    for n, (issue_type, items) in enumerate(groups.items(), start=1):
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        worst = min(items, key=lambda i: rank.get((i.get("severity") or "low").lower(), 3))
        head = (f"{n}. {esc(issue_type)} - {len(items)} finding{'s' if len(items) != 1 else ''} "
                f"({sev_markup(worst.get('severity'))})")
        block = [Paragraph(head, subheading_style)]

        first = items[0]
        if first.get("ai_explanation"):
            block.append(Paragraph(f"<b>Why it's risky:</b> {esc_code(first.get('ai_explanation'))}",
                                   normal_style))
        if first.get("secure_fix") and first.get("fix_source") != "ai":
            block.append(Paragraph(f"<b>Secure fix:</b> {esc_code(first.get('secure_fix'))}",
                                   normal_style))
        block.append(Spacer(1, 0.05 * inch))
        elements.append(KeepTogether(block))

        for issue in items:
            loc = f"<b>{esc(issue.get('file'))}</b>, line {esc(issue.get('line'))}"
            if issue.get("ai_verdict"):
                loc += f" &nbsp;-&nbsp; <i>{esc(verdict_text(issue))}</i>"
            by = issue.get("detected_by") or []
            if len(by) > 1:
                loc += " &nbsp;-&nbsp; detected by scanner and AI"
            part = [Paragraph(loc, small_style),
                    Paragraph(esc_code(issue.get("code")), code_style)]
            if issue.get("ai_reason"):
                part.append(Paragraph(f"AI note: {esc(issue.get('ai_reason'))}", small_style))
            if issue.get("ai_also_reported"):
                part.append(Paragraph("AI also reported on this line: "
                                      + esc(", ".join(issue["ai_also_reported"])), small_style))
            if issue.get("fix_source") == "ai" and issue.get("secure_fix"):
                part.append(Paragraph("Suggested fix for this line:", small_style))
                part.append(Paragraph(esc_code(issue.get("secure_fix")), code_style))
            elements.append(KeepTogether(part))
    return elements


def ai_details(findings):
    elements = [Paragraph("AI Findings - Explanations and Fixes", heading_style), Spacer(1, 0.08 * inch)]
    if not findings:
        elements.append(Paragraph("No findings available.", normal_style))
        return elements

    for n, issue in enumerate(findings, start=1):
        block = [
            Paragraph(f"{n}. {esc(issue.get('type'))} ({sev_markup(issue.get('severity'))})",
                      subheading_style),
            Paragraph(f"<b>{esc(issue.get('file'))}</b>, line {esc(issue.get('line'))}", small_style),
            Paragraph(esc_code(issue.get("code")), code_style),
        ]
        if issue.get("ai_explanation"):
            block.append(Paragraph(f"<b>Why it's risky:</b> {esc_code(issue.get('ai_explanation'))}",
                                   normal_style))
        if issue.get("secure_fix"):
            block.append(Paragraph(f"<b>Secure fix:</b> {esc_code(issue.get('secure_fix'))}",
                                   normal_style))
        block.append(Spacer(1, 0.1 * inch))
        elements.append(KeepTogether(block))
    return elements


# ----------------------------------------------------------
# AI status wording
# ----------------------------------------------------------

def ai_status_info(report):
    """Return (short status for the summary table, warning text or None)."""
    status = report.get("ai_status")
    audited = report.get("ai_files_audited")
    total = report.get("files_scanned", 0)

    if status is None:  # report from an older version of the app
        if report.get("ai_audit_available") is False:
            return ("Not completed",
                    "The AI review did not complete for one or more files. The findings below "
                    "may reflect the rule-based scanner only and are NOT a full security clearance.")
        return ("Completed", None)

    if status == "ok":
        return ("Completed", None)
    if status == "partial":
        return (f"Partial ({audited} of {total} files)",
                f"The AI review covered {audited} of {total} files. The remaining files were checked "
                "by the rule-based scanner only. This report is NOT a full security clearance.")
    if status == "not_configured":
        return ("Not available",
                "AI review is not configured (no Gemini API key). The findings below come from the "
                "rule-based scanner only and are NOT a full security clearance.")
    return ("Not completed",
            "The AI review could not run (Gemini rate limit or quota reached). The findings below "
            "come from the rule-based scanner only and are NOT a full security clearance.")


def _page_footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(HexColor("#64748B"))
    canvas.drawString(doc.leftMargin, 0.5 * inch, "DevGuard AI - Security Audit Report")
    canvas.drawRightString(A4[0] - doc.rightMargin, 0.5 * inch, f"Page {doc.page}")
    canvas.restoreState()


# ==========================================================
# BUILD PDF
# ==========================================================

def build_pdf_report(output_path, report):
    _replaced[0] = 0
    doc = SimpleDocTemplate(output_path, pagesize=A4, title="DevGuard AI Security Audit Report",
                            bottomMargin=0.8 * inch)
    scanner_issues = report.get("issues_found", [])
    ai_issues = report.get("ai_findings", [])
    all_issues = scanner_issues + ai_issues
    score = report.get("security_score", 0)
    has_verdicts = any(i.get("ai_verdict") for i in scanner_issues)

    els = [Paragraph("DevGuard AI Security Audit Report", title_style), Spacer(1, 0.2 * inch)]

    ai_short, ai_warning = ai_status_info(report)
    if ai_warning:
        els.append(Paragraph(f"<b>Note:</b> {esc(ai_warning)}", notice_style))

    # ---- Project summary ----
    counts = count_by_severity(all_issues)
    sev_line = " &nbsp;|&nbsp; ".join(
        f"<font color='{sev_hex(k)}'><b>{v}</b></font> {k}" for k, v in counts.items())
    files_line = esc(report.get("files_scanned", 0))
    if report.get("files_skipped"):
        files_line += f" ({esc(report['files_skipped'])} skipped: too large or over the file limit)"

    rows = [
        ("Project", esc(report.get("filename"))),
        ("Files Scanned", files_line),
        ("Security Score", f"{esc(score)} / 100"),
        ("Findings by Severity", sev_line),
        ("Total Findings", esc(len(all_issues))),
        ("Scanner Findings", esc(len(scanner_issues))),
        ("AI Findings", esc(len(ai_issues)) + " (found only by AI)"),
        ("AI Review", esc(ai_short)),
    ]
    if report.get("likely_false_positives"):
        rows.append(("Likely False Positives", esc(report["likely_false_positives"])
                     + " (AI-checked; shown below, not counted in the score)"))
    data = [[Paragraph(f"<b>{k}</b>", cell_style), Paragraph(v, cell_style)] for k, v in rows]
    summary = Table(data, colWidths=[1.8 * inch, 4.4 * inch])
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), HexColor("#E0F2FE")),
        ("BACKGROUND", (1, 0), (1, -1), colors.whitesmoke),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    els += [Paragraph("Project Summary", heading_style), summary, Spacer(1, 0.2 * inch)]

    # ---- Score ----
    label = get_risk_label(score)
    color = {"Low Risk": "#16A34A", "Moderate Risk": "#CA8A04",
             "High Risk": "#EA580C"}.get(label, "#DC2626")
    els.append(Paragraph("Security Score", heading_style))
    els.append(Paragraph(f"<font color='{color}' size=16><b>{esc(score)}/100 - {esc(label)}</b></font>",
                         normal_style))
    els.append(Paragraph(
        "Score = 100 x e^(-risk/60), where risk = 10 per High, 5 per Medium and 2 per Low finding. "
        "More findings always lower the score, with diminishing steps.", small_style))
    els.append(Spacer(1, 0.15 * inch))

    # ---- Tables and details ----
    els += issue_table(f"Scanner Findings ({len(scanner_issues)})", scanner_issues, show_verdict=has_verdicts)
    els += issue_table(f"AI Findings ({len(ai_issues)})", ai_issues)
    els += scanner_details(scanner_issues)
    els += ai_details(ai_issues)

    # ---- Recommendations ----
    els.append(Paragraph("Good Coding Practices", heading_style))
    recs = report.get("security_recommendations", [])
    if recs:
        for tip in recs:
            els.append(Paragraph(f"&bull; {esc(tip)}", normal_style))
    else:
        els.append(Paragraph("No additional recommendations generated.", normal_style))
    els.append(Spacer(1, 0.2 * inch))

    # ---- Footer ----
    els.append(Paragraph("<b>Generated by DevGuard AI V4 - Hybrid Static &amp; AI Security Auditor</b>",
                         normal_style))
    els.append(Paragraph(
        "Findings are potential vulnerabilities that should be reviewed by a developer; this report is "
        "not a replacement for professional security testing and does not guarantee that every issue "
        "was found. Files are analyzed in an isolated workspace and are never executed.", small_style))

    if _replaced[0]:
        els.append(Paragraph(
            f"Note: {_replaced[0]} character(s) outside the Latin alphabet (for example Telugu, Hindi "
            "or emoji) cannot be shown in this PDF and appear as '?'. The original text is unchanged "
            "in your source file.", small_style))

    doc.build(els, onFirstPage=_page_footer, onLaterPages=_page_footer)