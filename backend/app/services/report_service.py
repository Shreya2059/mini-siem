
from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    ListFlowable,
    ListItem,
)


def generate_incident_pdf(incident_data: dict, ai_analysis: dict) -> BytesIO:
    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#163A63"),
        spaceAfter=18,
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#163A63"),
        spaceBefore=14,
        spaceAfter=8,
    )

    body_style = styles["BodyText"]

    def safe_text(value):
        return str(value or "Not available").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    story = []

    story.append(Paragraph("SENTINELSIEM", title_style))
    story.append(Paragraph("AI Security Incident Investigation Report", styles["Heading2"]))
    story.append(Spacer(1, 12))

    incident = incident_data.get("incident", {})
    alerts = incident_data.get("linked_alerts", [])

    details = [
        ["Incident ID", safe_text(incident.get("incident_key"))],
        ["Title", safe_text(incident.get("title"))],
        ["Severity", safe_text(incident.get("severity"))],
        ["Status", safe_text(incident.get("status"))],
        ["Assigned To", safe_text(incident.get("assigned_to"))],
        ["Created At", safe_text(incident.get("created_at"))],
    ]

    story.append(Paragraph("1. Incident Details", heading_style))

    table = Table(details, colWidths=[1.5 * inch, 5.3 * inch])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E8EEF5")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(table)

    story.append(Paragraph("2. AI Incident Summary", heading_style))
    story.append(Paragraph(safe_text(ai_analysis.get("incident_summary")), body_style))

    story.append(Paragraph("3. Risk Assessment", heading_style))
    story.append(Paragraph(
        f"Risk Score: {safe_text(ai_analysis.get('risk_score'))}/100",
        body_style
    ))
    story.append(Paragraph(
        safe_text(ai_analysis.get("severity_explanation")),
        body_style
    ))

    story.append(Paragraph("4. Linked Security Alerts", heading_style))

    if alerts:
        alert_rows = [["Alert ID", "Detection Rule", "Severity", "Status"]]

        for alert in alerts:
            alert_rows.append([
                safe_text(alert.get("id")),
                safe_text(alert.get("rule_name")),
                safe_text(alert.get("severity")),
                safe_text(alert.get("status")),
            ])

        alert_table = Table(
            alert_rows,
            colWidths=[0.8 * inch, 3.0 * inch, 1.2 * inch, 1.2 * inch],
        )
        alert_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#163A63")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(alert_table)
    else:
        story.append(Paragraph("No linked alerts available.", body_style))

    story.append(Paragraph("5. Investigation Recommendations", heading_style))

    steps = ai_analysis.get("investigation_steps", [])
    if steps:
        story.append(ListFlowable([
            ListItem(Paragraph(safe_text(step), body_style))
            for step in steps
        ], bulletType="bullet"))

    story.append(Paragraph("6. Suggested Response Actions", heading_style))

    actions = ai_analysis.get("recommended_actions", [])
    if actions:
        story.append(ListFlowable([
            ListItem(Paragraph(safe_text(action), body_style))
            for action in actions
        ], bulletType="bullet"))

    story.append(Paragraph("7. AI Confidence", heading_style))
    story.append(Paragraph(
        safe_text(ai_analysis.get("confidence")),
        body_style
    ))

    story.append(Spacer(1, 20))
    story.append(Paragraph(
        "This report contains AI-generated recommendations for analyst review. "
        "No response actions are automatically executed.",
        styles["Italic"],
    ))

    doc.build(story)
    buffer.seek(0)

    return buffer
