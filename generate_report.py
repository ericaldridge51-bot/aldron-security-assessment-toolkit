import json
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer,
    Table, TableStyle
)

source = Path("sample_assessment.json")
findings = json.loads(source.read_text(encoding="utf-8"))

output = Path("ASAT-Security-Assessment-Demo.pdf")
doc = SimpleDocTemplate(str(output), pagesize=letter)
styles = getSampleStyleSheet()
story = []

story.append(Paragraph(
    "ALDRON TECHNOLOGIES", styles["Title"]
))
story.append(Paragraph(
    "Security Assessment Toolkit - Demonstration Report",
    styles["Heading2"]
))
story.append(Spacer(1, 16))

story.append(Paragraph(
    "SYNTHETIC DATA ONLY - NOT A REAL SECURITY ASSESSMENT",
    styles["Heading3"]
))

story.append(Spacer(1, 12))
story.append(Paragraph("Executive Summary", styles["Heading2"]))
story.append(Paragraph(
    f"This demonstration evaluated {len(findings)} fictional "
    "service records using simple illustrative risk rules. "
    "No live systems were contacted.",
    styles["BodyText"]
))

story.append(Spacer(1, 16))
story.append(Paragraph("Assessment Findings", styles["Heading2"]))

data = [["Host", "Port", "Service", "Risk"]]

for finding in findings:
    data.append([
        escape(str(finding["ip"])),
        str(finding["port"]),
        escape(str(finding["service"])),
        escape(str(finding["risk"]))
    ])

table = Table(data, repeatRows=1)
table.setStyle(TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
    ("TOPPADDING", (0, 0), (-1, -1), 9),
]))

story.append(table)
story.append(Spacer(1, 16))

story.append(Paragraph(
    "Recommendations", styles["Heading2"]
))
story.append(Paragraph(
    "Review Telnet exposure, verify whether HTTP requires "
    "TLS protection, and confirm that SSH access is restricted "
    "to authorized administrators. These are general "
    "recommendations, not verified vulnerabilities.",
    styles["BodyText"]
))

doc.build(story)
print(f"PDF report generated: {output}")
