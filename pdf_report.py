from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer,
    Table, TableStyle, KeepTogether
)

from severity_summary import summarize_findings


def generate_pdf(report, output_path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    findings = report["findings"]
    summary = summarize_findings(findings)
    styles = getSampleStyleSheet()
    story = []

    def paragraph(value, style="BodyText"):
        return Paragraph(
            escape(str(value)), styles[style]
        )

    story.append(paragraph(
        "ALDRON TECHNOLOGIES", "Title"
    ))
    story.append(paragraph(
        "Security Assessment Toolkit", "Heading2"
    ))
    story.append(paragraph(
        "SYNTHETIC DATA - DEMONSTRATION ONLY",
        "Heading3"
    ))
    story.append(Spacer(1, 18))

    story.append(paragraph(
        "Assessment Information", "Heading2"
    ))
    story.append(paragraph(
        "Version: " + str(report.get("version", "Unknown"))
    ))
    story.append(paragraph(
        "Date (UTC): " + str(report.get("timestamp", "Unknown"))
    ))
    story.append(paragraph(
        "Assessment type: SYNTHETIC"
    ))
    story.append(Spacer(1, 14))

    story.append(paragraph(
        "Executive Summary", "Heading2"
    ))
    story.append(paragraph(
        f"Analyzed {len(findings)} fictional service records. "
        "No real network scanning was performed. "
        "Severity values are illustrative, not "
        "confirmed vulnerabilities."
    ))
    story.append(Spacer(1, 14))

    story.append(paragraph(
        "Severity Summary", "Heading2"
    ))

    severity_data = [["Severity", "Count"]]
    for level, count in summary.items():
        severity_data.append([level, str(count)])

    severity_table = Table(
        severity_data, colWidths=[160, 90]
    )
    severity_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),
         colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(severity_table)
    story.append(Spacer(1, 16))

    story.append(paragraph(
        "Detailed Findings", "Heading2"
    ))

    for index, finding in enumerate(findings, 1):
        details = [
            paragraph(
                f"Finding {index}: {finding['finding']}",
                "Heading3"
            ),
            paragraph(
                f"Host: {finding['ip']} | "
                f"Port: {finding['port']} | "
                f"Severity: {finding['severity']}"
            ),
            paragraph(
                "Recommendation: "
                + finding["recommendation"]
            ),
            Spacer(1, 12)
        ]
        story.append(KeepTogether(details))

    story.append(paragraph(
        "Assessment Limitations", "Heading2"
    ))
    story.append(paragraph(
        "This report uses synthetic input and "
        "port-based demonstration rules. It does "
        "not establish actual vulnerabilities, "
        "exploitability, or compliance status."
    ))

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        rightMargin=48,
        leftMargin=48,
        topMargin=48,
        bottomMargin=48
    )
    doc.build(story)

    return output_path
