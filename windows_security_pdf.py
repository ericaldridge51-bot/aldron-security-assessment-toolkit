"""PDF reporting for real Windows configuration assessments."""

from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    KeepTogether,
)


def generate_windows_pdf(assessment, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    styles = getSampleStyleSheet()

    def paragraph(value, style="BodyText"):
        return Paragraph(escape(str(value)), styles[style])

    summary = assessment["summary"]

    story = [
        paragraph("ALDRON TECHNOLOGIES", "Title"),
        paragraph(
            "Windows Local Security Assessment",
            "Heading2",
        ),
        paragraph("Read-only security configuration assessment"),
        Spacer(1, 14),
        paragraph("Executive Summary", "Heading2"),
        paragraph(
            " | ".join(
                f"{name}: {summary.get(name, 0)}"
                for name in ("PASS", "FAIL", "REVIEW", "UNKNOWN")
            )
        ),
        Spacer(1, 12),
        paragraph("Security Findings", "Heading2"),
    ]

    for finding in assessment["findings"]:
        story.append(
            KeepTogether([
                paragraph(
                    f"{finding['control']} - "
                    f"{finding['result']} "
                    f"({finding['severity']})",
                    "Heading3",
                ),
                paragraph(
                    "Evidence: " + finding["evidence"]
                ),
                paragraph(
                    "Recommendation: " + finding["recommendation"]
                ),
                Spacer(1, 10),
            ])
        )

    story.extend([
        paragraph("Assessment Limitations", "Heading2"),
        paragraph(assessment["limitations"]),
    ])

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(
            40, 25,
            "Aldron Technologies | ASAT Security Assessment",
        )
        canvas.drawRightString(
            letter[0] - 40,
            25,
            f"Page {doc.page}",
        )
        canvas.restoreState()

    document = SimpleDocTemplate(
        str(path),
        pagesize=letter,
        leftMargin=42,
        rightMargin=42,
        topMargin=42,
        bottomMargin=45,
    )

    document.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer,
    )

    return path
