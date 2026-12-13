"""Generate ASAT audit activity PDF reports."""

import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
)

from audit_exporter import load_audit_events


def summarize_events(events):
    statuses = Counter(
        str(event.get("status", "unknown"))
        for event in events
    )
    actions = Counter(
        str(event.get("action", "unknown"))
        for event in events
    )

    return {
        "total": len(events),
        "success": statuses.get("success", 0),
        "denied": statuses.get("denied", 0),
        "started": statuses.get("started", 0),
        "completed_assessments": actions.get(
            "assessment_complete", 0
        ),
        "statuses": dict(statuses),
        "actions": dict(actions),
    }


def generate_audit_pdf(
    audit_path=None,
    output_dir="reports",
    action=None,
    status=None,
):
    """Build a PDF from local ASAT audit events."""
    events = load_audit_events(
        audit_path=audit_path,
        action=action,
        status=status,
    )

    if not events:
        return None, None

    summary = summarize_events(events)

    output_dir = Path(output_dir)
    output_dir.mkdir(
        parents=True, exist_ok=True, mode=0o700
    )

    if os.name == "posix":
        output_dir.chmod(0o700)

    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d-%H%M%S-%f"
    )
    path = output_dir / f"ASAT-AUDIT-REPORT-{stamp}.pdf"

    # Reserve a unique output path with restricted permissions.
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    os.close(fd)

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="ASATTitle",
            parent=styles["Title"],
            fontSize=18,
            leading=23,
            textColor=colors.HexColor("#17365D"),
            alignment=TA_CENTER,
            spaceAfter=15,
        )
    )

    styles.add(
        ParagraphStyle(
            name="ASATSmall",
            parent=styles["BodyText"],
            fontSize=8,
            leading=11,
            spaceAfter=6,
        )
    )

    styles.add(
        ParagraphStyle(
            name="ASATCell",
            parent=styles["BodyText"],
            fontSize=7,
            leading=9,
            wordWrap="CJK",
        )
    )

    def safe(value):
        return escape(str(value))

    def cell(value):
        return Paragraph(safe(value), styles["ASATCell"])

    def compact_timestamp(value):
        """Use a readable UTC timestamp without microseconds."""
        value = str(value)
        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
            return parsed.astimezone(timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            return value

    def section(title):
        return Paragraph(safe(title), styles["Heading2"])

    def body(value):
        return Paragraph(safe(value), styles["BodyText"])

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(
            42, 30,
            "Aldron Technologies | ASAT Audit Activity Report"
        )
        canvas.drawRightString(
            document.pagesize[0] - 42,
            30,
            f"Page {document.page}",
        )
        canvas.restoreState()

    doc = SimpleDocTemplate(
        str(path),
        pagesize=(612, 792),
        rightMargin=42,
        leftMargin=42,
        topMargin=48,
        bottomMargin=50,
    )

    story = []

    story.append(
        Paragraph(
            "ALDRON TECHNOLOGIES",
            styles["ASATTitle"],
        )
    )
    story.append(
        Paragraph(
            "Security Audit Activity Report",
            styles["Heading1"],
        )
    )
    story.append(
        body(
            "Generated (UTC): "
            + datetime.now(timezone.utc).isoformat()
        )
    )
    story.append(
        body(
            "Application: Aldron Security Assessment Toolkit"
        )
    )
    story.append(
        body(
            "Report type: Local application audit evidence"
        )
    )
    story.append(
        body(
            "Applied filters: action="
            + (action or "all")
            + "; status="
            + (status or "all")
        )
    )
    story.append(Spacer(1, 14))

    story.append(section("1. Executive Summary"))
    story.append(
        body(
            "This report summarizes recorded ASAT application "
            "events, including assessment activity and scope "
            "authorization decisions. It is based on local "
            "audit records rather than independently verified "
            "network security findings."
        )
    )

    metrics = [
        ["Metric", "Count"],
        ["Total audit events", str(summary["total"])],
        ["Successful events", str(summary["success"])],
        ["Denied events", str(summary["denied"])],
        ["Started events", str(summary["started"])],
        [
            "Completed assessments",
            str(summary["completed_assessments"]),
        ],
    ]

    metrics_table = Table(
        metrics,
        colWidths=[350, 150],
        repeatRows=1,
        hAlign="LEFT",
    )
    metrics_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#17365D")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#F0F3F7")]),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey),
        ])
    )
    story.append(metrics_table)
    story.append(Spacer(1, 16))

    story.append(section("2. Security Observations"))

    if summary["denied"]:
        story.append(
            body(
                f"{summary['denied']} event(s) were recorded "
                "with a denied status. Review the corresponding "
                "audit details to determine whether additional "
                "investigation is appropriate. A denied scope "
                "validation does not by itself indicate an attack."
            )
        )
    else:
        story.append(
            body(
                "No denied events were present in the selected "
                "audit records. This does not establish that "
                "the environment is free of security issues."
            )
        )

    story.append(
        body(
            "Completed assessment events: "
            + str(summary["completed_assessments"])
            + ". These records indicate application activity, "
            "not verification of a real network scan."
        )
    )
    story.append(Spacer(1, 12))

    story.append(section("3. Detailed Audit Events"))

    import json

    rows = [[
        cell("Timestamp"),
        cell("Action"),
        cell("Status"),
        cell("Details"),
    ]]

    for event in events:
        details = json.dumps(
            event.get("details", {}),
            ensure_ascii=True,
            sort_keys=True,
        )
        rows.append([
            cell(compact_timestamp(event.get("timestamp", ""))),
            cell(event.get("action", "")),
            cell(event.get("status", "")),
            cell(details),
        ])

    evidence_table = Table(
        rows,
        colWidths=[140, 110, 65, 185],
        repeatRows=1,
        hAlign="LEFT",
    )
    evidence_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#17365D")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#F0F3F7")]),
            ("GRID", (0, 0), (-1, -1), 0.25,
             colors.lightgrey),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
        ])
    )
    story.append(evidence_table)
    story.append(Spacer(1, 16))

    story.append(section("4. Scope and Limitations"))
    story.append(
        body(
            "ASAT currently operates in synthetic assessment "
            "mode. This report summarizes application audit "
            "records only. It does not demonstrate that real "
            "hosts were scanned, vulnerabilities were confirmed, "
            "or security controls were independently validated."
        )
    )
    story.append(
        body(
            "Audit records are stored locally and are not "
            "cryptographically tamper-evident. The report "
            "should not be presented as independently "
            "certified compliance evidence."
        )
    )

    try:
        doc.build(
            story,
            onFirstPage=footer,
            onLaterPages=footer,
        )
    except Exception:
        path.unlink(missing_ok=True)
        raise

    return path, summary
