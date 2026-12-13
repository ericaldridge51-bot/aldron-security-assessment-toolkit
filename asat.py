from audit_logger import log_event
from config_loader import load_config
from severity_summary import summarize_findings
from pdf_report import generate_pdf
import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from assessment_engine import run_assessment, save_assessment

app = typer.Typer(
    help="Aldron Security Assessment Toolkit"
)
console = Console()


@app.command()
def version():
    """Show application version."""
    console.print("ASAT v1.0.0rc1")


def _scan_with_audit():
    """Run a synthetic security assessment."""
    config = load_config()
    console.print(
        f"ASAT {config['version']} - {config['assessment_mode']} mode"
    )
    hosts = [
        {"ip": "192.0.2.10", "port": 23, "service": "Telnet"},
        {"ip": "192.0.2.20", "port": 22, "service": "SSH"},
        {"ip": "192.0.2.30", "port": 80, "service": "HTTP"},
        {"ip": "192.0.2.40", "port": 21, "service": "FTP"},
    ]

    report = run_assessment(hosts)
    formats = config["report_formats"]
    output = None

    if "json" in formats:
        output = save_assessment(report)

    table = Table(title="ASAT v1.0.0rc1 - Synthetic Assessment")
    for name in ("Host", "Port", "Service", "Severity"):
        table.add_column(name)

    for finding in report["findings"]:
        table.add_row(
            finding["ip"],
            str(finding["port"]),
            finding["service"],
            finding["severity"],
        )

    console.print(table)
    summary = summarize_findings(report["findings"])
    console.print("\nSeverity Summary")
    for level, count in summary.items():
        console.print(f"{level}: {count}")

    if output is not None:
        console.print(f"Assessment saved: {output}")

    if "pdf" in formats:
        if output is not None:
            pdf_path = output.with_suffix(".pdf")
        else:
            from datetime import datetime, timezone
            timestamp = datetime.now(timezone.utc).strftime(
                "%Y%m%d-%H%M%S-%f"
            )
            pdf_path = Path("reports") / f"ASAT-{timestamp}.pdf"
            pdf_path.parent.mkdir(exist_ok=True)

        generate_pdf(report, pdf_path)
        console.print(f"PDF saved: {pdf_path}")



@app.command()
def scan():
    """Run a synthetic security assessment with audit logging."""
    log_event("assessment_start", "started", {
        "mode": "synthetic"
    })

    try:
        _scan_with_audit()
    except Exception as exc:
        log_event("assessment_failed", "failed", {
            "error_type": type(exc).__name__
        })
        raise
    else:
        log_event("assessment_complete", "success", {
            "mode": "synthetic"
        })


@app.command()
def history():
    """List previous assessment reports."""
    reports = sorted(
        [
            *Path("reports").glob("ASAT-*.json"),
            *Path("reports").glob("ASAT-*.pdf"),
        ],
        reverse=True,
    )

    if not reports:
        console.print("No assessment history found.")
        return

    for report in reports[:20]:
        console.print(report)




@app.command("audit-history")
def audit_history(
    limit: int = 20,
    action: str = "",
    status: str = "",
):
    """Display and filter recent ASAT audit events."""
    import json
    from rich.table import Table

    from audit_logger import AUDIT_PATH
    audit_path = AUDIT_PATH

    if limit < 1:
        console.print("Limit must be at least 1.")
        raise typer.Exit(code=1)

    if not audit_path.exists():
        console.print("No audit history found.")
        return

    events = []

    for line in audit_path.read_text(
        encoding="utf-8"
    ).splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        if action and event.get("action") != action:
            continue

        if status and event.get("status") != status:
            continue

        events.append(event)

    events = events[-limit:]

    if not events:
        console.print("No matching audit events found.")
        return

    table = Table(title="ASAT Audit History")

    for column in (
        "Timestamp", "Action", "Status", "Details"
    ):
        table.add_column(column)

    for event in events:
        table.add_row(
            str(event.get("timestamp", "")),
            str(event.get("action", "")),
            str(event.get("status", "")),
            json.dumps(event.get("details", {})),
        )

    console.print(table)



@app.command("audit-export")
def audit_export(
    format: str = "json",
    action: str = "",
    status: str = "",
):
    """Export filtered audit evidence to JSON or CSV."""
    from audit_exporter import export_audit

    try:
        path, count = export_audit(
            format=format,
            action=action or None,
            status=status or None,
        )
    except ValueError as exc:
        console.print(str(exc))
        raise typer.Exit(code=1)

    if path is None:
        console.print("No matching audit events found.")
        return

    console.print(f"Exported {count} audit events.")
    console.print(f"File: {path}")



@app.command("audit-report")
def audit_report(
    action: str = "",
    status: str = "",
):
    """Generate a professional PDF audit activity report."""
    from audit_pdf_report import generate_audit_pdf

    path, summary = generate_audit_pdf(
        action=action or None,
        status=status or None,
    )

    if path is None:
        console.print("No matching audit events found.")
        return

    console.print("ASAT PDF audit report generated.")
    console.print(f"Total events: {summary['total']}")
    console.print(f"Denied events: {summary['denied']}")
    console.print(
        "Completed assessments: "
        f"{summary['completed_assessments']}"
    )
    console.print(f"File: {path}")



@app.command("scan-local")
def scan_local():
    """Collect real local Windows security configuration."""
    import json
    import platform
    from datetime import datetime, timezone
    from windows_local_assessment import collect_windows_security

    if platform.system() != "Windows":
        console.print(
            "scan-local must run on a Windows computer."
        )
        raise typer.Exit(code=1)

    log_event(
        "local_assessment_start",
        "started",
        {"mode": "windows_local_configuration"},
    )

    try:
        report = collect_windows_security()
        from windows_security_evaluator import evaluate
        from windows_security_pdf import generate_windows_pdf
        assessment = evaluate(report)
        report["evaluation"] = assessment

        report["timestamp"] = datetime.now(
            timezone.utc
        ).isoformat()

        output_dir = Path("reports")
        output_dir.mkdir(parents=True, exist_ok=True)

        stamp = datetime.now(timezone.utc).strftime(
            "%Y%m%d-%H%M%S-%f"
        )
        output = output_dir / (
            f"ASAT-WINDOWS-LOCAL-{stamp}.json"
        )

        pdf_output = output.with_suffix(".pdf")
        generate_windows_pdf(assessment, pdf_output)

        with output.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2)

    except Exception as exc:
        log_event(
            "local_assessment_failed",
            "failed",
            {"error_type": type(exc).__name__},
        )
        console.print("Local assessment failed.")
        raise typer.Exit(code=1)

    log_event(
        "local_assessment_complete",
        "success",
        {"mode": "windows_local_configuration"},
    )

    console.print(
        "Windows security configuration collected."
    )

    for item in report["checks"]:
        console.print(
            f"{item['check']}: {item['status']}"
        )

    console.print(f"Report saved: {output}")
    console.print(f"PDF saved: {pdf_output}")
    console.print(f"Assessment summary: {assessment['summary']}")



@app.command("diagnostics")
def diagnostics():
    """Collect read-only Windows diagnostic evidence."""
    import platform
    from asat_diagnostics import (
        collect,
        summarize,
        save_reports,
    )

    if platform.system() != "Windows":
        console.print("Diagnostics require Windows.")
        raise typer.Exit(code=1)

    console.print("Collecting Windows diagnostics...")

    report = collect()
    json_path, html_path = save_reports(report)
    summary = summarize(report)

    console.print(
        f"Collected: {summary['collected']}/"
        f"{summary['total']}"
    )
    console.print(
        f"Unknown: {summary['unknown']}"
    )
    console.print(f"JSON: {json_path}")
    console.print(f"HTML: {html_path}")

if __name__ == "__main__":
    app()
