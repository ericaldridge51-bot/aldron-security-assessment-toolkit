"""
Aldron Technologies
ASAT Dashboard Repair

Read-only report discovery and live dashboard metrics.
"""

import json
import os
from pathlib import Path


def report_directories():
    home = Path.home()

    folders = [
        home / "Downloads" / "ASAT-Results" / "reports",
        home / "Downloads" / "reports",
    ]

    local = os.environ.get("LOCALAPPDATA")

    if local:
        folders.append(
            Path(local)
            / "Aldron Technologies"
            / "ASAT"
            / "reports"
        )

    return folders


def discover_reports():
    results = []
    seen = set()

    for folder in report_directories():
        if not folder.is_dir():
            continue

        for path in folder.glob("ASAT-*"):
            if not path.is_file():
                continue

            if path.suffix.lower() not in (
                ".json", ".pdf", ".html", ".csv"
            ):
                continue

            key = str(path.resolve()).lower()

            if key not in seen:
                seen.add(key)
                results.append(path)

    return sorted(
        results,
        key=lambda p: p.stat().st_mtime,
        reverse=True
    )


def latest_metrics():
    counts = {
        "PASS": 0,
        "FAIL": 0,
        "REVIEW": 0,
        "UNKNOWN": 0,
    }

    for path in discover_reports():
        if path.suffix.lower() != ".json":
            continue

        if not path.name.startswith(
            "ASAT-WINDOWS-LOCAL-"
        ):
            continue

        try:
            data = json.loads(
                path.read_text(encoding="utf-8-sig")
            )
        except (OSError, ValueError):
            continue

        findings = data.get("findings")

        if not findings:
            evaluations = data.get("evaluations")

            if isinstance(evaluations, list):
                findings = evaluations

            elif isinstance(evaluations, dict):
                findings = evaluations.get("findings")

        if isinstance(findings, list) and findings:
            result = dict(counts)

            for finding in findings:
                if not isinstance(finding, dict):
                    continue

                status = str(
                    finding.get(
                        "result",
                        finding.get("status", "UNKNOWN")
                    )
                ).upper()

                if status not in result:
                    status = "UNKNOWN"

                result[status] += 1

            return path, result

        summary = data.get("summary")

        if isinstance(summary, dict):
            result = dict(counts)
            found = False

            for key, value in summary.items():
                key = str(key).upper()

                if key in result:
                    try:
                        result[key] = int(value)
                        found = True
                    except (TypeError, ValueError):
                        pass

            if found:
                return path, result

    return None, counts


def install(Desktop):
    original_refresh = Desktop.refresh_metrics
    original_reports = Desktop.refresh_reports

    def refresh_metrics(self):
        original_refresh(self)

        path, counts = latest_metrics()

        self.asat_latest_report = path
        self.asat_latest_counts = counts

        # Update known dashboard variables.
        mapping = {
            "checks_var": sum(counts.values()),
            "total_var": sum(counts.values()),
            "passed_var": counts["PASS"],
            "pass_var": counts["PASS"],
            "review_var": counts["REVIEW"],
            "other_var": (
                counts["FAIL"] + counts["UNKNOWN"]
            ),
        }

        for name, value in mapping.items():
            variable = getattr(self, name, None)

            if hasattr(variable, "set"):
                variable.set(str(value))

    def refresh_reports(self):
        original_reports(self)

        self.report_paths = discover_reports()

    Desktop.refresh_metrics = refresh_metrics
    Desktop.refresh_reports = refresh_reports
