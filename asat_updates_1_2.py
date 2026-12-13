
"""ASAT Updates 1 and 2: dashboard and report history."""

import json
import os
from pathlib import Path


def folders():
    home = Path.home()
    result = [
        home / "Downloads" / "ASAT-Results" / "reports",
        home / "Downloads" / "reports",
    ]

    local = os.environ.get("LOCALAPPDATA")
    if local:
        result.append(
            Path(local) / "Aldron Technologies" / "ASAT" / "reports"
        )

    existing = globals().get("REPORT_DIRECTORY")
    if existing:
        result.append(Path(existing))

    return result


def reports():
    found = {}

    for folder in folders():
        if not folder.is_dir():
            continue

        for path in folder.glob("ASAT-*"):
            if path.is_file() and path.suffix.lower() in (
                ".json", ".pdf", ".html", ".csv"
            ):
                found[str(path.resolve()).lower()] = path

    return sorted(
        found.values(),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )


def metrics():
    empty = {
        "PASS": 0,
        "FAIL": 0,
        "REVIEW": 0,
        "UNKNOWN": 0,
    }

    for path in reports():
        if not (
            path.name.upper().startswith("ASAT-WINDOWS-LOCAL-")
            and path.suffix.lower() == ".json"
        ):
            continue

        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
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
            result = dict(empty)
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                status = str(
                    finding.get("result", finding.get("status", "UNKNOWN"))
                ).upper()
                result[status if status in result else "UNKNOWN"] += 1
            return path, result

        summary = data.get("summary")
        if isinstance(summary, dict):
            result = dict(empty)
            valid = False
            for key, value in summary.items():
                key = str(key).upper()
                if key in result:
                    try:
                        result[key] = max(0, int(value))
                        valid = True
                    except (TypeError, ValueError):
                        pass
            if valid:
                return path, result

    return None, empty


def install(Desktop):
    if getattr(Desktop, "_asat_updates_1_2", False):
        return

    original_show = Desktop.show_dashboard
    original_reports = Desktop.refresh_reports
    original_metrics = Desktop.refresh_metrics

    def refresh_reports(self):
        original_reports(self)
        self.report_paths = reports()

        for name in ("recent_list", "recent_reports_list", "reports_list"):
            widget = getattr(self, name, None)
            if widget is None:
                continue
            try:
                if widget.winfo_exists():
                    widget.delete(0, "end")
                    for path in self.report_paths[:10]:
                        widget.insert("end", path.name)
            except Exception:
                pass

    def refresh_metrics(self):
        original_metrics(self)
        path, counts = metrics()

        total = sum(counts.values())

        self.asat_latest_report = path
        self.asat_latest_counts = counts

        values = {
            "checks_var": total,
            "total_var": total,
            "passed_var": counts["PASS"],
            "pass_var": counts["PASS"],
            "review_var": counts["REVIEW"],
            "other_var": counts["FAIL"] + counts["UNKNOWN"],
            "fail_var": counts["FAIL"],
            "unknown_var": counts["UNKNOWN"],
        }

        for name, value in values.items():
            variable = getattr(self, name, None)
            if hasattr(variable, "set"):
                variable.set(str(value))

        last = getattr(self, "last_report_var", None)
        if hasattr(last, "set"):
            last.set(
                path.name if path else "No evaluated assessment available"
            )

    def show_dashboard(self):
        original_show(self)
        self.refresh_reports()
        self.refresh_metrics()

    Desktop.refresh_reports = refresh_reports
    Desktop.refresh_metrics = refresh_metrics
    Desktop.show_dashboard = show_dashboard
    Desktop._asat_updates_1_2 = True
