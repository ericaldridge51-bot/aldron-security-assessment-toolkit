
"""
ASAT Phase 2
Desktop reliability, reporting and assessment execution helpers.

Copyright Aldron Technologies.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
from collections import Counter
from datetime import datetime
from pathlib import Path


APP_NAME = "ASAT"
ASSESSMENT_TIMEOUT = 180


def application_directory():
    """Use a persistent directory for reports and logs."""
    if sys.platform == "win32":
        base = Path(
            os.environ.get(
                "LOCALAPPDATA",
                str(Path.home() / "AppData" / "Local"),
            )
        )
        return base / "Aldron Technologies" / "ASAT"

    return Path.home() / ".local" / "share" / "asat"


def reports_directory():
    path = application_directory() / "reports"
    path.mkdir(parents=True, exist_ok=True)
    return path


def logs_directory():
    path = application_directory() / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def configure_logging():
    path = logs_directory() / "asat-desktop.log"

    logger = logging.getLogger("asat.phase2")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        handler = logging.FileHandler(
            path,
            encoding="utf-8",
        )

        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s | %(levelname)s | %(message)s"
            )
        )

        logger.addHandler(handler)

    return logger


LOGGER = configure_logging()


def list_reports(limit=100):
    """Return actual report files, newest first."""
    directory = reports_directory()

    extensions = {".pdf", ".html", ".json", ".csv"}

    files = [
        path
        for path in directory.iterdir()
        if path.is_file()
        and path.suffix.lower() in extensions
    ]

    return sorted(
        files,
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )[:limit]


def open_report(path):
    """Open a report using the operating system."""
    path = Path(path).resolve()

    directory = reports_directory().resolve()

    if directory not in path.parents:
        raise ValueError("Report is outside ASAT reports directory")

    if not path.is_file():
        raise FileNotFoundError(
            f"Report no longer exists: {path.name}"
        )

    if path.suffix.lower() not in {
        ".pdf", ".html", ".json", ".csv"
    }:
        raise ValueError("Unsupported report format")

    LOGGER.info("Opening report: %s", path.name)

    if sys.platform == "win32":
        os.startfile(str(path))
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


def load_latest_assessment():
    """Find the newest usable local Windows assessment JSON."""
    candidates = [
        path
        for path in list_reports(limit=1000)
        if path.name.startswith("ASAT-WINDOWS-LOCAL-")
        and path.suffix.lower() == ".json"
    ]

    for path in candidates:
        try:
            with path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)

            if isinstance(data, dict):
                return path, data

        except (OSError, ValueError) as exc:
            LOGGER.warning(
                "Could not read %s: %s",
                path.name,
                type(exc).__name__,
            )

    return None, None


def extract_statuses(data):
    """Collect assessment statuses without treating inventory as PASS."""
    allowed = {
        "PASS", "FAIL", "REVIEW", "UNKNOWN"
    }

    statuses = []

    def walk(value, depth=0):
        if depth > 12:
            return

        if isinstance(value, dict):
            for key, item in value.items():
                if (
                    key.lower() == "status"
                    and isinstance(item, str)
                    and item.upper() in allowed
                ):
                    statuses.append(item.upper())

                elif isinstance(item, (dict, list)):
                    walk(item, depth + 1)

        elif isinstance(value, list):
            for item in value:
                walk(item, depth + 1)

    walk(data)

    return statuses


def assessment_summary():
    """Return counts from the latest assessment, if available."""
    path, data = load_latest_assessment()

    if data is None:
        return {
            "checks": 0,
            "passed": 0,
            "review": 0,
            "other": 0,
            "source": None,
        }

    statuses = extract_statuses(data)

    counts = Counter(statuses)

    return {
        "checks": len(statuses),
        "passed": counts["PASS"],
        "review": counts["REVIEW"],
        "other": counts["FAIL"] + counts["UNKNOWN"],
        "source": str(path),
    }


class AssessmentRunner:
    """Run one assessment at a time, off the GUI thread."""

    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.process = None

    def start(
        self,
        command,
        on_complete=None,
        on_error=None,
        timeout=ASSESSMENT_TIMEOUT,
    ):
        with self.lock:
            if self.running:
                raise RuntimeError(
                    "An assessment is already running"
                )

            self.running = True

        def worker():
            try:
                LOGGER.info(
                    "Starting assessment command: %s",
                    command,
                )

                result = subprocess.run(
                    command,
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                    errors="replace",
                )

                if result.returncode != 0:
                    message = (
                        result.stderr[-3000:]
                        or result.stdout[-3000:]
                        or f"Exit code {result.returncode}"
                    )

                    raise RuntimeError(message)

                LOGGER.info(
                    "Assessment completed successfully"
                )

                if on_complete:
                    on_complete(result.stdout)

            except subprocess.TimeoutExpired:
                message = (
                    f"Assessment exceeded {timeout} seconds. "
                    "The process was stopped."
                )

                LOGGER.error(message)

                if on_error:
                    on_error(message)

            except Exception as exc:
                LOGGER.exception(
                    "Assessment execution failed"
                )

                if on_error:
                    on_error(str(exc))

            finally:
                with self.lock:
                    self.running = False

        thread = threading.Thread(
            target=worker,
            daemon=True,
        )

        thread.start()

        return thread


def safe_gui_callback(root, callback, *args):
    """
    Schedule GUI updates on the Tk main thread.

    Call from the Tk thread; do not call Tk methods
    directly from a worker thread.
    """
    root.after(
        0,
        lambda: callback(*args),
    )


def system_status():
    return {
        "application": APP_NAME,
        "version": "phase2",
        "report_directory": str(reports_directory()),
        "log_directory": str(logs_directory()),
        "report_count": len(list_reports()),
        "assessment_timeout": ASSESSMENT_TIMEOUT,
        "timestamp": datetime.now().isoformat(),
    }


if __name__ == "__main__":
    print(json.dumps(system_status(), indent=2))
