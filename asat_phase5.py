
"""
ASAT Phase 5
Build validation, package verification and diagnostics.

Aldron Technologies
"""

from __future__ import annotations

import ast
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZipFile

from asat_phase4 import file_sha256


REQUIRED_MODULES = [
    "asat.py",
    "asat_desktop.py",
    "asat_diagnostics.py",
    "windows_local_assessment.py",
    "windows_security_evaluator.py",
    "windows_security_pdf.py",
    "asat_phase4.py",
    "asat_phase5.py",
]


def validate_python_file(path):
    path = Path(path)

    try:
        ast.parse(
            path.read_text(encoding="utf-8")
        )

        return {
            "file": str(path),
            "valid": True,
            "error": None,
        }

    except (SyntaxError, UnicodeError) as exc:
        return {
            "file": str(path),
            "valid": False,
            "error": str(exc),
        }


def validate_project(directory):
    directory = Path(directory)

    results = []

    for filename in REQUIRED_MODULES:
        path = directory / filename

        if not path.is_file():
            results.append({
                "file": filename,
                "valid": False,
                "error": "Missing file",
            })
            continue

        results.append(
            validate_python_file(path)
        )

    return {
        "valid": all(
            result["valid"]
            for result in results
        ),
        "results": results,
    }


def inspect_wheel(path):
    path = Path(path)

    if not path.is_file():
        raise FileNotFoundError(path)

    with ZipFile(path) as archive:
        names = archive.namelist()

        missing = [
            name
            for name in REQUIRED_MODULES
            if name not in names
        ]

        return {
            "wheel": path.name,
            "sha256": file_sha256(path),
            "module_count": len(
                [n for n in names if n.endswith(".py")]
            ),
            "missing": missing,
            "valid": not missing,
        }


def environment_report():
    return {
        "application": "ASAT",
        "phase": 5,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "architecture": platform.machine(),
    }


def generate_build_report(
    project_directory,
    wheel_path=None,
):
    project_directory = Path(project_directory)

    report = {
        "environment": environment_report(),
        "source": validate_project(
            project_directory
        ),
    }

    if wheel_path is not None:
        report["wheel"] = inspect_wheel(
            wheel_path
        )

    destination = (
        project_directory
        / "build-validation.json"
    )

    destination.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    return destination
