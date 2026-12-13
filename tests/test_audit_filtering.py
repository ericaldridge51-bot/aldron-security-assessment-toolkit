import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def audit_environment(tmp_path):
    import shutil

    for name in (
        "asat.py",
        "audit_logger.py",
        "assessment_engine.py",
        "config_loader.py",
        "pdf_report.py",
        "severity_summary.py",
        "input_validator.py",
    ):
        shutil.copy2(ROOT / name, tmp_path / name)

    (tmp_path / "config").mkdir()
    shutil.copy2(
        ROOT / "config" / "asat.json",
        tmp_path / "config" / "asat.json",
    )

    (tmp_path / "pyproject.toml").write_text(chr(10).join(["[project]", chr(110) + "ame = " + chr(34) + "asat-test" + chr(34), ""]))
    (tmp_path / "logs").mkdir()

    events = [
        {
            "timestamp": "2026-12-13T01:00:00Z",
            "action": "scope_validation",
            "status": "denied",
            "details": {"target": "192.0.2.10"},
        },
        {
            "timestamp": "2026-12-13T01:01:00Z",
            "action": "assessment_start",
            "status": "started",
            "details": {"mode": "synthetic"},
        },
        {
            "timestamp": "2026-12-13T01:02:00Z",
            "action": "assessment_complete",
            "status": "success",
            "details": {"mode": "synthetic"},
        },
    ]

    (tmp_path / "logs" / "audit.jsonl").write_text(
        "".join(json.dumps(e) + "\n" for e in events),
        encoding="utf-8",
    )

    return tmp_path


def run_history(directory, *args):
    return subprocess.run(
        [sys.executable, "asat.py", "audit-history", *args],
        cwd=directory,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_filter_action(audit_environment):
    result = run_history(
        audit_environment,
        "--action", "assessment_complete",
    )
    assert result.returncode == 0
    assert "assessment_complete" in result.stdout
    assert "scope_validation" not in result.stdout


def test_filter_status(audit_environment):
    result = run_history(
        audit_environment,
        "--status", "denied",
    )
    assert result.returncode == 0
    assert "denied" in result.stdout
    assert "assessment_complete" not in result.stdout


def test_combined_filters(audit_environment):
    result = run_history(
        audit_environment,
        "--action", "scope_validation",
        "--status", "denied",
    )
    assert result.returncode == 0
    assert "scope_validation" in result.stdout
    assert "assessment_complete" not in result.stdout


def test_invalid_limit(audit_environment):
    result = run_history(
        audit_environment,
        "--limit", "0",
    )
    assert result.returncode != 0
    assert "Limit must be at least 1" in result.stdout


def test_missing_audit_log(audit_environment):
    (audit_environment / "logs" / "audit.jsonl").unlink()

    result = run_history(audit_environment)

    assert result.returncode == 0
    assert "No audit history found" in result.stdout
