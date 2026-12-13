import json
import os
import stat

import pytest

from audit_pdf_report import (
    generate_audit_pdf,
    summarize_events,
)


@pytest.fixture
def audit_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    events = [
        {
            "timestamp": "2026-12-13T01:00:00Z",
            "application": "ASAT",
            "action": "scope_validation",
            "status": "denied",
            "details": {"target": "198.51.100.10"},
        },
        {
            "timestamp": "2026-12-13T01:01:00Z",
            "application": "ASAT",
            "action": "assessment_start",
            "status": "started",
            "details": {"mode": "synthetic"},
        },
        {
            "timestamp": "2026-12-13T01:02:00Z",
            "application": "ASAT",
            "action": "assessment_complete",
            "status": "success",
            "details": {"mode": "synthetic"},
        },
    ]
    path.write_text(
        "".join(json.dumps(e) + "\n" for e in events),
        encoding="utf-8",
    )
    return path


def test_summary_counts():
    events = [
        {"action": "scope_validation", "status": "denied"},
        {"action": "assessment_complete", "status": "success"},
    ]
    result = summarize_events(events)
    assert result["total"] == 2
    assert result["denied"] == 1
    assert result["completed_assessments"] == 1


def test_pdf_created(audit_log, tmp_path):
    path, summary = generate_audit_pdf(
        audit_path=audit_log,
        output_dir=tmp_path / "reports",
    )
    assert path.exists()
    assert path.read_bytes().startswith(b"%PDF")
    assert summary["total"] == 3


def test_denied_filter(audit_log, tmp_path):
    path, summary = generate_audit_pdf(
        audit_path=audit_log,
        output_dir=tmp_path / "reports",
        status="denied",
    )
    assert path.exists()
    assert summary["total"] == 1
    assert summary["denied"] == 1


def test_action_filter(audit_log, tmp_path):
    path, summary = generate_audit_pdf(
        audit_path=audit_log,
        output_dir=tmp_path / "reports",
        action="assessment_complete",
    )
    assert path.exists()
    assert summary["completed_assessments"] == 1


def test_combined_filters(audit_log, tmp_path):
    path, summary = generate_audit_pdf(
        audit_path=audit_log,
        output_dir=tmp_path / "reports",
        action="scope_validation",
        status="denied",
    )
    assert path.exists()
    assert summary["total"] == 1


def test_missing_log(tmp_path):
    path, summary = generate_audit_pdf(
        audit_path=tmp_path / "missing.jsonl",
        output_dir=tmp_path / "reports",
    )
    assert path is None
    assert summary is None


def test_no_matching_events(audit_log, tmp_path):
    path, summary = generate_audit_pdf(
        audit_path=audit_log,
        output_dir=tmp_path / "reports",
        status="critical",
    )
    assert path is None
    assert summary is None


@pytest.mark.skipif(os.name != "posix", reason="POSIX only")
def test_pdf_permissions(audit_log, tmp_path):
    path, _ = generate_audit_pdf(
        audit_path=audit_log,
        output_dir=tmp_path / "reports",
    )
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
