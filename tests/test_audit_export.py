import csv
import json
import os
import stat

import pytest

from audit_exporter import export_audit, load_audit_events


@pytest.fixture
def sample_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    records = [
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
        "".join(json.dumps(r) + "\n" for r in records),
        encoding="utf-8",
    )
    return path


def test_load_all(sample_log):
    assert len(load_audit_events(sample_log)) == 3


def test_action_filter(sample_log):
    events = load_audit_events(
        sample_log, action="assessment_complete"
    )
    assert len(events) == 1
    assert events[0]["status"] == "success"


def test_status_filter(sample_log):
    events = load_audit_events(sample_log, status="denied")
    assert len(events) == 1


def test_combined_filter(sample_log):
    events = load_audit_events(
        sample_log,
        action="scope_validation",
        status="denied",
    )
    assert len(events) == 1


def test_json_export(sample_log, tmp_path):
    path, count = export_audit(
        format="json",
        audit_path=sample_log,
        output_dir=tmp_path / "exports",
    )
    data = json.loads(path.read_text(encoding="utf-8"))
    assert count == 3
    assert data["event_count"] == 3
    assert len(data["events"]) == 3


def test_csv_export(sample_log, tmp_path):
    path, count = export_audit(
        format="csv",
        audit_path=sample_log,
        output_dir=tmp_path / "exports",
    )
    with path.open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    assert count == 3
    assert len(rows) == 3
    assert rows[0]["action"] == "scope_validation"


def test_filtered_export(sample_log, tmp_path):
    path, count = export_audit(
        format="json",
        status="denied",
        audit_path=sample_log,
        output_dir=tmp_path / "exports",
    )
    data = json.loads(path.read_text(encoding="utf-8"))
    assert count == 1
    assert data["events"][0]["status"] == "denied"


def test_invalid_format(sample_log, tmp_path):
    with pytest.raises(ValueError):
        export_audit(
            format="xml",
            audit_path=sample_log,
            output_dir=tmp_path / "exports",
        )


def test_missing_log(tmp_path):
    path, count = export_audit(
        audit_path=tmp_path / "missing.jsonl",
        output_dir=tmp_path / "exports",
    )
    assert path is None
    assert count == 0


def test_malformed_records(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text(
        "invalid json\n"
        + json.dumps({
            "timestamp": "2026-12-13T01:00:00Z",
            "action": "assessment_complete",
            "status": "success",
        })
        + "\n"
        + "null\n",
        encoding="utf-8",
    )
    assert len(load_audit_events(path)) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_restricted_file_permissions(sample_log, tmp_path):
    path, _ = export_audit(
        audit_path=sample_log,
        output_dir=tmp_path / "exports",
    )
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_original_log_unchanged(sample_log, tmp_path):
    original = sample_log.read_bytes()
    export_audit(
        audit_path=sample_log,
        output_dir=tmp_path / "exports",
    )
    assert sample_log.read_bytes() == original
