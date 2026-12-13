import json
from pathlib import Path

import audit_exporter
from audit_exporter import load_audit_events


def test_shared_audit_path_exists():
    assert isinstance(audit_exporter.AUDIT_PATH, Path)


def test_exporter_uses_shared_path_by_default(monkeypatch, tmp_path):
    log = tmp_path / "audit.jsonl"
    event = {
        "timestamp": "2026-01-01T00:00:00Z",
        "application": "ASAT",
        "action": "assessment_complete",
        "status": "success",
        "details": {},
    }

    log.write_text(json.dumps(event) + chr(10), encoding="utf-8")
    monkeypatch.setattr(audit_exporter, "AUDIT_PATH", log)

    events = load_audit_events()
    assert len(events) == 1
    assert events[0]["action"] == "assessment_complete"


def test_explicit_audit_path_remains_supported(tmp_path):
    log = tmp_path / "audit.jsonl"
    event = {"action": "test", "status": "success"}
    log.write_text(json.dumps(event) + chr(10), encoding="utf-8")

    events = load_audit_events(audit_path=log)
    assert len(events) == 1
