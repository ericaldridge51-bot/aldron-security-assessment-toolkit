import json
from typer.testing import CliRunner
import asat
import audit_logger

runner = CliRunner()


def test_audit_history_valid(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_logger, "AUDIT_PATH", tmp_path / "logs" / "audit.jsonl")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "logs").mkdir()

    events = [
        {
            "timestamp": "2026-12-13T01:00:00Z",
            "action": "assessment_start",
            "status": "started",
            "details": {"mode": "synthetic"},
        },
        {
            "timestamp": "2026-12-13T01:01:00Z",
            "action": "assessment_complete",
            "status": "success",
            "details": {"mode": "synthetic"},
        },
    ]

    with (tmp_path / "logs/audit.jsonl").open("w") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")

    result = runner.invoke(asat.app, ["audit-history"])

    assert result.exit_code == 0, result.output
    assert "assessment_start" in result.output
    assert "assessment_complete" in result.output


def test_audit_history_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_logger, "AUDIT_PATH", tmp_path / "logs" / "audit.jsonl")
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(asat.app, ["audit-history"])

    assert result.exit_code == 0
    assert "No audit history found" in result.output


def test_audit_history_invalid_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_logger, "AUDIT_PATH", tmp_path / "logs" / "audit.jsonl")
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(
        asat.app, ["audit-history", "--limit", "0"]
    )

    assert result.exit_code != 0
    assert "Limit must be at least 1" in result.output


def test_audit_history_malformed_entry(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_logger, "AUDIT_PATH", tmp_path / "logs" / "audit.jsonl")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "logs").mkdir()

    (tmp_path / "logs/audit.jsonl").write_text(
        "invalid json\n"
        + json.dumps({
            "timestamp": "2026-12-13T01:00:00Z",
            "action": "assessment_complete",
            "status": "success",
            "details": {},
        })
        + "\n"
    )

    result = runner.invoke(asat.app, ["audit-history"])

    assert result.exit_code == 0, result.output
    assert "assessment_complete" in result.output
