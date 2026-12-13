import json
import pytest

import asat_diagnostics as diagnostics


def test_linux_rejected(monkeypatch):
    monkeypatch.setattr(
        diagnostics.platform,
        "system",
        lambda: "Linux",
    )

    with pytest.raises(RuntimeError):
        diagnostics.collect()


def test_collects_windows_data(monkeypatch):
    monkeypatch.setattr(
        diagnostics.platform,
        "system",
        lambda: "Windows",
    )

    monkeypatch.setattr(
        diagnostics,
        "run_query",
        lambda script, timeout=45: {"test": True},
    )

    report = diagnostics.collect()

    assert len(report["checks"]) == 12
    assert diagnostics.summarize(report)["unknown"] == 0


def test_failure_is_unknown(monkeypatch):
    monkeypatch.setattr(
        diagnostics.platform,
        "system",
        lambda: "Windows",
    )

    def fail(script, timeout=45):
        raise RuntimeError("Access denied")

    monkeypatch.setattr(
        diagnostics,
        "run_query",
        fail,
    )

    report = diagnostics.collect()

    assert diagnostics.summarize(report)["unknown"] == 12


def test_reports_created(tmp_path):
    report = {
        "checks": [{
            "name": "example",
            "status": "COLLECTED",
            "data": {"value": True},
        }]
    }

    json_path, html_path = diagnostics.save_reports(
        report, tmp_path
    )

    assert json_path.exists()
    assert html_path.exists()
    assert json.loads(
        json_path.read_text()
    )["checks"][0]["name"] == "example"


def test_html_escaping(tmp_path):
    report = {
        "checks": [{
            "name": "<script>alert(1)</script>",
            "status": "COLLECTED",
            "data": {"value": "<unsafe>"},
        }]
    }

    _, html_path = diagnostics.save_reports(
        report, tmp_path
    )

    content = html_path.read_text()

    assert "&lt;script&gt;" in content
    assert "<script>" not in content
