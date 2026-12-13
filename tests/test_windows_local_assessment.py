
"""Windows local assessment regression tests."""

import subprocess
import pytest
import windows_local_assessment as local


def test_rejects_linux(monkeypatch):
    monkeypatch.setattr(
        local.platform, "system", lambda: "Linux"
    )
    with pytest.raises(RuntimeError):
        local.collect_windows_security()


def test_collects_six_checks(monkeypatch):
    monkeypatch.setattr(
        local.platform, "system", lambda: "Windows"
    )
    monkeypatch.setattr(
        local,
        "run_powershell",
        lambda script, timeout=30: {"enabled": True},
    )

    report = local.collect_windows_security()

    assert len(report["checks"]) == 8
    assert all(
        check["status"] == "collected"
        for check in report["checks"]
    )


def test_timeout_is_unknown(monkeypatch):
    def timeout(script, timeout=30):
        raise subprocess.TimeoutExpired(
            "powershell.exe", 30
        )

    monkeypatch.setattr(local, "run_powershell", timeout)

    result = local.collect_check(
        "defender", "Get-MpComputerStatus"
    )

    assert result["status"] == "unknown"


def test_json_parsing(monkeypatch):
    class Result:
        returncode = 0
        stdout = '{"Enabled":true}'
        stderr = ""

    monkeypatch.setattr(
        local.subprocess,
        "run",
        lambda *args, **kwargs: Result(),
    )

    assert local.run_powershell(
        "Get-NetFirewallProfile"
    )["Enabled"] is True
