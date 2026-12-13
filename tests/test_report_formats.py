import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "formats",
    [
        ["json"],
        ["pdf"],
        ["json", "pdf"],
    ],
)
def test_report_formats(tmp_path, formats):
    config_path = ROOT / "config" / "asat.json"
    original = json.loads(
        config_path.read_text(encoding="utf-8")
    )

    config = dict(original)
    config["report_formats"] = formats

    # Run against an isolated copy to avoid changing
    # the live ASAT configuration or reports.
    import shutil

    for name in (
        "asat.py",
        "assessment_engine.py",
        "config_loader.py",
        "pdf_report.py",
        "severity_summary.py",
        "input_validator.py",
        "audit_logger.py",
    ):
        shutil.copy2(ROOT / name, tmp_path / name)

    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "asat.json").write_text(
        json.dumps(config),
        encoding="utf-8",
    )

    result = subprocess.run(
        [sys.executable, "asat.py", "scan"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 0, result.stderr

    reports = tmp_path / "reports"
    json_files = list(reports.glob("ASAT-*.json"))
    pdf_files = list(reports.glob("ASAT-*.pdf"))

    assert bool(json_files) == ("json" in formats)
    assert bool(pdf_files) == ("pdf" in formats)
