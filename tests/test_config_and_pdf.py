import pytest
from config_loader import load_config
from pdf_report import generate_pdf
from assessment_engine import run_assessment


def test_configuration():
    config = load_config()
    assert config["assessment_mode"] == "synthetic"
    assert config["network_scanning_enabled"] is False


def test_pdf_generation(tmp_path):
    report = run_assessment([
        {
            "ip": "192.0.2.10",
            "port": 23,
            "service": "Telnet"
        }
    ])

    output = tmp_path / "test-report.pdf"
    generate_pdf(report, output)

    assert output.exists()
    assert output.read_bytes().startswith(b"%PDF-")


def test_pdf_escapes_special_characters(tmp_path):
    report = run_assessment([
        {
            "ip": "192.0.2.10",
            "port": 23,
            "service": "Telnet"
        }
    ])
    report["findings"][0]["recommendation"] = (
        "Review <service> & restrict access."
    )

    output = tmp_path / "escaped.pdf"
    generate_pdf(report, output)

    assert output.exists()
    assert output.stat().st_size > 0
