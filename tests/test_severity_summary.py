import pytest
from severity_summary import summarize_findings


def test_severity_counts():
    findings = [
        {"severity": "HIGH"},
        {"severity": "MEDIUM"},
        {"severity": "MEDIUM"},
        {"severity": "INFO"},
    ]
    result = summarize_findings(findings)
    assert result["HIGH"] == 1
    assert result["MEDIUM"] == 2
    assert result["INFO"] == 1


def test_empty_findings():
    result = summarize_findings([])
    assert sum(result.values()) == 0


def test_invalid_severity():
    with pytest.raises(ValueError):
        summarize_findings([
            {"severity": "UNKNOWN"}
        ])
