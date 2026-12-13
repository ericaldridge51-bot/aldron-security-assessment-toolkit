from assessment_engine import assess_host, run_assessment


def test_telnet_classification():
    host = {
        "ip": "192.0.2.10",
        "port": 23,
        "service": "Telnet"
    }

    result = assess_host(host)

    assert result["severity"] == "HIGH"


def test_ssh_classification():
    host = {
        "ip": "192.0.2.20",
        "port": 22,
        "service": "SSH"
    }

    result = assess_host(host)

    assert result["severity"] == "INFO"


def test_assessment_is_synthetic():
    report = run_assessment([])

    assert report["assessment_type"] == "SYNTHETIC"
    assert report["findings"] == []
