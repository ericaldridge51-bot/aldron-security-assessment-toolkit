import pytest
from input_validator import validate_hosts


def test_valid_host():
    hosts = [{
        "ip": "192.0.2.10",
        "port": 22,
        "service": "SSH"
    }]
    assert validate_hosts(hosts) == hosts


def test_reject_real_network():
    with pytest.raises(ValueError):
        validate_hosts([{
            "ip": "10.10.10.1",
            "port": 22,
            "service": "SSH"
        }])


def test_reject_invalid_port():
    with pytest.raises(ValueError):
        validate_hosts([{
            "ip": "192.0.2.10",
            "port": 70000,
            "service": "SSH"
        }])


def test_reject_invalid_service():
    with pytest.raises(ValueError):
        validate_hosts([{
            "ip": "192.0.2.10",
            "port": 22,
            "service": ""
        }])
