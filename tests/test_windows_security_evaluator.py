from windows_security_evaluator import evaluate
from windows_security_pdf import generate_windows_pdf


def test_unknown_does_not_pass():
    result = evaluate({"checks": []})

    assert result["summary"].get("UNKNOWN", 0) >= 5
    assert result["summary"].get("PASS", 0) == 0


def test_good_configuration(tmp_path):
    checks = [
        {
            "check": "defender",
            "status": "collected",
            "data": {
                "AMServiceEnabled": True,
                "AntivirusEnabled": True,
                "RealTimeProtectionEnabled": True,
            },
        },
        {
            "check": "firewall",
            "status": "collected",
            "data": [
                {"Name": n, "Enabled": 1}
                for n in ("Domain", "Private", "Public")
            ],
        },
        {
            "check": "bitlocker",
            "status": "collected",
            "data": {
                "MountPoint": "C:",
                "ProtectionStatus": 1,
            },
        },
        {
            "check": "remote_desktop",
            "status": "collected",
            "data": {"fDenyTSConnections": 1},
        },
        {
            "check": "smbv1",
            "status": "collected",
            "data": {"EnableSMB1Protocol": False},
        },
        {
            "check": "listening_tcp_ports",
            "status": "collected",
            "data": [],
        },
    ]

    result = evaluate({"checks": checks})

    assert result["summary"].get("FAIL", 0) == 0
    assert result["summary"].get("PASS", 0) >= 9

    pdf = generate_windows_pdf(
        result,
        tmp_path / "assessment.pdf",
    )

    assert pdf.read_bytes().startswith(b"%PDF")


def test_disabled_defender_fails():
    result = evaluate({
        "checks": [{
            "check": "defender",
            "status": "collected",
            "data": {
                "AMServiceEnabled": False,
                "AntivirusEnabled": False,
                "RealTimeProtectionEnabled": False,
            },
        }]
    })

    assert result["summary"]["FAIL"] >= 3
