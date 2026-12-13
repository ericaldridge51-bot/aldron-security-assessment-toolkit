from input_validator import validate_hosts
import json
from datetime import datetime, timezone
from pathlib import Path

RISK_RULES = {
    23: {
        "severity": "HIGH",
        "finding": "Telnet service detected",
        "recommendation": "Disable Telnet and use SSH."
    },
    21: {
        "severity": "MEDIUM",
        "finding": "FTP service detected",
        "recommendation": "Use SFTP or another encrypted alternative."
    },
    80: {
        "severity": "MEDIUM",
        "finding": "HTTP service detected",
        "recommendation": "Evaluate whether HTTPS is required."
    },
    22: {
        "severity": "INFO",
        "finding": "SSH service detected",
        "recommendation": "Restrict administrative access."
    }
}

def assess_host(host):
    port = int(host["port"])

    rule = RISK_RULES.get(port, {
        "severity": "INFO",
        "finding": "Service detected",
        "recommendation": "Verify the service is required."
    })

    return {
        "ip": host["ip"],
        "port": port,
        "service": host["service"],
        **rule
    }

def run_assessment(hosts):
    return {
        "tool": "Aldron Security Assessment Toolkit",
        "version": "1.0.0rc1",
        "assessment_type": "SYNTHETIC",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "findings": [assess_host(host) for host in validate_hosts(hosts)]
    }

def save_assessment(report):
    directory = Path("reports")
    directory.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d-%H%M%S-%f"
    )

    output = directory / f"ASAT-{timestamp}.json"
    output.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    return output
