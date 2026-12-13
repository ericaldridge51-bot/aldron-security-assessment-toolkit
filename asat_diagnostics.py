"""Read-only Windows security diagnostics for ASAT."""

import html
import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path


QUERIES = {
    "operating_system": """
Get-CimInstance Win32_OperatingSystem |
Select-Object Caption,Version,BuildNumber,OSArchitecture |
ConvertTo-Json -Compress
""",
    "defender_health": """
Get-MpComputerStatus |
Select-Object AMServiceEnabled,AntivirusEnabled,
RealTimeProtectionEnabled,AntivirusSignatureAge,
AntivirusSignatureLastUpdated,IsTamperProtected |
ConvertTo-Json -Compress
""",
    "firewall_profiles": """
Get-NetFirewallProfile |
Select-Object Name,Enabled,DefaultInboundAction,
DefaultOutboundAction |
ConvertTo-Json -Compress
""",
    "uac_configuration": r"""
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' | Select-Object EnableLUA,ConsentPromptBehaviorAdmin,PromptOnSecureDesktop | ConvertTo-Json -Compress
""",
    "secure_boot": """
@{SecureBootEnabled=(Confirm-SecureBootUEFI)} |
ConvertTo-Json -Compress
""",
    "tpm": """
Get-Tpm |
Select-Object TpmPresent,TpmReady,TpmEnabled |
ConvertTo-Json -Compress
""",
    "local_users": """
Get-LocalUser |
Select-Object Name,Enabled,PasswordRequired,
PasswordLastSet,LastLogon |
ConvertTo-Json -Compress
""",
    "local_administrators": """
$g=Get-LocalGroup -SID 'S-1-5-32-544'
Get-LocalGroupMember -Group $g.Name |
Select-Object Name,ObjectClass,PrincipalSource |
ConvertTo-Json -Compress
""",
    "password_policy": """
net accounts |
Out-String |
ConvertTo-Json -Compress
""",
    "startup_commands": """
Get-CimInstance Win32_StartupCommand |
Select-Object Name,Location,Command |
ConvertTo-Json -Compress
""",
    "installed_software": """
$paths=@(
'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'
)
Get-ItemProperty $paths -ErrorAction SilentlyContinue |
Where-Object DisplayName |
Select-Object DisplayName,DisplayVersion,Publisher |
ConvertTo-Json -Compress
""",
    "listening_tcp": """
Get-NetTCPConnection -State Listen |
Select-Object LocalAddress,LocalPort,OwningProcess |
ConvertTo-Json -Compress
""",
}


def run_query(script, timeout=45):
    wrapped = (
        "$ErrorActionPreference='Stop';"
        + script.strip()
    )

    completed = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            wrapped,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )

    if completed.returncode != 0:
        raise RuntimeError(
            "PowerShell query failed or access was denied"
        )

    output = completed.stdout.strip()

    if not output:
        raise RuntimeError("No data returned")

    return json.loads(output)


def collect():
    if platform.system() != "Windows":
        raise RuntimeError(
            "Diagnostics must run on Windows"
        )

    checks = []

    for name, query in QUERIES.items():
        try:
            data = run_query(query)

            checks.append({
                "name": name,
                "status": "COLLECTED",
                "data": data,
            })

        except (
            OSError,
            RuntimeError,
            ValueError,
            subprocess.TimeoutExpired,
        ) as error:
            checks.append({
                "name": name,
                "status": "UNKNOWN",
                "error_type": type(error).__name__,
            })

    return {
        "application": "Aldron Security Assessment Toolkit",
        "assessment_type": "WINDOWS_DIAGNOSTICS",
        "timestamp_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "checks": checks,
        "limitations": (
            "Read-only configuration inventory. "
            "No exploitation or vulnerability validation. "
            "Missing information is not a passing result."
        ),
    }


def summarize(report):
    checks = report["checks"]

    return {
        "total": len(checks),
        "collected": sum(
            item["status"] == "COLLECTED"
            for item in checks
        ),
        "unknown": sum(
            item["status"] == "UNKNOWN"
            for item in checks
        ),
    }


def save_reports(report, output_dir="reports"):
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d-%H%M%S-%f")

    base = output / f"ASAT-DIAGNOSTICS-{stamp}"

    json_path = base.with_suffix(".json")
    html_path = base.with_suffix(".html")

    with json_path.open(
        "x", encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=2, default=str)

    summary = summarize(report)

    rows = []

    for item in report["checks"]:
        name = html.escape(item["name"])
        status = html.escape(item["status"])
        data = html.escape(
            json.dumps(
                item.get("data", {
                    "error_type": item.get(
                        "error_type", "unknown"
                    )
                }),
                indent=2,
                default=str,
            )
        )

        rows.append(
            "<details><summary>"
            f"<strong>{name}</strong> — {status}"
            "</summary>"
            f"<pre>{data}</pre>"
            "</details>"
        )

    document = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport"
content="width=device-width,initial-scale=1">
<title>ALDRON-ASAT Diagnostics</title>
<style>
body {
  font-family: Arial, sans-serif;
  max-width: 1100px;
  margin: 40px auto;
  padding: 20px;
  background: #f3f6fa;
  color: #172b4d;
}
header {
  background: #17365d;
  color: white;
  padding: 28px;
  border-radius: 12px;
}
section, details {
  background: white;
  margin-top: 15px;
  padding: 18px;
  border-radius: 10px;
  border: 1px solid #dce3ec;
}
summary { cursor: pointer; }
pre {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  font-size: 13px;
}
.stats {
  display: flex;
  gap: 15px;
  flex-wrap: wrap;
}
.stats section { flex: 1; }
small { color: #64748b; }
</style>
</head>
<body>
<header>
<h1>ALDRON TECHNOLOGIES</h1>
<h2>Security Assessment Toolkit</h2>
<p>Windows Diagnostic Assessment</p>
</header>
<div class="stats">
<section><h2>__TOTAL__</h2>Total checks</section>
<section><h2>__COLLECTED__</h2>Collected</section>
<section><h2>__UNKNOWN__</h2>Unknown</section>
</div>
<section>
<h2>Diagnostic Evidence</h2>
<p>Expand a section to review collected data.</p>
<p><strong>Privacy:</strong> This report may contain
account names, network addresses, software inventory,
and startup command paths. Do not publish it publicly.</p>
</section>
__ROWS__
<section>
<h2>Limitations</h2>
<p>Read-only configuration inventory.
These results do not establish exploitability,
complete vulnerability coverage, or compliance.</p>
</section>
</body>
</html>"""

    document = (
        document
        .replace("__TOTAL__", str(summary["total"]))
        .replace(
            "__COLLECTED__",
            str(summary["collected"]),
        )
        .replace(
            "__UNKNOWN__",
            str(summary["unknown"]),
        )
        .replace("__ROWS__", "\n".join(rows))
    )

    with html_path.open(
        "x", encoding="utf-8"
    ) as file:
        file.write(document)

    return json_path, html_path
