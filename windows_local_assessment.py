
"""Read-only local Windows security configuration collector."""

import platform
import subprocess


CHECKS = {
    "defender": (
        "Get-MpComputerStatus | "
        "Select-Object AMServiceEnabled,"
        "AntivirusEnabled,RealTimeProtectionEnabled | "
        "ConvertTo-Json -Compress"
    ),
    "firewall": (
        "Get-NetFirewallProfile | "
        "Select-Object Name,Enabled | "
        "ConvertTo-Json -Compress"
    ),
    "bitlocker": (
        "Get-BitLockerVolume | "
        "Select-Object MountPoint,ProtectionStatus | "
        "ConvertTo-Json -Compress"
    ),
    "remote_desktop": (
        "Get-ItemProperty "
        "'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' "
        "-Name fDenyTSConnections | "
        "Select-Object fDenyTSConnections | "
        "ConvertTo-Json -Compress"
    ),
    "smbv1": (
        "Get-SmbServerConfiguration | "
        "Select-Object EnableSMB1Protocol | "
        "ConvertTo-Json -Compress"
    ),
    "operating_system": (
        "Get-CimInstance Win32_OperatingSystem | "
        "Select-Object Caption,Version,BuildNumber | "
        "ConvertTo-Json -Compress"
    ),
    "windows_update": (
        "$u=New-Object -ComObject Microsoft.Update.Session; "
        "$s=$u.CreateUpdateSearcher(); "
        "$r=$s.Search('IsInstalled=0 and IsHidden=0'); "
        "@{PendingUpdateCount=$r.Updates.Count} | "
        "ConvertTo-Json -Compress"
    ),
    "listening_tcp_ports": (
        "Get-NetTCPConnection -State Listen | "
        "Select-Object LocalAddress,LocalPort | "
        "ConvertTo-Json -Compress"
    ),
}


def run_powershell(script, timeout=30):
    """Run a bounded PowerShell configuration query."""
    import json

    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference='Stop'; " + script,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )

    if result.returncode != 0:
        raise RuntimeError("PowerShell query failed")

    output = result.stdout.strip()

    if not output:
        raise RuntimeError("PowerShell query returned no data")

    return json.loads(output)


def collect_check(name, script):
    try:
        return {
            "check": name,
            "status": "collected",
            "data": run_powershell(script, timeout=90 if name == "windows_update" else 30),
        }
    except (
        OSError,
        RuntimeError,
        ValueError,
        subprocess.TimeoutExpired,
    ) as exc:
        return {
            "check": name,
            "status": "unknown",
            "error_type": type(exc).__name__,
        }


def collect_windows_security():
    if platform.system() != "Windows":
        raise RuntimeError(
            "Windows local assessment requires Windows."
        )

    return {
        "tool": "Aldron Security Assessment Toolkit",
        "assessment_type": "WINDOWS_LOCAL_CONFIGURATION",
        "checks": [
            collect_check(name, script)
            for name, script in CHECKS.items()
        ],
        "limitations": (
            "Read-only local configuration observations. "
            "No remote scanning, vulnerability exploitation, "
            "or compliance certification performed."
        ),
    }
