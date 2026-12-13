"""Evidence-based Windows security configuration evaluation."""

from collections import Counter


def evaluate(report):
    checks = {
        item.get("check"): item
        for item in report.get("checks", [])
    }

    findings = []

    def add(control, result, severity, evidence, recommendation):
        findings.append({
            "control": control,
            "result": result,
            "severity": severity,
            "evidence": str(evidence),
            "recommendation": recommendation,
        })

    def data(name):
        item = checks.get(name)
        if not item or item.get("status") != "collected":
            return None
        return item.get("data")

    def check_boolean(label, value, expected, recommendation):
        if value is None:
            add(label, "UNKNOWN", "UNKNOWN",
                "Configuration unavailable",
                "Review manually or check permissions.")
        elif value == expected:
            add(label, "PASS", "INFO", value,
                "No change indicated by this check.")
        else:
            add(label, "FAIL", "HIGH", value, recommendation)

    defender = data("defender")

    for field, label in [
        ("AMServiceEnabled", "Defender service"),
        ("AntivirusEnabled", "Defender antivirus"),
        ("RealTimeProtectionEnabled", "Defender real-time protection"),
    ]:
        value = defender.get(field) if isinstance(defender, dict) else None

        check_boolean(
            label,
            value,
            True,
            "Investigate antivirus health and protection policies.",
        )

    firewall = data("firewall")

    profiles = (
        firewall if isinstance(firewall, list)
        else [firewall] if isinstance(firewall, dict)
        else []
    )

    profile_map = {
        str(item.get("Name", "")).lower(): item
        for item in profiles
        if isinstance(item, dict)
    }

    for name in ("domain", "private", "public"):
        profile = profile_map.get(name)
        value = profile.get("Enabled") if profile else None

        if value is not None:
            value = value in (True, 1, "True", "1")

        check_boolean(
            f"Firewall {name}",
            value,
            True,
            f"Review and enable the {name} firewall profile.",
        )

    bitlocker = data("bitlocker")

    volumes = (
        bitlocker if isinstance(bitlocker, list)
        else [bitlocker] if isinstance(bitlocker, dict)
        else []
    )

    system = next(
        (
            volume for volume in volumes
            if isinstance(volume, dict)
            and str(volume.get("MountPoint", "")).upper() == "C:"
        ),
        None,
    )

    protection = system.get("ProtectionStatus") if system else None

    if protection in (1, "1", "On"):
        add(
            "System drive encryption",
            "PASS",
            "INFO",
            "BitLocker protection enabled",
            "Verify recovery-key backup separately.",
        )
    elif protection in (0, "0", "Off"):
        add(
            "System drive encryption",
            "REVIEW",
            "MEDIUM",
            "BitLocker protection disabled",
            "Review device encryption requirements.",
        )
    else:
        add(
            "System drive encryption",
            "UNKNOWN",
            "UNKNOWN",
            "Unable to verify encryption",
            "Check BitLocker with administrator privileges.",
        )

    rdp = data("remote_desktop")
    rdp_value = (
        rdp.get("fDenyTSConnections")
        if isinstance(rdp, dict)
        else None
    )

    if rdp_value in (1, "1"):
        add(
            "Remote Desktop",
            "PASS",
            "INFO",
            "Incoming Remote Desktop disabled",
            "No change indicated.",
        )
    elif rdp_value in (0, "0"):
        add(
            "Remote Desktop",
            "REVIEW",
            "LOW",
            "Incoming Remote Desktop enabled",
            "Review access restrictions, NLA and exposure.",
        )
    else:
        add(
            "Remote Desktop",
            "UNKNOWN",
            "UNKNOWN",
            "RDP status unavailable",
            "Inspect configuration manually.",
        )

    smb = data("smbv1")
    smb_value = (
        smb.get("EnableSMB1Protocol")
        if isinstance(smb, dict)
        else None
    )

    check_boolean(
        "SMBv1 server protocol",
        smb_value,
        False,
        "Disable SMBv1 after verifying compatibility.",
    )

    ports = data("listening_tcp_ports")

    if ports is None:
        add(
            "Listening TCP ports",
            "UNKNOWN",
            "UNKNOWN",
            "Port inventory unavailable",
            "Review listening sockets manually.",
        )
    else:
        entries = ports if isinstance(ports, list) else [ports]

        add(
            "Listening TCP ports",
            "REVIEW",
            "INFO",
            f"{len(entries)} listening entries",
            "Review unnecessary listeners and firewall exposure.",
        )

    osinfo = data("operating_system")

    if isinstance(osinfo, dict) and osinfo.get("Caption"):
        add(
            "Operating system",
            "REVIEW",
            "INFO",
            osinfo["Caption"],
            "Verify support lifecycle and patch level.",
        )
    else:
        add(
            "Operating system",
            "UNKNOWN",
            "UNKNOWN",
            "Operating system information unavailable",
            "Verify Windows version manually.",
        )

    updates = data("windows_update")

    if (
        isinstance(updates, dict)
        and isinstance(updates.get("PendingUpdateCount"), int)
    ):
        add(
            "Windows Update",
            "REVIEW",
            "INFO",
            f"{updates['PendingUpdateCount']} updates returned",
            "Review applicable updates and reboot requirements.",
        )
    else:
        add(
            "Windows Update",
            "UNKNOWN",
            "UNKNOWN",
            "Update inventory unavailable",
            "Check Windows Update manually.",
        )

    summary = dict(Counter(
        item["result"] for item in findings
    ))

    return {
        "assessment_type": "WINDOWS_LOCAL_CONFIGURATION",
        "findings": findings,
        "summary": summary,
        "limitations": (
            "Point-in-time local configuration review. "
            "No penetration testing, remote exposure verification, "
            "complete vulnerability coverage, or compliance certification."
        ),
    }
