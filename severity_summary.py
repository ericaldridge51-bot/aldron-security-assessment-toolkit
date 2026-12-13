SEVERITY_LEVELS = (
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO"
)


def summarize_findings(findings):
    summary = {level: 0 for level in SEVERITY_LEVELS}

    for finding in findings:
        severity = finding.get("severity", "INFO").upper()

        if severity not in summary:
            raise ValueError(
                f"Unsupported severity: {severity}"
            )

        summary[severity] += 1

    return summary
