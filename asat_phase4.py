
"""
ASAT Phase 4
Security assessment history, reporting and integrity.

Aldron Technologies
"""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


VALID_STATUSES = {
    "PASS",
    "FAIL",
    "REVIEW",
    "UNKNOWN",
}


def file_sha256(path):
    """Calculate the SHA-256 digest of a file."""
    digest = hashlib.sha256()

    with Path(path).open("rb") as handle:
        for block in iter(
            lambda: handle.read(1024 * 1024),
            b"",
        ):
            digest.update(block)

    return digest.hexdigest()


def verify_file(path, expected_sha256):
    """Compare a file's digest with an expected digest."""
    actual = file_sha256(path)

    return {
        "file": str(path),
        "expected": expected_sha256,
        "actual": actual,
        "verified": actual.lower() == expected_sha256.lower(),
    }


def load_json_report(path):
    """Load a report and validate its basic structure."""
    path = Path(path)

    if path.suffix.lower() != ".json":
        raise ValueError("Expected a JSON report")

    if not path.is_file():
        raise FileNotFoundError(path)

    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    if not isinstance(data, dict):
        raise ValueError("Report root must be a JSON object")

    return data


def normalize_status(value):
    if not isinstance(value, str):
        return "UNKNOWN"

    value = value.upper().strip()

    return (
        value
        if value in VALID_STATUSES
        else "UNKNOWN"
    )


def extract_findings(report):
    """
    Extract explicitly evaluated security findings.

    Inventory-only sections are not automatically
    interpreted as passing security checks.
    """
    findings = []

    def visit(value, depth=0):
        if depth > 12:
            return

        if isinstance(value, dict):
            status = value.get("status")

            if (
                isinstance(status, str)
                and status.upper() in VALID_STATUSES
            ):
                identifier = (
                    value.get("id")
                    or value.get("check_id")
                    or value.get("name")
                    or value.get("title")
                )

                if identifier:
                    findings.append({
                        "id": str(identifier),
                        "status": normalize_status(status),
                        "severity": str(
                            value.get("severity", "UNSPECIFIED")
                        ),
                        "recommendation": str(
                            value.get("recommendation", "")
                        ),
                    })

            for child in value.values():
                if isinstance(child, (dict, list)):
                    visit(child, depth + 1)

        elif isinstance(value, list):
            for child in value:
                visit(child, depth + 1)

    visit(report)

    return findings


def summarize_findings(findings):
    counts = Counter(
        item["status"]
        for item in findings
    )

    return {
        "total": len(findings),
        "pass": counts["PASS"],
        "fail": counts["FAIL"],
        "review": counts["REVIEW"],
        "unknown": counts["UNKNOWN"],
    }


def compare_assessments(old_report, new_report):
    """
    Compare findings by stable identifier.

    A status change is not automatically proof that
    a vulnerability was remediated.
    """
    old = {
        item["id"]: item
        for item in extract_findings(old_report)
    }

    new = {
        item["id"]: item
        for item in extract_findings(new_report)
    }

    added = []
    removed = []
    changed = []
    unchanged = []

    for identifier in sorted(set(old) | set(new)):
        before = old.get(identifier)
        after = new.get(identifier)

        if before is None:
            added.append(after)

        elif after is None:
            removed.append(before)

        elif before["status"] != after["status"]:
            changed.append({
                "id": identifier,
                "before": before["status"],
                "after": after["status"],
            })

        else:
            unchanged.append(identifier)

    return {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
        "limitations": (
            "Status differences require verification. "
            "Missing findings do not prove remediation."
        ),
    }


def export_findings_csv(findings, destination):
    destination = Path(destination)
    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    columns = [
        "id",
        "status",
        "severity",
        "recommendation",
    ]

    with destination.open(
        "w",
        newline="",
        encoding="utf-8-sig",
    ) as handle:

        writer = csv.DictWriter(
            handle,
            fieldnames=columns,
            extrasaction="ignore",
        )

        writer.writeheader()
        writer.writerows(findings)

    return destination


def create_integrity_manifest(
    directory,
    destination=None,
):
    directory = Path(directory).resolve()

    if not directory.is_dir():
        raise NotADirectoryError(directory)

    if destination is None:
        destination = directory / "asat-integrity.json"

    destination = Path(destination).resolve()

    records = []

    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue

        if path.resolve() == destination:
            continue

        if path.is_symlink():
            continue

        records.append({
            "file": str(path.relative_to(directory)),
            "sha256": file_sha256(path),
            "bytes": path.stat().st_size,
        })

    manifest = {
        "application": "ASAT",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "files": records,
    }

    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    destination.write_text(
        json.dumps(manifest, indent=2),
        encoding="utf-8",
    )

    return destination


def verify_integrity_manifest(
    directory,
    manifest_path=None,
):
    directory = Path(directory).resolve()

    if manifest_path is None:
        manifest_path = directory / "asat-integrity.json"

    manifest = load_json_report(manifest_path)

    results = []

    for record in manifest.get("files", []):
        relative = Path(record["file"])

        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Unsafe manifest path")

        path = (directory / relative).resolve()

        if directory not in path.parents:
            raise ValueError("Manifest path escapes directory")

        if not path.is_file():
            results.append({
                "file": str(relative),
                "verified": False,
                "error": "File missing",
            })
            continue

        results.append(
            verify_file(path, record["sha256"])
        )

    return {
        "verified": all(
            result["verified"]
            for result in results
        ),
        "results": results,
    }
