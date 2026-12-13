"""ASAT audit evidence exporter."""

import csv
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from audit_logger import AUDIT_PATH

FIELDS = ("timestamp", "application", "action", "status", "details")


def load_audit_events(audit_path=None, action=None, status=None):
    path = Path(AUDIT_PATH if audit_path is None else audit_path)
    if not path.is_file():
        return []

    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        if not isinstance(event, dict):
            continue
        if action and event.get("action") != action:
            continue
        if status and event.get("status") != status:
            continue
        events.append(event)

    return events


def export_audit(
    format="json",
    action=None,
    status=None,
    output_dir="exports",
    audit_path=None,
):
    format = format.lower()
    if format not in ("json", "csv"):
        raise ValueError("Export format must be json or csv.")

    events = load_audit_events(audit_path, action, status)
    if not events:
        return None, 0

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        directory.chmod(0o700)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    path = directory / f"ASAT-AUDIT-{timestamp}.{format}"

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)

    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as file:
            if format == "json":
                json.dump(
                    {
                        "application": "ASAT",
                        "exported_at": datetime.now(timezone.utc).isoformat(),
                        "filters": {"action": action, "status": status},
                        "event_count": len(events),
                        "events": events,
                    },
                    file,
                    indent=2,
                )
                file.write("\n")
            else:
                writer = csv.DictWriter(
                    file,
                    fieldnames=FIELDS,
                    extrasaction="ignore",
                )
                writer.writeheader()
                for event in events:
                    row = {
                        key: event.get(key, "")
                        for key in FIELDS
                    }
                    row["details"] = json.dumps(
                        event.get("details", {}),
                        ensure_ascii=False,
                    )
                    writer.writerow(row)
    except Exception:
        path.unlink(missing_ok=True)
        raise

    return path, len(events)
