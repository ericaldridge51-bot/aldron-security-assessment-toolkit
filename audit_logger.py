"""JSON Lines audit logging for ASAT."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent

if (PROJECT_ROOT / "pyproject.toml").exists():
    AUDIT_PATH = PROJECT_ROOT / "logs" / "audit.jsonl"
else:
    DATA_HOME = Path(
        os.environ.get(
            "XDG_STATE_HOME",
            str(Path.home() / ".local" / "state")
        )
    )
    AUDIT_PATH = (
        DATA_HOME / "asat" / "audit.jsonl"
    )



def log_event(action, status, details=None):
    """Append an audit event without storing credentials."""
    AUDIT_PATH.parent.mkdir(
        parents=True, exist_ok=True
    )

    event = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "application": "ASAT",
        "action": str(action),
        "status": str(status),
        "details": details or {},
    }

    data = (json.dumps(event) + "\n").encode("utf-8")

    fd = os.open(
        AUDIT_PATH,
        os.O_WRONLY | os.O_APPEND | os.O_CREAT,
        0o600,
    )
    try:
        os.write(fd, data)
    finally:
        os.close(fd)

    return event
