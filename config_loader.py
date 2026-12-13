import json
from pathlib import Path

CONFIG_PATH = Path(__file__).parent / "config" / "asat.json"

if not CONFIG_PATH.exists():
    CONFIG_PATH = (
        Path(__file__).parent
        / "asat_data"
        / "asat.json"
    )



def load_config():
    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))

    if config.get("assessment_mode") != "synthetic":
        raise ValueError("Only synthetic assessment mode is supported")

    if config.get("network_scanning_enabled") is not False:
        raise ValueError("Network scanning must remain disabled")

    formats = config.get("report_formats")
    if not isinstance(formats, list) or not formats:
        raise ValueError("At least one report format is required")

    if not set(formats).issubset({"json", "pdf"}):
        raise ValueError("Unsupported report format")

    return config
