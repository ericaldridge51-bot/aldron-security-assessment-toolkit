import json
from pathlib import Path

from config_loader import load_config

ROOT = Path(__file__).resolve().parents[1]


def test_bundled_configuration_exists():
    path = ROOT / "asat_data" / "asat.json"
    assert path.is_file()


def test_bundled_configuration_is_synthetic():
    path = ROOT / "asat_data" / "asat.json"
    config = json.loads(path.read_text())
    assert config["assessment_mode"] == "synthetic"
    assert config["network_scanning_enabled"] is False


def test_release_version_matches():
    config = load_config()
    assert config["version"] == "1.0.0rc1"
