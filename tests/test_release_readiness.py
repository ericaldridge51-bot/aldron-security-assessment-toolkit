import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_release_configuration_synthetic():
    config = json.loads(
        (ROOT / "config/asat.json").read_text()
    )
    assert config["assessment_mode"] == "synthetic"
    assert config["network_scanning_enabled"] is False


def test_release_documentation_exists():
    for name in (
        "README.md",
        "docs/INSTALLATION.md",
        "docs/USER_GUIDE.md",
        "docs/ARCHITECTURE.md",
        "docs/SECURITY.md",
        "docs/RELEASE_CHECKLIST.md",
    ):
        assert (ROOT / name).is_file()


def test_packaging_metadata_exists():
    assert (ROOT / "pyproject.toml").is_file()


def test_generated_evidence_gitignored():
    ignore = (ROOT / ".gitignore").read_text()
    for directory in ("reports/", "exports/", "logs/", "backups/"):
        assert directory in ignore


def test_security_document_mentions_limitations():
    content = (ROOT / "docs/SECURITY.md").read_text()
    assert "synthetic" in content.lower()
    assert "cryptographic" in content.lower()
