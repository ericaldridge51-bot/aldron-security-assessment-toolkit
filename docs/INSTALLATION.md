# ASAT Installation Guide

## Requirements

- Python 3.10 or newer
- Linux recommended
- Python virtual environment support

## Installation from source

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## Verify installation

```bash
asat --help
asat scan
```

## Run tests

```bash
python -m pip install pytest
python -m pytest -q tests/
```

## Storage

ASAT uses local project directories for audit logs, reports,
and exports. Run commands from the project directory.

Do not expose these directories through a public web server.

## Uninstall

```bash
python -m pip uninstall aldron-security-assessment-toolkit
```

Uninstalling does not automatically delete generated evidence.
