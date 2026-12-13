# ASAT
## Aldron Security Assessment Toolkit

**Developed by Aldron Technologies**

ASAT is a Python-based security assessment toolkit designed to help
users review Windows endpoint security configurations and collect
diagnostic evidence.

The project includes a command-line interface, a Windows desktop
interface, and report-generation capabilities.

> **Release status:** Public beta / under development.
> The desktop dashboard and reporting integration require further
> Windows validation before production use.

## Features

- Windows local security configuration assessment
- Microsoft Defender configuration checks
- Windows Firewall profile checks
- BitLocker configuration review
- Remote Desktop configuration review
- SMBv1 configuration review
- Listening TCP port inventory
- Operating system and Windows Update information
- Advanced Windows diagnostic collection
- JSON and PDF security assessment reports
- HTML diagnostic reports
- Desktop graphical interface
- Command-line interface

Some checks may return UNKNOWN if the required information cannot
be collected or verified.

## Requirements

- Windows 10 or Windows 11 for local Windows assessment features
- Python 3.12 or another compatible version confirmed by testing
- Dependencies defined in pyproject.toml

Some Windows checks require administrator privileges.

## Development installation

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/aldron-security-assessment-toolkit.git
cd aldron-security-assessment-toolkit
```

Create a Python environment and install the project:

```bash
python -m venv .venv
```

On Windows:

```powershell
.\.venv\Scripts\python.exe -m pip install -e .
```

On Linux:

```bash
.venv/bin/python -m pip install -e .
```

## Usage

View CLI commands:

```bash
asat --help
```

Run a Windows local security assessment:

```bash
asat scan-local
```

Collect Windows diagnostics:

```bash
asat diagnostics
```

Launch the desktop interface:

```bash
asat-desktop
```

The desktop application is under active development.

## Security and privacy

ASAT is intended for authorized security assessment.

- Use ASAT only on devices you own or are authorized to assess.
- Diagnostic reports may contain usernames, IP addresses, software
  inventory, and startup command paths.
- Never publish real client assessment reports without permission.
- Never include credentials, recovery keys, or other secrets in
  public issues or reports.

ASAT performs configuration reviews. Its results do not establish
complete vulnerability coverage, exploitability, or compliance.

## Testing

```bash
python -m pytest -q tests/
```

## Project documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Development roadmap](docs/ROADMAP.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

A license has not yet been selected. Until one is added, the
repository should not be treated as granting permission to
redistribute or modify the code.

Copyright © Aldron Technologies.
