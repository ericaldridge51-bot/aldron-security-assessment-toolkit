# ASAT Architecture

## Components

### Assessment engine

Collects and evaluates supported Windows configuration evidence.

Relevant modules include:

- windows_local_assessment.py
- windows_security_evaluator.py
- asat_diagnostics.py

### Reporting

Generates structured assessment output and PDF or HTML reports.

### Desktop interface

asat_desktop.py provides the graphical application.

### CLI

asat.py exposes command-line operations.

## Planned reporting architecture

The target design is:

Assessment engine
    |
    v
Validated assessment result
    |
    +-- Dashboard
    |
    +-- PDF / HTML reports
    |
    +-- Report history

All three consumers should use the same validated assessment data.

## Known issue

Historical ASAT reports have different JSON structures.

Some contain collected configuration evidence under `checks`.
Others contain evaluated findings and summary counts.

Collection-only evidence must not be interpreted as a security PASS.

The dashboard and report discovery mechanisms require integration
testing on Windows before production release.
