# ASAT User Guide

## Synthetic assessment

```bash
asat scan
```

This processes fictional service records using the synthetic
assessment engine.

## Assessment history

```bash
asat history
```

## Audit history

```bash
asat audit-history
asat audit-history --limit 5
asat audit-history --action assessment_complete
asat audit-history --status denied
```

## Audit exports

```bash
asat audit-export --format json
asat audit-export --format csv
asat audit-export --status denied --format csv
```

Exports are stored in the `exports/` directory.

## PDF audit reporting

```bash
asat audit-report
asat audit-report --status denied
asat audit-report --action assessment_complete
```

PDF reports are stored in `reports/`.

## Interpreting results

A synthetic HIGH finding is an example classification,
not proof that a real device has a vulnerability.

An audit event with status `denied` is an application event,
not necessarily evidence of malicious activity.
