# Security Policy

## Supported release

ASAT 1.0.0rc1 is a development release candidate.

## Operational restrictions

- Keep `assessment_mode` set to `synthetic`.
- Keep `network_scanning_enabled` set to `false`.
- Never place passwords, API keys, or client secrets in logs.
- Review all reports before external distribution.
- Restrict filesystem access to logs and reports.
- Do not publicly expose the development VM.

## Audit evidence limitations

Local audit logs can be modified by privileged users.
ASAT does not provide cryptographic integrity protection
or independently certified compliance evidence.

## Vulnerability reporting

Report security issues privately to Aldron Technologies
through an established company contact channel.

Avoid including credentials or sensitive client data
in vulnerability reports.

## Release warning

Do not publish repository contents before checking for
secrets, private addresses, personal data, and client records.
