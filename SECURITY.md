# Security Policy

## Security goals

The Merovingian prioritises:

- protocol correctness
- secure defaults
- hardened deployment
- memory safety discipline
- encrypted-by-default policy
- auditable operation
- abuse resistance

## Supported versions

The latest 1.x release is supported. 0.x releases are not supported.

## Reporting vulnerabilities

Do not report vulnerabilities publicly.

Until a dedicated security contact exists, open a private GitHub security advisory.

Reports should include:

- affected commit or branch
- reproduction steps
- impact assessment
- proof-of-concept if safe
- suggested remediation if available

## Security minimum

All work meets or exceeds the App Defense Alliance's CASA specification (v2.1.1, on OWASP ASVS 4.0.3).
[docs/casa-requirements.md](docs/casa-requirements.md) records how each requirement is met, the evidence, and
every open gap. It is a self-assessment, not a certification.

## Security rules

- No custom cryptography.
- No raw owning pointers.
- References preferred over pointers.
- No parser without fuzz coverage.
- Security checks must remain enabled under load.
