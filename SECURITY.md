# Security Policy

Do not open a public issue for security vulnerabilities.

Use GitHub Security Advisories on this repository to report a vulnerability privately.
Include affected version, reproduction steps, impact, and a suggested fix if available.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Scope

In scope: tenant isolation, authorization context construction, audit query injection,
service authentication, SQL parameterization, and secret handling.

Out of scope: deployments that expose `/internal/v1` to the public internet, deployments
that disable `TENANT_BOUNDARY_ENABLED`, and local development with
`DEV_ALLOW_UNAUTHENTICATED=true`.
