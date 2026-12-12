# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Use GitHub's private "Report a vulnerability" feature on this repository
(Security > Advisories). Include affected version, reproduction steps and impact.

You can expect an acknowledgement within 5 business days. We will coordinate
disclosure and credit you unless you prefer to stay anonymous.

## Scope

In scope: the Rust core (XML/SCAP parsing, evaluator, providers), the workbench,
the agent, the CLI and the Go control plane in this repository.

Particularly interesting: parser denial of service or memory issues on hostile
SCAP content, sandbox or privilege boundary escapes, signature or policy
integrity bypasses, tenant isolation failures.

## Supported versions

Pre-alpha: only the `main` branch is supported.
