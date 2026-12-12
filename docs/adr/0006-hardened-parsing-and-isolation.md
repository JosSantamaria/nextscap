# 0006: Hardened parsing and isolated evaluator

Status: accepted (2026-12-12)

## Decision
- XML from third parties is parsed by a read-only parser with no DTD, no external entities, no network access, and hard limits on size, depth, node count and time.
- Parsers are fuzzed continuously.
- The evaluator runs as a separate unprivileged process reached over a local socket. Privileged actions (remediation) use a different, approved channel.
- The workbench webview gets minimal Tauri capabilities, a strict CSP, no network, and never renders SCAP content as HTML.

## Consequences
A parser bug cannot directly compromise the UI or the agent. Extra IPC design is required (Task 7).
