# Design draft: AI advisor (not implemented)

Status: proposal for discussion. The LLM assists; it never decides compliance and never applies changes.

## Problem

Some rules are safe to evaluate everywhere but unsafe to enforce everywhere. On cloud servers a
hardened baseline can cut off access (SSH settings, password policy and lockouts, firewall defaults,
idle session timeouts, mount options on `/tmp` or `/var`, kernel module blacklists, sudo rules,
disabling services the platform agent needs). Users want recommendations and a review of a tailoring
before they apply it.

## Two layers

1. **Deterministic risk catalog (no LLM, works offline).** A reviewed, versioned data file maps rule
   ids or id patterns to risk tags (`remote-access-lockout`, `service-outage`, `boot-failure`,
   `data-loss`, `performance`) plus the environments where the risk is real (bare metal, VM, AWS,
   Azure, GCP, container). The workbench flags rules in the current profile and explains why.
2. **Optional LLM review.** Reads the catalog hits, the rule text and the user's environment
   description, and returns structured advice: explanation, risk, safer alternative, what to verify
   first. Output is validated against a schema (every rule id must exist in the loaded benchmark).

## Use cases

- "Explain this rule" and "what does this value do".
- "Review my tailoring for <environment>": list rules likely to lock me out or break the platform.
- "Suggest values" for the selected environment.
- Later: draft a tailoring from a plain-language request, always as a draft for human approval.

## Safety and privacy rules

- Advice is stored as annotations next to the tailoring. It never changes selections by itself.
- Benchmark text is untrusted input (prompt injection): it is sent as data, never as instructions.
- What leaves the machine is shown before sending: rule ids, titles, descriptions, the environment
  facts the user typed. No file contents, hostnames, IPs or scan results unless the user opts in.
- Providers are bring-your-own-key (Anthropic, OpenAI, Azure OpenAI) or local (Ollama, vLLM).
  Keys live in the OS keychain. Per-session spend and token limits.
- Calls are made from Rust to an allowlisted host. The webview keeps `connect-src` closed.
- The catalog and prompts are versioned, and a small evaluation set of known cases guards regressions.

## Open questions

- Which providers first, and is a local model required for air-gapped use from the start?
- Who curates the risk catalog, and under which license is it published?
