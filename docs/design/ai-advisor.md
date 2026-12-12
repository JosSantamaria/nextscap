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
- Providers are local first (Ollama), then bring-your-own-key (Anthropic, Google, OpenAI) later.
  Keys live in the OS keychain. Per-session spend and token limits apply to cloud providers.
- Calls are made from Rust to an allowlisted host. The webview keeps `connect-src` closed.
- The catalog and prompts are versioned, and a small evaluation set of known cases guards regressions.

## Provider plan
1. **Ollama (first, and enough to start).** Local HTTP API on `127.0.0.1:11434`; nothing leaves the
   machine, so it works air-gapped. The user picks an installed model; the app lists them and never
   downloads models by itself. The endpoint is configurable but must be loopback unless the user
   explicitly allows a LAN host.
2. **Cloud providers, later:** Anthropic (Claude), Google (Gemini), OpenAI. Same `Provider` trait in
   Rust, one adapter each, allowlisted host per adapter, off by default, key from the keychain.
3. The UI only talks to a Rust command (`advisor_review`); it never holds keys or URLs.

## Interface (draft)
- `trait Provider { fn complete(&self, req: Request) -> Result<Response, ProviderError> }` with a
  structured-output request (JSON schema) and a hard timeout and size cap.
- A response that fails schema validation, or names a rule id not in the benchmark, is discarded and
  reported as "unusable answer", never shown as advice.
- Small local models are less reliable: the deterministic catalog is always shown, and LLM text is
  labelled as a suggestion.

## Testing
- A fixed evaluation set of rules with expected risk tags, run against a provider on demand.
- Differential check of scan results against OpenSCAP on a Linux CI job (same content, same
  profile, compare per-rule results). macOS cannot do this: Linux probes report unknown there.

## Open questions
- Who curates the risk catalog, and under which license is it published?
