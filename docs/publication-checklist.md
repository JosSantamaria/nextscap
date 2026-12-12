# Publication checklist (gates before the first public push)

The first push to `JosSantamaria/nextscap` only happens after every item is checked
and the maintainer gives explicit confirmation.

- [~] Name check: GitHub, crates.io and npm have no `nextscap` (checked 2026-12-12; only similar names such as "nextscape"). Trademark search (USPTO/EUIPO/IMPI) still pending.
- [x] `gitleaks detect` clean over the full history (2026-12-12, re-run before push).
- [ ] License audit complete (docs/licensing/AUDIT.md has no "to verify" for anything redistributed).
- [x] README disclaimer present (independent, unaffiliated, not SCAP-validated).
- [ ] REUSE lint passes; every source file has an SPDX header.
- [ ] DCO check workflow active; local commits signed off.
- [ ] No internal company names, hostnames, accounts or personal data in code, docs, fixtures or git history.
- [x] Git author identity is the personal identity (verify intended before push).
- [ ] Branch protection for `main` (required CI, reviews/signed commits) configured after the repo exists.
- [ ] GitHub private vulnerability reporting enabled.
- [ ] SSH remote alias chosen (see SSH hosts in ~/.ssh/config) and verified against the intended GitHub account.
