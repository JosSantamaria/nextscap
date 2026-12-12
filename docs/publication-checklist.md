# Publication checklist (gates before the first public push)

The first push to `JosSantamaria/nextscap` only happens after every item is checked
and the maintainer gives explicit confirmation.

- [ ] Name check: no conflicting trademark or project named "nextscap" (GitHub, crates.io, npm, web, USPTO/IMPI search).
- [ ] `gitleaks detect` clean over the full history.
- [ ] License audit complete (docs/licensing/AUDIT.md has no "to verify" for anything redistributed).
- [ ] README disclaimer present (independent, unaffiliated, not SCAP-validated).
- [ ] REUSE lint passes; every source file has an SPDX header.
- [ ] DCO check workflow active; local commits signed off.
- [ ] No internal company names, hostnames, accounts or personal data in code, docs, fixtures or git history.
- [ ] Git author identity set to the personal identity intended for the project.
- [ ] Branch protection for `main` (required CI, reviews/signed commits) configured after the repo exists.
- [ ] GitHub private vulnerability reporting enabled.
- [ ] SSH remote alias chosen (see SSH hosts in ~/.ssh/config) and verified against the intended GitHub account.
