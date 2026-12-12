# Design draft: content library ("Get SCAP content") (not implemented)

Status: proposal for discussion.

## Goal

A button that gives the user a reference list of places to download SCAP content, can fetch it, and
stores it in a folder the user chooses.

## Behavior

- A **Get content** dialog lists sources from a small index (name, vendor, URL, license note, checksum
  URL when published). Initial candidates to verify: ComplianceAsCode/SCAP Security Guide releases,
  distribution-provided content, DISA STIG downloads. CIS content is not offered (its license
  restricts redistribution); the user brings their own file.
- Download happens in Rust, never in the webview: HTTPS only, allowlisted hosts, size cap, timeouts,
  the publisher's checksum verified when one exists, and the result is shown (name, size, hash) before
  the user opens it. Nothing is opened or executed automatically.
- **Where files go:** the folder is chosen by the user. Default is the per-user application data
  directory (for example `~/Library/Application Support/NextSCAP/content`), because an install
  directory is often read-only (`/Applications`, `Program Files`). A *portable mode* (a `portable`
  marker file next to the executable) stores content in `./content` beside the app.
- Recently downloaded files are listed for one-click opening; the index can be updated without
  shipping a new app, and the index file itself is signed.

## Open questions

- Which sources go in the first index, and who maintains it?
- Is a network fetch acceptable by default, or is it opt-in (air-gapped setups)?
