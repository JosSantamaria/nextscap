# SCAP Workbench: observed behavior and parity checklist

Source: SCAP Workbench 1.1.5 as installed on macOS (its bundled user manual and the running UI),
inspected on 2026-12-12. These are notes about observable behavior and workflow, written in our own
words. No source code was read or copied (see ADR 0004, clean-room).

## How it works

- One content file per window: an XCCDF file, a Source DataStream, or an SCAP RPM. For a
  DataStream a *checklist* selector chooses which benchmark is shown.
- Main window, top to bottom: **Title**, **Customization** (a combo: "None selected", or a loaded
  tailoring file), **Profile** (a combo plus a **Customize** button), **Target**, the **Rules** list,
  and the options and **Scan** button.
- **Profile combo:** lists the content's profiles *and* the profiles of the loaded tailoring file, each
  with the number of rules it selects, for example "ANSSI-BP-028 (enhanced) (171)". A built-in
  *(default)* profile has no selects and is only chosen implicitly when no other profile exists.
- **Rules list:** a preview of the rules selected by the current profile (not the whole benchmark),
  with *Expand all*. It refreshes whenever the profile or the customization changes.
- **Loading a tailoring file** happens on top of the open content. It never replaces the content, and
  it discards earlier customization. Opening different content discards all customization.
- **Customize:** creates a new profile from the selected one (asks for an id), then opens a *modal*
  editor: a tree of groups and rules with checkboxes, and the values (combo or edit box, applied
  immediately). It has Undo/Redo (Ctrl+Z) and an undo-history list. OK keeps the changes, Cancel
  drops them, *Delete profile* removes the profile from the tailoring.
- **Saving:** *Save Customization Only* writes the Tailoring file; *Save All* exports content plus
  tailoring into a folder or an RPM (unsigned). For XCCDF 1.1 it writes a non-standard tailoring
  extension and warns about it.
- **Target:** local machine (needs polkit for privilege escalation) or remote over SSH
  (`user@host`, port, a "Recent" list). Remote scanning requires a DataStream and `oscap` on the target.
  The SSH password is never handled by the app (askpass).
- **Scan options:** *Dry run*, *Fetch remote resources*, *Remediate* (applies fixes during the scan;
  the manual warns it can break machines). Progress is reported per rule; Cancel gives partial results only.
- **Results:** *Show Report* (HTML in the browser), *Save Results* as HTML, XCCDF results or ARF,
  *Clear* (permanent). ARF is the only format that keeps everything.
- `--skip-valid` turns validation off (discouraged).

## Gaps and differences against NextSCAP today

| Area | SCAP Workbench | NextSCAP now | Note |
|---|---|---|---|
| Profile list | content + tailoring profiles with rule counts | done (counts and tailoring profiles listed) | |
| Tailoring loads over content | yes | done | never replaces the content |
| "Rules" preview of the selected profile | main view | not yet | add a "selected rules only" view |
| Checklist selector for multi-benchmark DataStreams | yes | first benchmark only | needed |
| Customize dialog | modal editor | inline editing in the tree | keep ours; add undo-history list |
| Delete profile from tailoring | yes | not yet | |
| Save All (folder / RPM) | yes | not yet | RPM is a low priority |
| Scan local / remote SSH | yes | not yet | needs evaluator (Tasks 7-9) |
| Remediate, dry run | yes | not yet | must follow the approval model in the blueprint |
| Results: HTML / XCCDF / ARF | yes | not yet | |
| XCCDF 1.1 tailoring extension | yes | reads 1.1 content | writing it needs a decision |
| Source view of items, validation panel | no | yes | our advantage |
| Resizable layout | fixed | resizable sidebar | |

## Ideas that came up (see docs/design)

- AI advisor for risk review of a tailoring (lock-out risks on cloud servers).
- Content library: a guided way to download SCAP content into a folder.
