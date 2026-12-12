// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { expect, test } from "@playwright/test";

const SOURCE = `<xccdf:Rule id="r_ssh" severity="high">
  <xccdf:title>Disable SSH root login</xccdf:title>
</xccdf:Rule>`;

const doc = {
  name: "demo-ds.xml",
  size: 2048,
  kind: "datastream",
  diagnosticsTruncated: false,
  counts: { error: 1, warning: 0, info: 1 },
  diagnostics: [
    { severity: "error", code: "XCCDF-DANGLING-IDREF", message: "profile 'p' references unknown id 'nope'", line: 12, column: 5, range: [100, 140] },
    { severity: "info", code: "XCCDF-NOT-INTERPRETED", message: "1 <complex-check> element(s) are valid XCCDF but not interpreted yet", line: null, column: null, range: null },
  ],
  components: [
    {
      id: "comp_xccdf",
      kind: "xccdf",
      summary: "1 profiles, 1 rules",
      benchmark: {
        id: "bench", title: "Demo benchmark", version: "1", range: [0, 500],
        profiles: [{ id: "p", title: "Base profile", extends: null, selects: 1, setValues: 0, range: [10, 50] }],
        groups: [{ id: "g_ssh", title: "SSH", parent: null, range: [60, 400] }],
        rules: [{ id: "r_ssh", title: "Disable SSH root login", severity: "high", selected: true, parent: "g_ssh", checks: ["oval | f.xml#def1"], range: [70, 200] }],
        values: [{ id: "v_timeout", title: "Timeout", valueType: "number", default: "5", range: [11, 12] }],
      },
    },
    { id: "comp_oval", kind: "oval", summary: "OVAL 5.11: 1 definitions", benchmark: null },
  ],
};

test.beforeEach(async ({ page }) => {
  await page.addInitScript(
    ({ doc, source }) => {
      const calls: unknown[] = [];
      (window as unknown as { __calls: unknown[] }).__calls = calls;
      (window as unknown as { __TAURI_INTERNALS__: unknown }).__TAURI_INTERNALS__ = {
        invoke: async (cmd: string, args: { start: number; end: number }) => {
          calls.push({ cmd, args });
          if (cmd === "startup_document") return null;
          if (cmd === "open_document") return doc;
          if (cmd === "get_source_range") {
            if (args.start === 100) throw "range out of bounds";
            return { text: source, truncated: false, totalBytes: source.length, startLine: 40 };
          }
          throw new Error(`unexpected command ${cmd}`);
        },
      };
    },
    { doc, source: SOURCE },
  );
  await page.goto("/");
});

test("shows the empty state, opens a document and renders the tree", async ({ page }) => {
  await expect(page.getByRole("heading", { name: "Open a SCAP file to begin" })).toBeVisible();
  await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
  await expect(page.getByText("demo-ds.xml · datastream")).toBeVisible();
  await expect(page.getByText("1 errors")).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /Demo benchmark/ })).toBeVisible();
  await expect(page.getByText("Profiles (1)")).toBeVisible();
  await expect(page.getByText("Rules and groups (1)")).toBeVisible();
});

test("selecting a rule shows its details and XML source with absolute line numbers", async ({ page }) => {
  await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
  // The SSH group starts collapsed; its rule is only rendered once expanded.
  await expect(page.getByRole("button", { name: /Disable SSH root login/ })).toHaveCount(0);
  await page.getByRole("button", { name: "Expand" }).first().click();
  await page.getByRole("button", { name: /Disable SSH root login/ }).first().click();
  await expect(page.locator(".details dt", { hasText: /^severity$/ })).toBeVisible();
  await expect(page.getByText("oval | f.xml#def1")).toBeVisible();
  const editor = page.locator(".cm-content");
  await expect(editor).toContainText('<xccdf:Rule id="r_ssh"');
  await expect(page.locator(".cm-lineNumbers")).toContainText("40");
  // read-only
  await expect(editor).toHaveAttribute("contenteditable", "false");
});

test("filter narrows the tree and expands matches", async ({ page }) => {
  await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
  await page.getByLabel("Filter items").fill("root login");
  await expect(page.getByRole("button", { name: /Disable SSH root login/ })).toBeVisible();
  await expect(page.getByText("Base profile")).toHaveCount(0);
  await page.getByLabel("Filter items").fill("zzz");
  await expect(page.getByText("No matches.")).toBeVisible();
});

test("diagnostics: located findings are clickable, backend errors are shown", async ({ page }) => {
  await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
  await expect(page.getByText("XCCDF-NOT-INTERPRETED")).toBeVisible();
  await expect(page.getByRole("button", { name: /XCCDF-NOT-INTERPRETED/ })).toBeDisabled();
  await page.getByRole("button", { name: /XCCDF-DANGLING-IDREF/ }).click();
  await expect(page.getByText("range out of bounds")).toBeVisible();
});

test("a rejected file shows an alert", async ({ page }) => {
  await page.addInitScript(() => {
    (window as unknown as { __TAURI_INTERNALS__: unknown }).__TAURI_INTERNALS__ = {
      invoke: async (cmd: string) => {
        if (cmd === "startup_document") return null;
        throw "DTD/DOCTYPE is not allowed";
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
  await expect(page.getByRole("alert")).toContainText("DTD/DOCTYPE is not allowed");
});

test.describe("tailoring", () => {
  test.beforeEach(async ({ page }) => {
    // Fake backend: same contract as the Rust commands (validated ops, undo/redo, dirty tracking).
    await page.addInitScript(() => {
      type St = { ruleSel: boolean; ruleOver: boolean; timeout: string };
      const w = window as unknown as {
        __TAURI_INTERNALS__: { invoke: (c: string, a?: unknown) => Promise<unknown> };
        __saved: number;
      };
      w.__saved = 0;
      const base = w.__TAURI_INTERNALS__.invoke;
      let cur: St = { ruleSel: true, ruleOver: false, timeout: "5" };
      let saved: St = { ...cur };
      const undo: St[] = [];
      const redo: St[] = [];
      let active = false;
      const view = () => ({
        profileId: "xccdf_t_profile_mine",
        extends: "p",
        title: "Base profile (customized)",
        description: null,
        canUndo: undo.length > 0,
        canRedo: redo.length > 0,
        dirty: JSON.stringify(cur) !== JSON.stringify(saved),
        selectedCount: cur.ruleSel ? 1 : 0,
        totalRules: 1,
        overrides: (cur.ruleOver ? 1 : 0) + (cur.timeout !== "5" ? 1 : 0),
        notes: [],
        rules: [{ id: "r_ssh", selected: cur.ruleSel, overridden: cur.ruleOver, severity: "high", severityOverridden: false }],
        groups: [{ id: "g_ssh", selected: true, overridden: false }],
        values: [{ id: "v_timeout", value: cur.timeout, overridden: cur.timeout !== "5" }],
      });
      w.__TAURI_INTERNALS__.invoke = async (cmd: string, args?: unknown) => {
        const a = args as { op?: { kind: string; idref?: string; selected?: boolean; value?: string } };
        switch (cmd) {
          case "tailor_start":
            active = true;
            return view();
          case "tailor_view":
            return active ? view() : null;
          case "tailor_apply": {
            const op = a.op!;
            const next = { ...cur };
            if (op.kind === "setSelected") {
              next.ruleSel = !!op.selected;
              next.ruleOver = true;
            } else if (op.kind === "clearSelection") {
              next.ruleSel = true;
              next.ruleOver = false;
            } else if (op.kind === "setValue") {
              if (Number.isNaN(Number(op.value))) throw "invalid value for 'v_timeout': expected a number";
              next.timeout = op.value ?? "";
            }
            undo.push(cur);
            redo.length = 0;
            cur = next;
            return view();
          }
          case "tailor_undo":
            redo.push(cur);
            cur = undo.pop()!;
            return view();
          case "tailor_redo":
            undo.push(cur);
            cur = redo.pop()!;
            return view();
          case "tailor_save":
            saved = { ...cur };
            w.__saved += 1;
            return "xccdf_t_profile_mine.xml";
          case "tailor_close":
            active = false;
            return null;
          default:
            return base(cmd, args);
        }
      };
    });
    await page.reload();
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    await page.getByRole("button", { name: "Customize profile…" }).click();
    await page.getByRole("button", { name: "Start customizing" }).click();
    await page.getByRole("button", { name: "Expand" }).first().click(); // the SSH group
  });

  test("starting a session shows the bar and a checkbox per rule and group", async ({ page }) => {
    const bar = page.getByRole("region", { name: "Tailoring" });
    await expect(bar).toContainText("1 of 1 rules selected");
    await expect(bar).toContainText("extends p");
    await expect(page.getByRole("checkbox", { name: /Disable SSH root login/ })).toBeChecked();
    await expect(page.getByRole("checkbox", { name: /SSH$/ })).toBeChecked();
  });

  test("every toolbar button is legible (text differs from its background)", async ({ page }) => {
    const bar = page.getByRole("region", { name: "Tailoring" });
    for (const name of ["Undo", "Redo", "Save tailoring…", "Close"]) {
      const same = await bar.getByRole("button", { name }).evaluate((el) => {
        const cs = getComputedStyle(el);
        return cs.color === cs.backgroundColor;
      });
      expect(same, `${name} text and background are identical`).toBe(false);
    }
  });

  test("toggling a rule updates the counts, marks it as changed, and undo/redo restore it", async ({ page }) => {
    const bar = page.getByRole("region", { name: "Tailoring" });
    const box = page.getByRole("checkbox", { name: /Disable SSH root login/ });
    await box.uncheck();
    await expect(bar).toContainText("0 of 1 rules selected");
    await expect(bar).toContainText("1 change");
    await expect(bar.getByLabel("unsaved changes")).toBeVisible();
    await expect(page.locator(".label.overridden")).toHaveCount(1);

    await bar.getByRole("button", { name: "Undo" }).click();
    await expect(bar).toContainText("1 of 1 rules selected");
    await expect(bar.getByLabel("unsaved changes")).toHaveCount(0);
    await bar.getByRole("button", { name: "Redo" }).click();
    await expect(bar).toContainText("0 of 1 rules selected");
  });

  test("keyboard shortcuts undo and redo", async ({ page }) => {
    const bar = page.getByRole("region", { name: "Tailoring" });
    await page.getByRole("checkbox", { name: /Disable SSH root login/ }).uncheck();
    await page.locator("body").click({ position: { x: 5, y: 5 } });
    await page.keyboard.press("ControlOrMeta+z");
    await expect(bar).toContainText("1 of 1 rules selected");
    await page.keyboard.press("ControlOrMeta+Shift+z");
    await expect(bar).toContainText("0 of 1 rules selected");
  });

  test("saving clears the unsaved marker and confirms", async ({ page }) => {
    const bar = page.getByRole("region", { name: "Tailoring" });
    await page.getByRole("checkbox", { name: /Disable SSH root login/ }).uncheck();
    await bar.getByRole("button", { name: "Save tailoring…" }).click();
    await expect(page.getByRole("status")).toContainText("Saved xccdf_t_profile_mine.xml");
    await expect(bar.getByLabel("unsaved changes")).toHaveCount(0);
    expect(await page.evaluate(() => (window as unknown as { __saved: number }).__saved)).toBe(1);
  });

  test("editing a value applies it, and a backend rejection is shown without changing state", async ({ page }) => {
    await page.getByRole("button", { name: /Timeout/ }).first().click();
    const input = page.getByLabel(/Value \(number\)/);
    await expect(input).toHaveValue("5");
    await input.fill("abc");
    await input.press("Enter");
    await expect(page.getByRole("alert")).toContainText("expected a number");
    await expect(page.getByRole("region", { name: "Tailoring" })).toContainText("0 changes");

    await input.fill("12");
    await input.press("Enter");
    await expect(page.getByRole("region", { name: "Tailoring" })).toContainText("1 change");
  });

  test("opening another file with unsaved changes asks before discarding", async ({ page }) => {
    await page.getByRole("checkbox", { name: /Disable SSH root login/ }).uncheck();
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    const dlg = page.getByRole("alertdialog", { name: "Unsaved changes" });
    await expect(dlg).toBeVisible();
    await dlg.getByRole("button", { name: "Keep editing" }).click();
    await expect(dlg).toHaveCount(0);
    await expect(page.getByRole("region", { name: "Tailoring" })).toBeVisible();
  });
});
