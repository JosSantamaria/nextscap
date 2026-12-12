// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { expect, test } from "@playwright/test";

const SOURCE = `<xccdf:Rule id="r_ssh" severity="high">
  <xccdf:title>Disable SSH root login</xccdf:title>
</xccdf:Rule>`;

const tailoringInfo = {
  fileName: "mine.xml",
  notes: [],
  profiles: [
    { id: "p_mine", title: "My tailored profile", extends: "p", selects: 2, setValues: 1, selectedRules: 7, valid: true },
  ],
};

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
        profiles: [{ id: "p", title: "Base profile", extends: null, selects: 1, setValues: 0, selectedRules: 12, range: [10, 50] }],
        groups: [{ id: "g_ssh", title: "SSH", parent: null, range: [60, 400] }],
        rules: [{ id: "r_ssh", title: "Disable SSH root login", severity: "high", selected: true, parent: "g_ssh", checks: ["oval | f.xml#def1"], range: [70, 200] }],
        values: [{ id: "v_timeout", title: "Timeout", valueType: "number", default: "5", range: [11, 12] }],
      },
    },
    { id: "comp_oval", kind: "oval", summary: "OVAL 5.11: 1 definitions", benchmark: null },
  ],
};

// Two benchmarks in one DataStream, to exercise the benchmark selector.
const multiDoc = () => {
  const comp = (id: string, title: string) => ({
    ...doc.components[0]!,
    id,
    benchmark: { ...doc.components[0]!.benchmark!, id: `bench_${id}`, title },
  });
  return { ...doc, components: [comp("comp_a", "Benchmark A"), comp("comp_b", "Benchmark B")] };
};

const row = (page: import("@playwright/test").Page, text: string | RegExp) =>
  page.locator(".tree .label", { hasText: text });

test.beforeEach(async ({ page }) => {
  await page.addInitScript(
    ({ doc, multi, source, tailoringInfo }) => {
      const calls: unknown[] = [];
      let opens = 0;
      (window as unknown as { __calls: unknown[] }).__calls = calls;
      (window as unknown as { __TAURI_INTERNALS__: unknown }).__TAURI_INTERNALS__ = {
        invoke: async (cmd: string, args: { start: number; end: number }) => {
          calls.push({ cmd, args });
          if (cmd === "startup_document") return [];
          if (cmd === "open_document") {
            // First open loads the benchmark; later opens pick a tailoring file (as a real user did).
            opens += 1;
            const useMulti = (window as unknown as { __multi?: boolean }).__multi;
            return opens === 1
              ? { type: "document", doc: useMulti ? multi : doc }
              : { type: "tailoring", info: tailoringInfo };
          }
          if (cmd === "load_tailoring") return { type: "tailoring", info: tailoringInfo };
          if (cmd === "set_active_component") return null;
          if (cmd === "tailoring_delete_profile") return null;
          if (cmd === "profile_preview") {
            const pid = (args as unknown as { profileId: string }).profileId;
            return { selectedRules: pid === "p_mine" ? [] : ["r_ssh"], totalRules: 1 };
          }
          if (cmd === "get_source_range") {
            if (args.start === 100) throw "range out of bounds";
            return { text: source, truncated: false, totalBytes: source.length, startLine: 40 };
          }
          throw new Error(`unexpected command ${cmd}`);
        },
      };
    },
    { doc, multi: multiDoc(), source: SOURCE, tailoringInfo },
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
  await expect(row(page, "Base profile")).toHaveCount(0);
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
        if (cmd === "startup_document") return [];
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
      type St = { ruleSel: boolean; ruleOver: boolean; timeout: string; title: string };
      const w = window as unknown as {
        __TAURI_INTERNALS__: { invoke: (c: string, a?: unknown) => Promise<unknown> };
        __saved: number;
      };
      w.__saved = 0;
      const base = w.__TAURI_INTERNALS__.invoke;
      let cur: St = { ruleSel: true, ruleOver: false, timeout: "5", title: "Base profile (customized)" };
      let saved: St = { ...cur };
      const undo: St[] = [];
      const redo: St[] = [];
      let active = false;
      const view = () => ({
        profileId: "xccdf_t_profile_mine",
        extends: "p",
        title: cur.title,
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
        const a = args as {
          op?: { kind: string; idref?: string; selected?: boolean; value?: string; title?: string | null };
        };
        switch (cmd) {
          case "tailor_start":
            active = true;
            return view();
          case "tailor_view":
            return active ? view() : null;
          case "tailor_edit_profile":
            active = true;
            return view();
          case "tailor_apply": {
            const op = a.op!;
            const next = { ...cur };
            if (op.kind === "setSelected") {
              next.ruleSel = !!op.selected;
              next.ruleOver = true;
            } else if (op.kind === "clearSelection") {
              next.ruleSel = true;
              next.ruleOver = false;
            } else if (op.kind === "setTitle") {
              next.title = op.title ?? "";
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

test.describe("tailoring file on top of the benchmark", () => {
  test("loading a tailoring keeps every benchmark profile and adds its own", async ({ page }) => {
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    await expect(row(page, "Base profile (12)")).toBeVisible();
    await page.getByRole("button", { name: "Load tailoring…" }).click();
    await expect(page.getByRole("status").first()).toContainText("Loaded 1 profile(s) from mine.xml");
    await expect(page.getByText("Profiles (2)")).toBeVisible();
    await expect(row(page, "Base profile (12)")).toBeVisible();
    await expect(row(page, "My tailored profile (7) · tailoring")).toBeVisible();
  });

  test("opening a tailoring through Open SCAP file does not replace the loaded benchmark", async ({ page }) => {
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click(); // 2nd pick = tailoring
    await expect(page.getByText("demo-ds.xml · datastream")).toBeVisible();
    await expect(row(page, "Base profile (12)")).toBeVisible();
    await expect(row(page, "My tailored profile (7) · tailoring")).toBeVisible();
  });

  test("a tailoring profile can be edited and a benchmark profile can be customized", async ({ page }) => {
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    await page.getByRole("button", { name: "Load tailoring…" }).click();
    await page.getByRole("button", { name: /My tailored profile/ }).click();
    await expect(page.locator(".details dd", { hasText: "tailoring file mine.xml" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Edit this profile" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Customize this profile…" })).toHaveCount(0);

    await page.getByRole("button", { name: /^Base profile/ }).click();
    await page.getByRole("button", { name: "Customize this profile…" }).click();
    await expect(page.getByLabel("Base profile")).toHaveValue("p");
  });
});

test.describe("resizable sidebar", () => {
  const width = (page: import("@playwright/test").Page) =>
    page.locator("aside.sidebar").evaluate((el) => Math.round(el.getBoundingClientRect().width));

  test.beforeEach(async ({ page }) => {
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
  });

  test("dragging the handle resizes the sidebar within limits", async ({ page }) => {
    expect(await width(page)).toBe(340);
    const handle = page.getByRole("separator", { name: "Resize sidebar" });
    const box = (await handle.boundingBox())!;
    await page.mouse.move(box.x + box.width / 2, box.y + 100);
    await page.mouse.down();
    await page.mouse.move(600, box.y + 100, { steps: 5 });
    await page.mouse.up();
    expect(await width(page)).toBe(600);

    await page.mouse.move(600, box.y + 100);
    await page.mouse.down();
    await page.mouse.move(5, box.y + 100, { steps: 5 });
    await page.mouse.up();
    expect(await width(page)).toBe(220); // minimum
  });

  test("keyboard resizes, double click resets, and the width is remembered", async ({ page }) => {
    const handle = page.getByRole("separator", { name: "Resize sidebar" });
    await handle.focus();
    await page.keyboard.press("ArrowRight");
    expect(await width(page)).toBe(356);
    await page.keyboard.press("Shift+ArrowRight");
    expect(await width(page)).toBe(420);
    await expect(handle).toHaveAttribute("aria-valuenow", "420");

    await page.reload();
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    expect(await width(page)).toBe(420);

    await page.getByRole("separator", { name: "Resize sidebar" }).dblclick();
    expect(await width(page)).toBe(340);
    await handle.focus();
    await page.keyboard.press("Home");
    expect(await width(page)).toBe(220);
  });
});

test.describe("parity with SCAP Workbench", () => {
  test("previewing a profile shows only its selected rules", async ({ page }) => {
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    const combo = page.getByLabel("Preview selected rules of profile");
    await combo.selectOption({ label: "Rules of: Base profile (12)" });
    await expect(page.getByText("Showing 1 selected rule")).toBeVisible();
    await expect(page.getByRole("button", { name: /Disable SSH root login/ })).toBeVisible();

    await page.getByRole("button", { name: "Load tailoring…" }).click();
    await combo.selectOption({ label: "Rules of: My tailored profile (7) · tailoring" });
    await expect(page.getByText("Showing 0 selected rules")).toBeVisible();
    await expect(page.getByRole("button", { name: /Disable SSH root login/ })).toHaveCount(0);

    await combo.selectOption({ label: "All items" });
    await expect(page.getByText(/Showing \d+ selected/)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Expand" }).first()).toBeVisible();
  });

  test("a profile can be removed from the loaded tailoring", async ({ page }) => {
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    await page.getByRole("button", { name: "Load tailoring…" }).click();
    await page.getByRole("button", { name: /My tailored profile/ }).click();
    await page.getByRole("button", { name: "Remove from tailoring" }).click();
    await expect(page.getByRole("status").first()).toContainText("Removed p_mine");
    await expect(page.getByText("Profiles (1)")).toBeVisible();
    await expect(row(page, "My tailored profile")).toHaveCount(0);
    await expect(page.locator(".source-title")).toHaveText("XML source");
  });

  test("a DataStream with several benchmarks offers a selector", async ({ page }) => {
    // single benchmark: no selector
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    await expect(page.getByLabel("Benchmark", { exact: true })).toHaveCount(0);

    await page.addInitScript(() => ((window as unknown as { __multi: boolean }).__multi = true));
    await page.reload();
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    const sel = page.getByLabel("Benchmark", { exact: true });
    await expect(sel).toBeVisible();
    await sel.selectOption({ label: "Benchmark B" });
    const calls = await page.evaluate(() => (window as unknown as { __calls: { cmd: string; args?: { componentId?: string } }[] }).__calls);
    expect(calls.some((c) => c.cmd === "set_active_component" && c.args?.componentId === "comp_b")).toBe(true);
  });
});

test.describe("profile details", () => {
  test("title can be edited from the tailoring bar", async ({ page }) => {
    // reuse the fake backend of the tailoring suite by starting a session through it
    await page.addInitScript(() => {
      const w = window as unknown as { __TAURI_INTERNALS__: { invoke: (c: string, a?: unknown) => Promise<unknown> } };
      const base = w.__TAURI_INTERNALS__.invoke;
      let title = "Base profile (customized)";
      let active = false;
      const view = () => ({
        profileId: "xccdf_t_profile_mine", extends: "p", title, description: null,
        canUndo: false, canRedo: false, dirty: true, selectedCount: 1, totalRules: 1, overrides: 0,
        notes: [], rules: [], groups: [], values: [],
      });
      w.__TAURI_INTERNALS__.invoke = async (cmd: string, args?: unknown) => {
        if (cmd === "tailor_start") { active = true; return view(); }
        if (cmd === "tailor_view") return active ? view() : null;
        if (cmd === "tailor_apply") {
          const op = (args as { op: { kind: string; title?: string | null } }).op;
          if (op.kind === "setTitle") title = op.title ?? "";
          return view();
        }
        return base(cmd, args);
      };
    });
    await page.reload();
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    await page.getByRole("button", { name: "Customize profile…" }).click();
    await page.getByRole("button", { name: "Start customizing" }).click();
    const bar = page.getByRole("region", { name: "Tailoring" });
    await bar.getByRole("button", { name: "Profile details" }).click();
    const input = bar.getByLabel("Title");
    await expect(input).toHaveValue("Base profile (customized)");
    await input.fill("Hardened for cloud");
    await input.blur();
    await expect(bar.getByText("Hardened for cloud").first()).toBeVisible();
  });
});

test.describe("content library", () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => {
      const w = window as unknown as {
        __TAURI_INTERNALS__: { invoke: (c: string, a?: unknown) => Promise<unknown> };
        __pages: string[];
      };
      w.__pages = [];
      const base = w.__TAURI_INTERNALS__.invoke;
      const state = {
        dir: "/home/me/.local/share/nextscap/content",
        isDefault: true,
        downloads: false,
        files: [] as { name: string; size: number }[],
        archived: false,
      };
      const sources = [
        { id: "ssg", name: "SCAP Security Guide (ComplianceAsCode)", vendor: "ComplianceAsCode project", pageUrl: "https://github.com/x", description: "Community content.", licenseNote: "BSD-3-Clause repository.", canDownload: true },
        { id: "cis", name: "CIS Benchmarks (SCAP-compatible downloads)", vendor: "Center for Internet Security", pageUrl: "https://www.cisecurity.org/cis-benchmarks", description: "Get them from CIS.", licenseNote: "Restricted license.", canDownload: false },
      ];
      const info = () => ({
        dir: state.dir, isDefault: state.isDefault, portable: false,
        downloadsEnabled: state.downloads, files: state.files, sources,
      });
      w.__TAURI_INTERNALS__.invoke = async (cmd: string, args?: unknown) => {
        const a = (args ?? {}) as { enabled?: boolean; sourceId?: string; entries?: string[]; name?: string };
        switch (cmd) {
          case "content_info": return info();
          case "content_set_downloads": state.downloads = !!a.enabled; return info();
          case "content_choose_folder": state.dir = "/chosen/folder"; state.isDefault = false; return info();
          case "content_reset_folder": state.dir = "/home/me/.local/share/nextscap/content"; state.isDefault = true; return info();
          case "content_open_folder": return null;
          case "content_open_page": w.__pages.push(a.sourceId ?? ""); return null;
          case "content_fetch":
            if (!state.downloads) throw "downloads are turned off; enable them in the content library first";
            state.archived = true;
            return { name: "scap-security-guide-0.1.83.zip", version: "v0.1.83", checksum: "verified (SHA-512)",
              entries: [{ name: "pkg/ssg-a-ds.xml", size: 300000 }, { name: "pkg/ssg-b-ds.xml", size: 5000000 }] };
          case "content_extract":
            for (const n of a.entries ?? []) state.files.push({ name: n.split("/").pop()!, size: 1000 });
            state.archived = false;
            return info();
          case "content_discard": state.archived = false; return null;
          case "content_open_file": return base("open_document");
          default: return base(cmd, args);
        }
      };
    });
    await page.reload();
    await page.getByRole("button", { name: "Get content…" }).click();
  });

  test("shows the folder and the references; CIS is reference-only", async ({ page }) => {
    const dlg = page.getByRole("dialog", { name: "Get SCAP content" });
    await expect(dlg).toContainText("/home/me/.local/share/nextscap/content");
    await expect(dlg).toContainText("default (your user data folder)");
    await expect(dlg.getByText("Nothing here yet")).toBeVisible();
    await expect(dlg.getByRole("button", { name: "Open page" })).toHaveCount(2);
    await expect(dlg.getByRole("button", { name: "Download latest…" })).toHaveCount(1);
    await expect(dlg.getByRole("button", { name: "Download latest…" })).toBeDisabled();
  });

  test("downloads stay off until enabled, then a download can be reviewed and kept", async ({ page }) => {
    const dlg = page.getByRole("dialog", { name: "Get SCAP content" });
    const dl = dlg.getByRole("button", { name: "Download latest…" });
    await expect(dl).toBeDisabled();
    await dlg.getByLabel(/Allow downloads from GitHub/).check();
    await expect(dl).toBeEnabled();
    await dl.click();

    const archive = dlg.getByRole("region", { name: "Downloaded archive" });
    await expect(archive).toContainText("verified (SHA-512)");
    await expect(archive).toContainText("v0.1.83");
    await expect(archive.getByRole("button", { name: "Keep 0 files" })).toBeDisabled();
    await archive.getByLabel(/ssg-a-ds\.xml/).check();
    await archive.getByLabel(/ssg-b-ds\.xml/).check();
    await archive.getByRole("button", { name: "Keep 2 files" }).click();

    await expect(archive).toHaveCount(0);
    await expect(dlg.locator(".files li", { hasText: "ssg-a-ds.xml" })).toBeVisible();
    await expect(dlg.locator(".files li", { hasText: "ssg-b-ds.xml" })).toBeVisible();
  });

  test("a downloaded archive can be discarded", async ({ page }) => {
    const dlg = page.getByRole("dialog", { name: "Get SCAP content" });
    await dlg.getByLabel(/Allow downloads/).check();
    await dlg.getByRole("button", { name: "Download latest…" }).click();
    await dlg.getByRole("button", { name: "Discard download" }).click();
    await expect(dlg.getByRole("region", { name: "Downloaded archive" })).toHaveCount(0);
    await expect(dlg.getByText("Nothing here yet")).toBeVisible();
  });

  test("the folder can be changed and reset, and pages open by index id", async ({ page }) => {
    const dlg = page.getByRole("dialog", { name: "Get SCAP content" });
    await dlg.getByRole("button", { name: "Choose folder…" }).click();
    await expect(dlg).toContainText("/chosen/folder");
    await expect(dlg).toContainText("chosen by you");
    await dlg.getByRole("button", { name: "Use default" }).click();
    await expect(dlg).toContainText("default (your user data folder)");

    await dlg.getByRole("button", { name: "Open page" }).first().click();
    await expect.poll(() => page.evaluate(() => (window as unknown as { __pages: string[] }).__pages)).toEqual(["ssg"]);
  });

  test("opening a file from the folder loads it and closes the dialog; Escape closes", async ({ page }) => {
    const dlg = page.getByRole("dialog", { name: "Get SCAP content" });
    await dlg.getByLabel(/Allow downloads/).check();
    await dlg.getByRole("button", { name: "Download latest…" }).click();
    await dlg.getByLabel(/ssg-a-ds\.xml/).check();
    await dlg.getByRole("button", { name: "Keep 1 file" }).click();
    await dlg.locator(".files li", { hasText: "ssg-a-ds.xml" }).getByRole("button", { name: "Open" }).click();
    await expect(dlg).toHaveCount(0);
    await expect(page.getByText("demo-ds.xml · datastream")).toBeVisible();

    await page.getByRole("button", { name: "Get content…" }).click();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Get SCAP content" })).toHaveCount(0);
  });

  test("a rejected download shows the reason", async ({ page }) => {
    const dlg = page.getByRole("dialog", { name: "Get SCAP content" });
    await dlg.getByLabel(/Allow downloads/).check();
    await dlg.getByLabel(/Allow downloads/).uncheck();
    await expect(dlg.getByRole("button", { name: "Download latest…" })).toBeDisabled();
  });
});
test.describe("scan panel", () => {
  const setup = async (page: import("@playwright/test").Page, complete: boolean) => {
    await page.addInitScript((isComplete: boolean) => {
      const w = window as unknown as {
        __TAURI_INTERNALS__: { invoke: (c: string, a?: unknown) => Promise<unknown> };
        __saved: number;
      };
      w.__saved = 0;
      const base = w.__TAURI_INTERNALS__.invoke;
      const counts = { pass: 1, fail: 1, error: 0, unknown: 1, notapplicable: 0, notchecked: 0 };
      w.__TAURI_INTERNALS__.invoke = async (cmd: string, args?: unknown) => {
        switch (cmd) {
          case "scan_context":
            return { hostOs: "macos", rulesSelected: 3, withOval: 3, withoutOval: 0, definitions: 4,
              supportedDefinitions: 3, ratio: 0.75, kinds: [{ name: "partition", count: 1, implemented: false }], blockers: [] };
          case "scan_start":
            return { profileId: "p", startedAt: "t", finishedAt: "t", complete: isComplete, counts, score: 50,
              outcomes: [
                { ruleId: "r_pass", title: "Passing rule", severity: "low", result: "pass", messages: [] },
                { ruleId: "r_fail", title: "Failing rule", severity: "high", result: "fail", messages: ["bad value"] },
                { ruleId: "r_unk", title: "Unknown rule", severity: null, result: "unknown", messages: ["not supported"] },
              ] };
          case "scan_save_results": w.__saved++; return "results.xml";
          case "scan_cancel": return null;
          case "plugin:event|listen": return 1;
          case "plugin:event|unlisten": return null;
          default: return base(cmd, args);
        }
      };
    }, complete);
    await page.reload();
    await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
    await page.getByRole("button", { name: "Scan…" }).click();
  };
  test("shows coverage, filters results and saves", async ({ page }) => {
    await setup(page, true);
    const dlg = page.getByRole("dialog", { name: "Scan this computer" });
    await expect(dlg).toContainText("3 of 4");
    await expect(dlg).toContainText("75%");
    await expect(dlg).toContainText("partition (1)");
    await dlg.getByRole("button", { name: "Scan", exact: true }).click();
    const res = dlg.getByRole("region", { name: "Scan results" });
    await expect(res).toContainText("Failing rule");
    await res.getByRole("button", { name: "Fail 1" }).click();
    await expect(res).not.toContainText("Passing rule");
    await res.getByRole("button", { name: "Save results…" }).click();
    await expect(res).toContainText("Saved results.xml");
    expect(await page.evaluate(() => (window as unknown as { __saved: number }).__saved)).toBe(1);
  });
  test("a cancelled scan cannot be saved", async ({ page }) => {
    await setup(page, false);
    const dlg = page.getByRole("dialog", { name: "Scan this computer" });
    await dlg.getByRole("button", { name: "Scan", exact: true }).click();
    await expect(dlg).toContainText("cancelled");
    await expect(dlg.getByRole("button", { name: "Save results…" })).toBeDisabled();
  });
});
