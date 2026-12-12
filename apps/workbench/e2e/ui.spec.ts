// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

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
        values: [],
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
      invoke: async () => {
        throw "DTD/DOCTYPE is not allowed";
      },
    };
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Open SCAP file…" }).first().click();
  await expect(page.getByRole("alert")).toContainText("DTD/DOCTYPE is not allowed");
});
