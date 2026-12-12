// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

import { describe, expect, it } from "vitest";
import type { DocDto } from "./api";
import { buildTree, expandableKeys, filterTree } from "./tree";

const doc: DocDto = {
  name: "x.xml",
  size: 10,
  kind: "datastream",
  diagnostics: [],
  diagnosticsTruncated: false,
  counts: { error: 0, warning: 0, info: 0 },
  components: [
    {
      id: "c1",
      kind: "xccdf",
      summary: "",
      benchmark: {
        id: "b1",
        title: "Bench",
        version: "1",
        range: [0, 100],
        profiles: [
          { id: "p1", title: "Base", extends: null, selects: 1, setValues: 0, range: [1, 2] },
        ],
        groups: [
          { id: "g_outer", title: "Outer", parent: null, range: [3, 4] },
          { id: "g_inner", title: "Inner", parent: "g_outer", range: [5, 6] },
        ],
        rules: [
          { id: "r_deep", title: "Disable root login", severity: "high", selected: true, parent: "g_inner", checks: [], range: [7, 8] },
          { id: "r_top", title: null, severity: null, selected: false, parent: null, checks: ["sys | f#n"], range: [9, 10] },
        ],
        values: [{ id: "v1", title: "Timeout", valueType: "number", default: "5", range: [11, 12] }],
      },
    },
    { id: "c2", kind: "oval", summary: "OVAL 5.11", benchmark: null },
  ],
};

describe("buildTree", () => {
  const tree = buildTree(doc);

  it("builds one node per component", () => {
    expect(tree.map((n) => n.kind)).toEqual(["benchmark", "component"]);
  });

  it("nests groups and places rules under their parent group", () => {
    const rules = tree[0]!.children.find((s) => s.label.startsWith("Rules"))!;
    const outer = rules.children.find((n) => n.detail.id === "g_outer")!;
    const inner = outer.children.find((n) => n.detail.id === "g_inner")!;
    expect(inner.children.map((n) => n.detail.id)).toEqual(["r_deep"]);
    // ungrouped rule stays at the top level of the section
    expect(rules.children.some((n) => n.detail.id === "r_top")).toBe(true);
  });

  it("falls back to the id when there is no title", () => {
    const rules = tree[0]!.children.find((s) => s.label.startsWith("Rules"))!;
    expect(rules.children.find((n) => n.detail.id === "r_top")!.label).toBe("r_top");
  });

  it("exposes source ranges for items", () => {
    const profiles = tree[0]!.children[0]!;
    expect(profiles.children[0]!.range).toEqual([1, 2]);
  });
});

describe("filterTree", () => {
  const tree = buildTree(doc);

  it("returns the tree unchanged for an empty query", () => {
    expect(filterTree(tree, "  ")).toBe(tree);
  });

  it("keeps ancestors of a deep match and drops unrelated nodes", () => {
    const f = filterTree(tree, "root login");
    expect(f).toHaveLength(1);
    const keys = expandableKeys(f);
    expect(keys.length).toBeGreaterThanOrEqual(3);
    const flat = JSON.stringify(f);
    expect(flat).toContain("r_deep");
    expect(flat).not.toContain("r_top");
    expect(flat).not.toContain("p1");
  });

  it("matches by id, case-insensitively", () => {
    expect(JSON.stringify(filterTree(tree, "R_TOP"))).toContain("r_top");
  });

  it("returns nothing when nothing matches", () => {
    expect(filterTree(tree, "zzz-no-match")).toEqual([]);
  });
});
