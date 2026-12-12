// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import type { BenchmarkDto, ComponentDto, DocDto, Range, TailoringDto } from "./api";

export type NodeKind =
  | "component"
  | "benchmark"
  | "section"
  | "profile"
  | "group"
  | "rule"
  | "value";

export interface TreeNode {
  key: string;
  kind: NodeKind;
  label: string;
  /** Text matched by the filter (id + title). */
  searchText: string;
  range: Range | null;
  detail: Record<string, string>;
  /** Benchmark item id for rule/group/value/profile nodes. */
  refId: string | null;
  /** Component the node belongs to. */
  componentId: string;
  /** Where a profile comes from. */
  origin: "benchmark" | "tailoring" | null;
  children: TreeNode[];
}

const label = (id: string, title: string | null): string => (title ? title : id);

function benchmarkChildren(
  compKey: string,
  componentId: string,
  b: BenchmarkDto,
  tailoring: TailoringDto | null,
): TreeNode[] {
  const rulesByParent = new Map<string | null, TreeNode[]>();
  for (const r of b.rules) {
    const n: TreeNode = {
      key: `${compKey}/rule/${r.id}`,
      kind: "rule",
      label: label(r.id, r.title),
      searchText: `${r.id} ${r.title ?? ""}`.toLowerCase(),
      range: r.range,
      detail: {
        id: r.id,
        severity: r.severity ?? "unspecified",
        "selected by default": r.selected ? "yes" : "no",
        checks: r.checks.length ? r.checks.join("\n") : "none",
      },
      refId: r.id,
      componentId,
      origin: null,
      children: [],
    };
    const list = rulesByParent.get(r.parent) ?? [];
    list.push(n);
    rulesByParent.set(r.parent, list);
  }

  const groupNodes = new Map<string, TreeNode>();
  for (const g of b.groups) {
    groupNodes.set(g.id, {
      key: `${compKey}/group/${g.id}`,
      kind: "group",
      label: label(g.id, g.title),
      searchText: `${g.id} ${g.title ?? ""}`.toLowerCase(),
      range: g.range,
      detail: { id: g.id },
      refId: g.id,
      componentId,
      origin: null,
      children: [],
    });
  }
  const topLevel: TreeNode[] = [];
  for (const g of b.groups) {
    const node = groupNodes.get(g.id);
    if (!node) continue;
    node.children.push(...(rulesByParent.get(g.id) ?? []));
    const parent = g.parent ? groupNodes.get(g.parent) : undefined;
    if (parent) parent.children.unshift(node);
    else topLevel.push(node);
  }
  topLevel.push(...(rulesByParent.get(null) ?? []));

  const count = (n: number | null) => (n === null ? "" : ` (${n})`);
  const profiles: TreeNode[] = [
    ...b.profiles.map(
      (p): TreeNode => ({
        key: `${compKey}/profile/${p.id}`,
        kind: "profile",
        label: `${label(p.id, p.title)}${count(p.selectedRules)}`,
        searchText: `${p.id} ${p.title ?? ""}`.toLowerCase(),
        range: p.range,
        detail: {
          id: p.id,
          extends: p.extends ?? "none",
          "rules selected": p.selectedRules === null ? "unknown" : String(p.selectedRules),
          selections: String(p.selects),
          "value assignments": String(p.setValues),
        },
        refId: p.id,
        componentId,
        origin: "benchmark",
        children: [],
      }),
    ),
    ...(tailoring?.profiles ?? []).map(
      (p): TreeNode => ({
        key: `${compKey}/tailoring/${p.id}`,
        kind: "profile",
        label: `${label(p.id, p.title)}${count(p.selectedRules)} · tailoring`,
        searchText: `${p.id} ${p.title ?? ""} tailoring`.toLowerCase(),
        range: null,
        detail: {
          id: p.id,
          source: `tailoring file ${tailoring?.fileName ?? ""}`,
          extends: p.extends ?? "none",
          "rules selected": p.selectedRules === null ? "unknown" : String(p.selectedRules),
          selections: String(p.selects),
          "value assignments": String(p.setValues),
          status: p.valid ? "matches the benchmark" : "references ids missing from the benchmark",
        },
        refId: p.id,
        componentId,
        origin: "tailoring",
        children: [],
      }),
    ),
  ];
  const values: TreeNode[] = b.values.map((v) => ({
    key: `${compKey}/value/${v.id}`,
    kind: "value",
    label: label(v.id, v.title),
    searchText: `${v.id} ${v.title ?? ""}`.toLowerCase(),
    range: v.range,
    detail: { id: v.id, type: v.valueType, default: v.default ?? "none" },
    refId: v.id,
    componentId,
    origin: null,
    children: [],
  }));

  const section = (name: string, count: number, kids: TreeNode[]): TreeNode => ({
    key: `${compKey}/section/${name}`,
    kind: "section",
    label: `${name} (${count})`,
    searchText: "",
    range: null,
    detail: {},
    refId: null,
    componentId,
    origin: null,
    children: kids,
  });
  return [
    section("Profiles", profiles.length, profiles),
    section("Rules and groups", b.rules.length, topLevel),
    section("Values", values.length, values),
  ];
}

function componentNode(c: ComponentDto, tailoring: TailoringDto | null): TreeNode {
  const key = `comp/${c.id}`;
  if (c.benchmark) {
    return {
      key,
      kind: "benchmark",
      label: label(c.benchmark.id, c.benchmark.title),
      searchText: `${c.benchmark.id} ${c.benchmark.title ?? ""}`.toLowerCase(),
      range: c.benchmark.range,
      detail: {
        id: c.benchmark.id,
        version: c.benchmark.version ?? "unspecified",
        component: c.id,
      },
      refId: c.benchmark.id,
      componentId: c.id,
      origin: null,
      children: benchmarkChildren(key, c.id, c.benchmark, tailoring),
    };
  }
  return {
    key,
    kind: "component",
    label: `${c.kind.toUpperCase()}: ${c.id}`,
    searchText: c.id.toLowerCase(),
    range: null,
    detail: { id: c.id, summary: c.summary },
    refId: null,
    componentId: c.id,
    origin: null,
    children: [],
  };
}

export function buildTree(doc: DocDto, tailoring: TailoringDto | null = null): TreeNode[] {
  return doc.components.map((c) => componentNode(c, tailoring));
}

/**
 * Returns the nodes that match `query` (case-insensitive substring of id/title)
 * together with their ancestors. An empty query returns the tree unchanged.
 */
export function filterTree(nodes: TreeNode[], query: string): TreeNode[] {
  const q = query.trim().toLowerCase();
  if (!q) return nodes;
  const walk = (n: TreeNode): TreeNode | null => {
    const kids = n.children.map(walk).filter((k): k is TreeNode => k !== null);
    const selfMatch = n.searchText.includes(q);
    if (selfMatch || kids.length > 0) {
      return { ...n, children: selfMatch && kids.length === 0 ? n.children : kids };
    }
    return null;
  };
  return nodes.map(walk).filter((n): n is TreeNode => n !== null);
}

/** Keys of every node in the given forest that has children (used to expand all). */
export function expandableKeys(nodes: TreeNode[]): string[] {
  const out: string[] = [];
  const walk = (n: TreeNode) => {
    if (n.children.length > 0) {
      out.push(n.key);
      n.children.forEach(walk);
    }
  };
  nodes.forEach(walk);
  return out;
}

/**
 * Keeps only the rules whose id is in `selected` (and the groups that still contain one).
 * Profiles, values and components are left untouched.
 */
export function onlySelectedRules(nodes: TreeNode[], selected: Set<string>): TreeNode[] {
  const walk = (n: TreeNode): TreeNode | null => {
    if (n.kind === "rule") return n.refId !== null && selected.has(n.refId) ? n : null;
    if (n.kind === "group") {
      const kids = n.children.map(walk).filter((k): k is TreeNode => k !== null);
      return kids.length > 0 ? { ...n, children: kids } : null;
    }
    if (n.children.length === 0) return n;
    const kids = n.children.map(walk).filter((k): k is TreeNode => k !== null);
    return { ...n, children: kids };
  };
  return nodes.map(walk).filter((n): n is TreeNode => n !== null);
}
