// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import type { TreeNode } from "./tree";

/** Checkbox state for a node while a tailoring session is active. */
export interface CheckState {
  checked: boolean;
  overridden: boolean;
}

export interface Tailoring {
  stateOf: (n: TreeNode) => CheckState | null;
  onCheck: (n: TreeNode, checked: boolean) => void;
}

interface Props {
  nodes: TreeNode[];
  tailoring?: Tailoring;
  expanded: Set<string>;
  selectedKey: string | null;
  onToggle: (key: string) => void;
  onSelect: (node: TreeNode) => void;
  depth?: number;
}

const ICON: Record<TreeNode["kind"], string> = {
  component: "◇",
  benchmark: "▣",
  section: "▤",
  profile: "◉",
  group: "▪",
  rule: "●",
  value: "◆",
};

/** Children are rendered only for expanded nodes, so large benchmarks stay fast. */
export function TreeView({
  nodes,
  tailoring,
  expanded,
  selectedKey,
  onToggle,
  onSelect,
  depth = 0,
}: Props) {
  return (
    <ul role={depth === 0 ? "tree" : "group"} className="tree">
      {nodes.map((n) => {
        const open = expanded.has(n.key);
        const hasKids = n.children.length > 0;
        const check = tailoring?.stateOf(n) ?? null;
        return (
          <li
            key={n.key}
            role="treeitem"
            aria-expanded={hasKids ? open : undefined}
            aria-selected={selectedKey === n.key}
          >
            <div
              className={`row ${selectedKey === n.key ? "selected" : ""}`}
              style={{ paddingLeft: 8 + depth * 14 }}
            >
              {hasKids ? (
                <button
                  className="twisty"
                  aria-label={open ? "Collapse" : "Expand"}
                  onClick={() => onToggle(n.key)}
                >
                  {open ? "▾" : "▸"}
                </button>
              ) : (
                <span className="twisty" />
              )}
              {check && tailoring && (
                <input
                  type="checkbox"
                  className="pick"
                  checked={check.checked}
                  aria-label={`${check.checked ? "Deselect" : "Select"} ${n.label}`}
                  onChange={(e) => tailoring.onCheck(n, e.target.checked)}
                />
              )}
              <button
                className={`label ${check?.overridden ? "overridden" : ""}`}
                onClick={() => onSelect(n)}
                title={check?.overridden ? `${n.label} (changed in this profile)` : n.label}
              >
                <span className={`icon ${n.kind}`} aria-hidden>
                  {ICON[n.kind]}
                </span>
                {n.label}
              </button>
            </div>
            {hasKids && open && (
              <TreeView
                nodes={n.children}
                tailoring={tailoring}
                expanded={expanded}
                selectedKey={selectedKey}
                onToggle={onToggle}
                onSelect={onSelect}
                depth={depth + 1}
              />
            )}
          </li>
        );
      })}
    </ul>
  );
}
