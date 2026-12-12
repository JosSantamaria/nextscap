// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { useEffect, useState } from "react";
import { type GroupState, type Op, type RuleState, SEVERITIES, type TailorView, type ValueState } from "./api";
import type { TreeNode } from "./tree";

interface Props {
  node: TreeNode;
  view: TailorView;
  onApply: (op: Op) => void;
}

/** Editing controls for the selected rule, group or value. */
export function TailorDetails({ node, view, onApply }: Props) {
  const id = node.refId;
  if (!id) return null;

  if (node.kind === "rule") {
    const st = view.rules.find((r) => r.id === id);
    return st ? <RuleControls id={id} st={st} onApply={onApply} /> : null;
  }
  if (node.kind === "group") {
    const st = view.groups.find((g) => g.id === id);
    return st ? <GroupControls id={id} st={st} onApply={onApply} /> : null;
  }
  if (node.kind === "value") {
    const st = view.values.find((v) => v.id === id);
    return <ValueControls id={id} type={node.detail.type ?? "string"} st={st} onApply={onApply} />;
  }
  return null;
}

function RuleControls({ id, st, onApply }: { id: string; st: RuleState; onApply: (op: Op) => void }) {
  return (
    <div className="tailor-controls">
      <label>
        <input
          type="checkbox"
          checked={st.selected}
          onChange={(e) => onApply({ kind: "setSelected", idref: id, selected: e.target.checked })}
        />{" "}
        Selected in this profile
      </label>
      {st.overridden && (
        <button onClick={() => onApply({ kind: "clearSelection", idref: id })}>
          Reset to inherited
        </button>
      )}
      <label>
        Severity{" "}
        <select
          value={st.severityOverridden ? (st.severity ?? "") : ""}
          onChange={(e) =>
            onApply({ kind: "setSeverity", idref: id, severity: e.target.value || null })
          }
        >
          <option value="">
            {st.severityOverridden ? "(use benchmark default)" : `${st.severity ?? "unspecified"} (inherited)`}
          </option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </label>
    </div>
  );
}

function GroupControls({ id, st, onApply }: { id: string; st: GroupState; onApply: (op: Op) => void }) {
  return (
    <div className="tailor-controls">
      <label>
        <input
          type="checkbox"
          checked={st.selected}
          onChange={(e) => onApply({ kind: "setSelected", idref: id, selected: e.target.checked })}
        />{" "}
        Group selected (applies to every rule inside)
      </label>
      {st.overridden && (
        <button onClick={() => onApply({ kind: "clearSelection", idref: id })}>
          Reset to inherited
        </button>
      )}
    </div>
  );
}

function ValueControls({
  id,
  type,
  st,
  onApply,
}: {
  id: string;
  type: string;
  st: ValueState | undefined;
  onApply: (op: Op) => void;
}) {
  const current = st?.value ?? "";
  const [text, setText] = useState(current);
  useEffect(() => setText(current), [current, id]);
  const commit = () => {
    if (text !== current) onApply({ kind: "setValue", idref: id, value: text });
  };
  return (
    <div className="tailor-controls">
      <label>
        Value ({type}){" "}
        <input
          value={text}
          onChange={(e) => setText(e.target.value)}
          onBlur={commit}
          onKeyDown={(e) => {
            if (e.key === "Enter") commit();
          }}
          spellCheck={false}
        />
      </label>
      {st?.overridden && (
        <button onClick={() => onApply({ kind: "clearValue", idref: id })}>Reset to default</button>
      )}
    </div>
  );
}
