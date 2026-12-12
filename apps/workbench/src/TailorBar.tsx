// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { useEffect, useState } from "react";
import type { Op, TailorView } from "./api";

interface Props {
  view: TailorView;
  busy: boolean;
  onUndo: () => void;
  onRedo: () => void;
  onSave: () => void;
  onClose: () => void;
  onApply: (op: Op) => void;
}

export function TailorBar({ view, busy, onUndo, onRedo, onSave, onClose, onApply }: Props) {
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState(view.title ?? "");
  const [desc, setDesc] = useState(view.description ?? "");
  useEffect(() => setTitle(view.title ?? ""), [view.title]);
  useEffect(() => setDesc(view.description ?? ""), [view.description]);
  return (
    <div className="tailor-wrap" role="region" aria-label="Tailoring">
    <div className="tailor-bar">
      <strong title={view.profileId}>
        {view.title ?? view.profileId}
        {view.dirty && <span className="dirty" aria-label="unsaved changes"> ●</span>}
      </strong>
      <span className="muted">
        {view.extends ? `extends ${view.extends.replace(/^xccdf_[^_]+_profile_/, "")}` : "standalone"}
      </span>
      <span className="count" aria-live="polite">
        {view.selectedCount} of {view.totalRules} rules selected · {view.overrides} change
        {view.overrides === 1 ? "" : "s"}
      </span>
      <span className="spacer" />
      <button onClick={onUndo} disabled={!view.canUndo || busy}>
        Undo
      </button>
      <button onClick={onRedo} disabled={!view.canRedo || busy}>
        Redo
      </button>
      <button className="primary" onClick={onSave} disabled={busy}>
        Save tailoring…
      </button>
      <button onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        Profile details
      </button>
      <button onClick={onClose}>Close</button>
    </div>
    {open && (
      <div className="tailor-details">
        <label>
          Title
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            onBlur={() => title !== (view.title ?? "") && onApply({ kind: "setTitle", title: title || null })}
          />
        </label>
        <label>
          Description
          <textarea
            rows={3}
            value={desc}
            onChange={(e) => setDesc(e.target.value)}
            onBlur={() =>
              desc !== (view.description ?? "") &&
              onApply({ kind: "setDescription", description: desc || null })
            }
          />
        </label>
      </div>
    )}
    </div>
  );
}
