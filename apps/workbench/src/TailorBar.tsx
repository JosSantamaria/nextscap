// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import type { TailorView } from "./api";

interface Props {
  view: TailorView;
  busy: boolean;
  onUndo: () => void;
  onRedo: () => void;
  onSave: () => void;
  onClose: () => void;
}

export function TailorBar({ view, busy, onUndo, onRedo, onSave, onClose }: Props) {
  return (
    <div className="tailor-bar" role="region" aria-label="Tailoring">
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
      <button onClick={onClose}>Close</button>
    </div>
  );
}
