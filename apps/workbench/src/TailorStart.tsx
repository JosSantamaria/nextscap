// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { useState } from "react";
import type { BenchmarkDto } from "./api";

interface Props {
  benchmark: BenchmarkDto;
  /** Profile preselected as the base. */
  initialBase?: string | undefined;
  busy: boolean;
  onStart: (base: string | null, newId: string) => void;
  onOpenExisting: () => void;
  onCancel: () => void;
}

const VALID_ID = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

/** Choose the base profile and id of a new customized profile (or open an existing file). */
export function TailorStart({ benchmark, initialBase, busy, onStart, onOpenExisting, onCancel }: Props) {
  const first =
    benchmark.profiles.find((p) => p.id === initialBase)?.id ?? benchmark.profiles[0]?.id ?? "";
  const [base, setBase] = useState<string>(first);
  const [id, setId] = useState<string>(first ? `${first}_customized` : "xccdf_custom_profile");
  const validId = VALID_ID.test(id);

  return (
    <section className="tailor-start" aria-label="Customize a profile">
      <h2>Customize a profile</h2>
      <label>
        Base profile
        <select
          value={base}
          onChange={(e) => {
            setBase(e.target.value);
            setId(e.target.value ? `${e.target.value}_customized` : "xccdf_custom_profile");
          }}
        >
          {benchmark.profiles.map((p) => (
            <option key={p.id} value={p.id}>
              {p.title ?? p.id}{p.selectedRules === null ? "" : ` (${p.selectedRules})`}
            </option>
          ))}
          <option value="">(none, start empty)</option>
        </select>
      </label>
      <label>
        New profile id
        <input value={id} onChange={(e) => setId(e.target.value)} spellCheck={false} />
      </label>
      {!validId && (
        <p className="error">
          Use letters, digits, “_”, “-” or “.”, starting with a letter or “_”.
        </p>
      )}
      <div className="actions">
        <button
          className="primary"
          disabled={!validId || busy}
          onClick={() => onStart(base === "" ? null : base, id)}
        >
          Start customizing
        </button>
        <button onClick={onOpenExisting} disabled={busy}>
          Open existing tailoring file…
        </button>
        <button onClick={onCancel}>Cancel</button>
      </div>
    </section>
  );
}
