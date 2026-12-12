// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

import { useMemo, useState } from "react";
import type { DiagDto } from "./api";

interface Props {
  items: DiagDto[];
  truncated: boolean;
  onSelect: (d: DiagDto) => void;
}

type Filter = "all" | DiagDto["severity"];

export function Diagnostics({ items, truncated, onSelect }: Props) {
  const [filter, setFilter] = useState<Filter>("all");
  const shown = useMemo(
    () => (filter === "all" ? items : items.filter((d) => d.severity === filter)),
    [items, filter],
  );
  // Rendering is capped; the backend already caps total diagnostics.
  const visible = shown.slice(0, 500);

  return (
    <section className="diagnostics" aria-label="Validation diagnostics">
      <header>
        <strong>Validation</strong>
        <select value={filter} onChange={(e) => setFilter(e.target.value as Filter)} aria-label="Filter by severity">
          <option value="all">All</option>
          <option value="error">Errors</option>
          <option value="warning">Warnings</option>
          <option value="info">Info</option>
        </select>
        <span className="muted">
          {shown.length} shown{shown.length > visible.length ? ` (first ${visible.length})` : ""}
          {truncated ? " · backend cap reached" : ""}
        </span>
      </header>
      {visible.length === 0 ? (
        <p className="muted pad">No findings.</p>
      ) : (
        <ul>
          {visible.map((d, i) => (
            <li key={i}>
              <button onClick={() => onSelect(d)} disabled={!d.range}>
                <span className={`sev ${d.severity}`}>{d.severity}</span>
                <code>{d.code}</code>
                <span className="msg">{d.message}</span>
                {d.line !== null && <span className="muted pos">{d.line}:{d.column}</span>}
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
