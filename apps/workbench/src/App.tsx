// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

import { useCallback, useMemo, useRef, useState } from "react";
import { type DiagDto, type DocDto, type Fragment, type Range, getSourceRange, openDocument } from "./api";
import { Diagnostics } from "./Diagnostics";
import { SourceView } from "./SourceView";
import { TreeView } from "./TreeView";
import { type TreeNode, buildTree, expandableKeys, filterTree } from "./tree";

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

export function App() {
  const [doc, setDoc] = useState<DocDto | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<TreeNode | null>(null);
  const [sourceTitle, setSourceTitle] = useState("");
  const [fragment, setFragment] = useState<Fragment | null>(null);
  const [fragmentError, setFragmentError] = useState<string | null>(null);
  const request = useRef(0);

  const tree = useMemo(() => (doc ? buildTree(doc) : []), [doc]);
  const filtered = useMemo(() => filterTree(tree, query), [tree, query]);
  const effectiveExpanded = useMemo(
    () => (query.trim() ? new Set(expandableKeys(filtered)) : expanded),
    [query, filtered, expanded],
  );

  const showRange = useCallback(async (range: Range | null, title: string) => {
    const id = ++request.current;
    setSourceTitle(title);
    setFragmentError(null);
    if (!range) {
      setFragment(null);
      return;
    }
    try {
      const f = await getSourceRange(range);
      if (id === request.current) setFragment(f);
    } catch (e) {
      if (id === request.current) {
        setFragment(null);
        setFragmentError(String(e));
      }
    }
  }, []);

  const onOpen = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const d = await openDocument();
      if (!d) return;
      setDoc(d);
      setQuery("");
      setSelected(null);
      setFragment(null);
      setSourceTitle("");
      const roots = buildTree(d);
      setExpanded(new Set(roots.flatMap((r) => [r.key, ...r.children.map((c) => c.key)])));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }, []);

  const onSelect = useCallback(
    (n: TreeNode) => {
      setSelected(n);
      void showRange(n.range, n.label);
    },
    [showRange],
  );

  const onToggle = useCallback((key: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const onDiag = useCallback(
    (d: DiagDto) => {
      setSelected(null);
      void showRange(d.range, `${d.code} at ${d.line}:${d.column}`);
    },
    [showRange],
  );

  return (
    <div className="app">
      <header className="toolbar">
        <strong className="brand">NextSCAP Workbench</strong>
        <button className="primary" onClick={() => void onOpen()} disabled={busy}>
          {busy ? "Opening…" : "Open SCAP file…"}
        </button>
        {doc && (
          <span className="muted">
            {doc.name} · {doc.kind} · {formatSize(doc.size)}
          </span>
        )}
        <span className="spacer" />
        {doc && (
          <span className="counts" aria-label="Validation summary">
            <span className="sev error">{doc.counts.error} errors</span>
            <span className="sev warning">{doc.counts.warning} warnings</span>
            <span className="sev info">{doc.counts.info} info</span>
          </span>
        )}
      </header>

      {error && (
        <div className="banner" role="alert">
          <strong>File rejected:</strong> {error}
        </div>
      )}

      {!doc ? (
        <main className="empty">
          <h1>Open a SCAP file to begin</h1>
          <p>
            Supports SCAP source DataStreams, XCCDF benchmarks, OVAL definitions and CPE
            dictionaries. Files are parsed with strict limits: DTDs, external entities and
            oversized inputs are rejected.
          </p>
          <button className="primary" onClick={() => void onOpen()} disabled={busy}>
            Open SCAP file…
          </button>
        </main>
      ) : (
        <div className="body">
          <aside className="sidebar">
            <input
              type="search"
              placeholder="Filter by id or title…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="Filter items"
            />
            <div className="tree-scroll">
              {filtered.length === 0 ? (
                <p className="muted pad">No matches.</p>
              ) : (
                <TreeView
                  nodes={filtered}
                  expanded={effectiveExpanded}
                  selectedKey={selected?.key ?? null}
                  onToggle={onToggle}
                  onSelect={onSelect}
                />
              )}
            </div>
          </aside>

          <section className="content">
            <div className="details">
              {selected ? (
                <dl>
                  <dt>Item</dt>
                  <dd>{selected.label}</dd>
                  {Object.entries(selected.detail).map(([k, v]) => (
                    <div key={k} className="kv">
                      <dt>{k}</dt>
                      <dd>{v}</dd>
                    </div>
                  ))}
                </dl>
              ) : (
                <p className="muted">Select an item in the tree, or a finding below.</p>
              )}
            </div>
            <div className="source-pane">
              <div className="source-title">
                {sourceTitle || "XML source"}
                {fragment?.truncated && (
                  <span className="sev warning">
                    showing first {formatSize(fragment.text.length)} of {formatSize(fragment.totalBytes)}
                  </span>
                )}
              </div>
              {fragmentError && <p className="banner">{fragmentError}</p>}
              {fragment ? (
                <SourceView text={fragment.text} startLine={fragment.startLine} />
              ) : (
                !fragmentError && <p className="muted pad">No source selected.</p>
              )}
            </div>
            <Diagnostics items={doc.diagnostics} truncated={doc.diagnosticsTruncated} onSelect={onDiag} />
          </section>
        </div>
      )}
    </div>
  );
}
