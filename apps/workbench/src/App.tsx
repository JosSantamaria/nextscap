// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  type DiagDto,
  type DocDto,
  type Fragment,
  type Op,
  type OpenOutcome,
  type Range,
  type TailorView,
  type TailoringDto,
  getSourceRange,
  loadTailoring,
  openDocument,
  profilePreview,
  setActiveComponent,
  startupDocument,
  tailorApply,
  tailorClose,
  tailorEditProfile,
  tailorOpen,
  tailorRedo,
  tailorSave,
  tailorStart,
  tailorUndo,
  tailorView,
  tailoringDeleteProfile,
} from "./api";
import { ContentLibrary } from "./ContentLibrary";
import { ScanPanel } from "./ScanPanel";
import { Diagnostics } from "./Diagnostics";
import { SourceView } from "./SourceView";
import { Splitter } from "./Splitter";
import { TailorBar } from "./TailorBar";
import { TailorDetails } from "./TailorDetails";
import { TailorStart } from "./TailorStart";
import { type Tailoring, TreeView } from "./TreeView";
import { type TreeNode, buildTree, expandableKeys, filterTree, onlySelectedRules } from "./tree";

const SIDEBAR_DEFAULT = 340;
const SIDEBAR_MIN = 220;
const SIDEBAR_KEY = "nextscap.sidebarWidth";

function initialSidebarWidth(): number {
  try {
    const v = Number(window.localStorage.getItem(SIDEBAR_KEY));
    if (Number.isFinite(v) && v >= SIDEBAR_MIN) return v;
  } catch {
    // storage unavailable: use the default
  }
  return SIDEBAR_DEFAULT;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

export function App() {
  const [doc, setDoc] = useState<DocDto | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<TreeNode | null>(null);
  const [sourceTitle, setSourceTitle] = useState("");
  const [fragment, setFragment] = useState<Fragment | null>(null);
  const [fragmentError, setFragmentError] = useState<string | null>(null);
  const [tailor, setTailor] = useState<TailorView | null>(null);
  const [showStart, setShowStart] = useState(false);
  const [discard, setDiscard] = useState<(() => void) | null>(null);
  const [tailoringInfo, setTailoringInfo] = useState<TailoringDto | null>(null);
  const [startBase, setStartBase] = useState<string | undefined>(undefined);
  const [library, setLibrary] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [activeId, setActiveId] = useState<string>("");
  const [previewProfile, setPreviewProfile] = useState<string>("");
  const [previewIds, setPreviewIds] = useState<Set<string> | null>(null);
  const [sidebarWidth, setSidebarWidth] = useState<number>(initialSidebarWidth);
  const request = useRef(0);

  useEffect(() => {
    try {
      window.localStorage.setItem(SIDEBAR_KEY, String(Math.round(sidebarWidth)));
    } catch {
      // not persisted; harmless
    }
  }, [sidebarWidth]);
  const sidebarMax = Math.max(SIDEBAR_MIN + 100, Math.floor(window.innerWidth * 0.7));

  const tree = useMemo(() => (doc ? buildTree(doc, tailoringInfo) : []), [doc, tailoringInfo]);
  const benchComps = useMemo(() => doc?.components.filter((c) => c.benchmark) ?? [], [doc]);
  const benchComp = useMemo(
    () => benchComps.find((c) => c.id === activeId) ?? benchComps[0] ?? null,
    [benchComps, activeId],
  );
  const queried = useMemo(() => filterTree(tree, query), [tree, query]);
  const filtered = useMemo(
    () => (previewIds ? onlySelectedRules(queried, previewIds) : queried),
    [queried, previewIds],
  );
  const effectiveExpanded = useMemo(
    () => (query.trim() || previewIds ? new Set(expandableKeys(filtered)) : expanded),
    [query, previewIds, filtered, expanded],
  );
  const profileOptions = useMemo(
    () => [
      ...(benchComp?.benchmark?.profiles ?? []).map((p) => ({
        id: p.id,
        label: `${p.title ?? p.id}${p.selectedRules === null ? "" : ` (${p.selectedRules})`}`,
      })),
      ...(tailoringInfo?.profiles ?? []).map((p) => ({
        id: p.id,
        label: `${p.title ?? p.id}${p.selectedRules === null ? "" : ` (${p.selectedRules})`} · tailoring`,
      })),
    ],
    [benchComp, tailoringInfo],
  );

  // "Selected rules only" preview of a profile (like the Rules list of SCAP Workbench).
  useEffect(() => {
    if (!previewProfile || !benchComp) {
      setPreviewIds(null);
      return;
    }
    let cancelled = false;
    profilePreview(benchComp.id, previewProfile)
      .then((p) => !cancelled && setPreviewIds(new Set(p.selectedRules)))
      .catch((e) => {
        if (cancelled) return;
        setPreviewIds(null);
        setPreviewProfile("");
        setError(String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [previewProfile, benchComp, tailoringInfo]);

  const ruleMap = useMemo(() => new Map(tailor?.rules.map((r) => [r.id, r])), [tailor]);
  const groupMap = useMemo(() => new Map(tailor?.groups.map((g) => [g.id, g])), [tailor]);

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

  /** Runs an action, asking first when there are unsaved tailoring changes. */
  const guarded = useCallback(
    (action: () => void) => {
      if (tailor?.dirty) setDiscard(() => action);
      else action();
    },
    [tailor],
  );

  const applyDoc = useCallback((d: DocDto) => {
    setDoc(d);
    setActiveId(d.components.find((c) => c.benchmark)?.id ?? "");
    setPreviewProfile("");
    setTailor(null);
    setTailoringInfo(null);
    setShowStart(false);
    setQuery("");
    setSelected(null);
    setFragment(null);
    setSourceTitle("");
    const roots = buildTree(d);
    setExpanded(new Set(roots.flatMap((r) => [r.key, ...r.children.map((c) => c.key)])));
  }, []);

  const applyOutcome = useCallback(
    (o: OpenOutcome) => {
      if (o.type === "document") {
        applyDoc(o.doc);
        return;
      }
      // A tailoring file is added on top of the benchmark: every benchmark profile stays listed.
      setTailoringInfo(o.info);
      setTailor(null);
      setShowStart(false);
      setNotice(
        `Loaded ${o.info.profiles.length} profile(s) from ${o.info.fileName}. All benchmark profiles are still available.`,
      );
    },
    [applyDoc],
  );

  const onOpen = useCallback(async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const o = await openDocument();
      if (o) applyOutcome(o);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }, [applyOutcome]);

  const onLoadTailoring = useCallback(async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const o = await loadTailoring();
      if (o) applyOutcome(o);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }, [applyOutcome]);

  // A file given on the command line opens at startup.
  useEffect(() => {
    void startupDocument()
      .then((outcomes) => outcomes.forEach(applyOutcome))
      .catch((e) => setError(String(e)));
  }, [applyOutcome]);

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

  // ── tailoring actions ────────────────────────────────────────────────────

  const run = useCallback(async (fn: () => Promise<TailorView | null>) => {
    setBusy(true);
    setError(null);
    try {
      const v = await fn();
      if (v) setTailor(v);
      return v;
    } catch (e) {
      setError(String(e));
      return null;
    } finally {
      setBusy(false);
    }
  }, []);

  const applyOp = useCallback((op: Op) => void run(() => tailorApply(op)), [run]);

  const startTailoring = useCallback(
    (base: string | null, newId: string) => {
      if (!benchComp) return;
      void run(() => tailorStart(benchComp.id, base, newId)).then((v) => {
        if (v) setShowStart(false);
      });
    },
    [benchComp, run],
  );

  const openExisting = useCallback(() => {
    if (!benchComp) return;
    void run(() => tailorOpen(benchComp.id)).then((v) => {
      if (v) setShowStart(false);
    });
  }, [benchComp, run]);

  const save = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const name = await tailorSave();
      if (name) {
        setNotice(`Saved ${name}`);
        const v = await tailorView();
        if (v) setTailor(v);
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }, []);

  const closeTailoring = useCallback(() => {
    guarded(() => {
      void tailorClose().then(() => setTailor(null));
    });
  }, [guarded]);

  const onSwitchBenchmark = useCallback(
    (id: string) => {
      guarded(() => {
        void setActiveComponent(id)
          .then(() => {
            setActiveId(id);
            setTailoringInfo(null);
            setTailor(null);
            setPreviewProfile("");
            setSelected(null);
          })
          .catch((e) => setError(String(e)));
      });
    },
    [guarded],
  );

  const onDeleteProfile = useCallback((profileId: string) => {
    void tailoringDeleteProfile(profileId)
      .then((info) => {
        setTailoringInfo(info);
        setSelected(null);
        setFragment(null);
        setSourceTitle("");
        setPreviewProfile((p) => (p === profileId ? "" : p));
        setNotice(`Removed ${profileId} from the loaded tailoring (the file on disk is unchanged).`);
      })
      .catch((e) => setError(String(e)));
  }, []);

  // Keyboard shortcuts while editing: Ctrl/Cmd+Z, Shift+Ctrl/Cmd+Z, Ctrl/Cmd+S.
  useEffect(() => {
    if (!tailor) return;
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && ["INPUT", "SELECT", "TEXTAREA"].includes(target.tagName)) return;
      if (!(e.metaKey || e.ctrlKey)) return;
      const k = e.key.toLowerCase();
      if (k === "z") {
        e.preventDefault();
        if (e.shiftKey) void run(() => tailorRedo());
        else void run(() => tailorUndo());
      } else if (k === "s") {
        e.preventDefault();
        void save();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [tailor, run, save]);

  const tailoring: Tailoring | undefined = useMemo(() => {
    if (!tailor) return undefined;
    return {
      stateOf: (n) => {
        if (!n.refId) return null;
        if (n.kind === "rule") {
          const r = ruleMap.get(n.refId);
          return r ? { checked: r.selected, overridden: r.overridden } : null;
        }
        if (n.kind === "group") {
          const g = groupMap.get(n.refId);
          return g ? { checked: g.selected, overridden: g.overridden } : null;
        }
        return null;
      },
      onCheck: (n, checked) => {
        if (n.refId) applyOp({ kind: "setSelected", idref: n.refId, selected: checked });
      },
    };
  }, [tailor, ruleMap, groupMap, applyOp]);

  return (
    <div className="app">
      <header className="toolbar">
        <strong className="brand">NextSCAP Workbench</strong>
        <button className="primary" onClick={() => guarded(() => void onOpen())} disabled={busy}>
          {busy ? "Working…" : "Open SCAP file…"}
        </button>
        <button onClick={() => setLibrary(true)} disabled={busy}>
          Get content…
        </button>
        {benchComp?.benchmark && (
          <button onClick={() => setScanning(true)} disabled={busy}>
            Scan…
          </button>
        )}
        {benchComp?.benchmark && (
          <button onClick={() => guarded(() => void onLoadTailoring())} disabled={busy}>
            Load tailoring…
          </button>
        )}
        {benchComp?.benchmark && !tailor && (
          <button
            onClick={() => {
              setStartBase(undefined);
              setShowStart(true);
            }}
            disabled={busy}
          >
            Customize profile…
          </button>
        )}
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

      {library && (
        <ContentLibrary
          onClose={() => setLibrary(false)}
          onOpened={(o) =>
            guarded(() => {
              setLibrary(false);
              applyOutcome(o);
            })
          }
        />
      )}
      {scanning && benchComp && (
        <ScanPanel
          componentId={benchComp.id}
          profiles={profileOptions}
          initialProfile={previewProfile || profileOptions[0]?.id || ""}
          onClose={() => setScanning(false)}
        />
      )}
      {tailor && (
        <TailorBar
          view={tailor}
          busy={busy}
          onUndo={() => void run(() => tailorUndo())}
          onRedo={() => void run(() => tailorRedo())}
          onSave={() => void save()}
          onClose={closeTailoring}
          onApply={applyOp}
        />
      )}

      {error && (
        <div className="banner" role="alert">
          {error}
          <button className="link" onClick={() => setError(null)}>
            Dismiss
          </button>
        </div>
      )}
      {notice && (
        <div className="banner ok" role="status">
          {notice}
          <button className="link" onClick={() => setNotice(null)}>
            Dismiss
          </button>
        </div>
      )}
      {tailoringInfo && tailoringInfo.notes.length > 0 && (
        <div className="banner warn" role="status">
          {tailoringInfo.fileName}: {tailoringInfo.notes.join(" · ")}
        </div>
      )}
      {tailor && tailor.notes.length > 0 && (
        <div className="banner warn" role="status">
          {tailor.notes.join(" · ")}
        </div>
      )}
      {discard && (
        <div className="banner warn" role="alertdialog" aria-label="Unsaved changes">
          You have unsaved tailoring changes.
          <button
            className="link"
            onClick={() => {
              const action = discard;
              setDiscard(null);
              action();
            }}
          >
            Discard changes
          </button>
          <button className="link" onClick={() => setDiscard(null)}>
            Keep editing
          </button>
        </div>
      )}

      {!doc ? (
        <main className="empty">
          <h1>Open a SCAP file to begin</h1>
          <p>
            Supports SCAP source DataStreams, XCCDF benchmarks, XCCDF Tailoring files, OVAL
            definitions and CPE dictionaries. Files are parsed with strict limits: DTDs, external
            entities and oversized inputs are rejected.
          </p>
          <button className="primary" onClick={() => void onOpen()} disabled={busy}>
            Open SCAP file…
          </button>
        </main>
      ) : (
        <div className="body">
          <aside className="sidebar" style={{ width: sidebarWidth }}>
            <div className="sidebar-tools">
              {benchComps.length > 1 && (
                <select
                  value={benchComp?.id ?? ""}
                  onChange={(e) => onSwitchBenchmark(e.target.value)}
                  aria-label="Benchmark"
                >
                  {benchComps.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.benchmark?.title ?? c.id}
                    </option>
                  ))}
                </select>
              )}
              {profileOptions.length > 0 && (
                <select
                  value={previewProfile}
                  onChange={(e) => setPreviewProfile(e.target.value)}
                  aria-label="Preview selected rules of profile"
                >
                  <option value="">All items</option>
                  {profileOptions.map((o) => (
                    <option key={o.id} value={o.id}>
                      Rules of: {o.label}
                    </option>
                  ))}
                </select>
              )}
              <input
                type="search"
                placeholder="Filter by id or title…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                aria-label="Filter items"
              />
              {previewIds && (
                <span className="hint" aria-live="polite">
                  Showing {previewIds.size} selected rule{previewIds.size === 1 ? "" : "s"}
                </span>
              )}
            </div>
            <div className="tree-scroll">
              {filtered.length === 0 ? (
                <p className="muted pad">No matches.</p>
              ) : (
                <TreeView
                  nodes={filtered}
                  tailoring={tailoring}
                  expanded={effectiveExpanded}
                  selectedKey={selected?.key ?? null}
                  onToggle={onToggle}
                  onSelect={onSelect}
                />
              )}
            </div>
          </aside>
          <Splitter
            width={sidebarWidth}
            min={SIDEBAR_MIN}
            max={sidebarMax}
            onChange={setSidebarWidth}
            onReset={() => setSidebarWidth(SIDEBAR_DEFAULT)}
          />

          <section className="content">
            {showStart && benchComp?.benchmark && !tailor && (
              <TailorStart
                benchmark={benchComp.benchmark}
                initialBase={startBase}
                busy={busy}
                onStart={startTailoring}
                onOpenExisting={openExisting}
                onCancel={() => setShowStart(false)}
              />
            )}
            <div className="details">
              {selected ? (
                <>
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
                  {tailor && <TailorDetails node={selected} view={tailor} onApply={applyOp} />}
                  {!tailor && selected.kind === "profile" && selected.refId && (
                    <div className="tailor-controls">
                      {selected.origin === "tailoring" ? (
                        <>
                          <button
                            onClick={() =>
                              void run(() => tailorEditProfile(selected.componentId, selected.refId ?? ""))
                            }
                            disabled={busy}
                          >
                            Edit this profile
                          </button>
                          <button
                            onClick={() => onDeleteProfile(selected.refId ?? "")}
                            disabled={busy}
                          >
                            Remove from tailoring
                          </button>
                        </>
                      ) : (
                        <button
                          onClick={() => {
                            setStartBase(selected.refId ?? undefined);
                            setShowStart(true);
                          }}
                          disabled={busy}
                        >
                          Customize this profile…
                        </button>
                      )}
                    </div>
                  )}
                </>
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
