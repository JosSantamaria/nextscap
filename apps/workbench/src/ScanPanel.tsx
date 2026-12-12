// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  type RuleResultName,
  type ScanContext,
  type ScanReport,
  onScanProgress,
  scanCancel,
  scanContext,
  scanSaveResults,
  scanStart,
} from "./api";

interface Props {
  componentId: string;
  profiles: { id: string; label: string }[];
  initialProfile: string;
  onClose: () => void;
}

const ORDER: RuleResultName[] = ["fail", "error", "unknown", "pass", "notapplicable", "notchecked"];
const LABEL: Record<RuleResultName, string> = {
  pass: "Pass",
  fail: "Fail",
  error: "Error",
  unknown: "Unknown",
  notapplicable: "Not applicable",
  notchecked: "Not checked",
};
const PAGE = 300;

/** Scans this computer with the selected profile and shows what could and could not be checked. */
export function ScanPanel({ componentId, profiles, initialProfile, onClose }: Props) {
  const [profile, setProfile] = useState(initialProfile);
  const [ctx, setCtx] = useState<ScanContext | null>(null);
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<[number, number] | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [filter, setFilter] = useState<RuleResultName | "all">("all");
  const [text, setText] = useState("");
  const [shown, setShown] = useState(PAGE);

  useEffect(() => {
    let cancelled = false;
    setCtx(null);
    scanContext(componentId, profile)
      .then((c) => !cancelled && setCtx(c))
      .catch((e) => !cancelled && setError(String(e)));
    return () => {
      cancelled = true;
    };
  }, [componentId, profile]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !running) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [running, onClose]);

  const start = useCallback(async () => {
    setRunning(true);
    setError(null);
    setNotice(null);
    setReport(null);
    setProgress(null);
    setFilter("all");
    setShown(PAGE);
    let off: (() => void) | null = null;
    try {
      off = await onScanProgress((p) => setProgress([p.done, p.total]));
    } catch {
      // progress is optional
    }
    try {
      setReport(await scanStart(componentId, profile));
    } catch (e) {
      setError(String(e));
    } finally {
      off?.();
      setRunning(false);
    }
  }, [componentId, profile]);

  const save = useCallback(async () => {
    setError(null);
    try {
      const name = await scanSaveResults();
      if (name) setNotice(`Saved ${name}`);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  const rows = useMemo(() => {
    if (!report) return [];
    const q = text.trim().toLowerCase();
    return report.outcomes
      .filter((o) => filter === "all" || o.result === filter)
      .filter((o) => !q || `${o.ruleId} ${o.title ?? ""}`.toLowerCase().includes(q))
      .sort((a, b) => ORDER.indexOf(a.result) - ORDER.indexOf(b.result));
  }, [report, filter, text]);

  const pct = ctx ? Math.round(ctx.ratio * 1000) / 10 : null;
  const unsupported = ctx?.kinds.filter((k) => !k.implemented) ?? [];

  return (
    <div className="modal-backdrop">
      <section className="modal wide" role="dialog" aria-modal="true" aria-label="Scan this computer">
        <header>
          <h2>Scan this computer</h2>
          <button onClick={onClose} disabled={running}>
            Close
          </button>
        </header>
        <div className="modal-body">
          {error && (
            <div className="banner" role="alert">
              {error}
            </div>
          )}
          <div className="scan-controls">
            <label>
              Profile
              <select
                value={profile}
                onChange={(e) => setProfile(e.target.value)}
                disabled={running}
                aria-label="Profile to scan"
              >
                <option value="">(default) no profile selections</option>
                {profiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </select>
            </label>
            {running ? (
              <button onClick={() => void scanCancel()}>Cancel scan</button>
            ) : (
              <button className="primary" onClick={() => void start()} disabled={!ctx}>
                Scan
              </button>
            )}
          </div>

          {ctx && (
            <div className="coverage" aria-live="polite">
              <p>
                <strong>{ctx.rulesSelected}</strong> rules are selected. This version can evaluate{" "}
                <strong>
                  {ctx.supportedDefinitions} of {ctx.definitions}
                </strong>{" "}
                OVAL checks ({pct}%). {ctx.withoutOval} rule{ctx.withoutOval === 1 ? " has" : "s have"} no
                OVAL check (manual, script or questionnaire) and will show as not checked.
              </p>
              <p className="muted">
                This computer runs {ctx.hostOs}. Checks written for another operating system report{" "}
                <em>unknown</em>, never pass.
                {unsupported.length > 0 &&
                  ` Not implemented yet: ${unsupported.map((k) => `${k.name} (${k.count})`).join(", ")}.`}
              </p>
              <p className="muted">Remote scanning over SSH and remediation are not available yet.</p>
            </div>
          )}

          {running && (
            <p aria-live="polite">
              <progress max={progress?.[1] ?? 1} value={progress?.[0] ?? 0} />{" "}
              {progress ? `${progress[0]} of ${progress[1]} rules` : "Starting…"}
            </p>
          )}

          {report && (
            <div role="region" aria-label="Scan results">
              {!report.complete && (
                <div className="banner warn" role="status">
                  The scan was cancelled. These are partial results and cannot be saved.
                </div>
              )}
              <div className="chips">
                <button className={filter === "all" ? "chip on" : "chip"} onClick={() => setFilter("all")}>
                  All {report.outcomes.length}
                </button>
                {ORDER.map((r) => (
                  <button
                    key={r}
                    className={`chip r-${r} ${filter === r ? "on" : ""}`}
                    onClick={() => setFilter(r)}
                    aria-label={`${LABEL[r]} ${report.counts[r]}`}
                  >
                    {LABEL[r]} {report.counts[r]}
                  </button>
                ))}
                <span className="muted">
                  Score: {report.score === null ? "n/a" : `${report.score.toFixed(1)}%`}
                </span>
                <span className="spacer" />
                <button onClick={() => void save()} disabled={!report.complete}>
                  Save results…
                </button>
              </div>
              {notice && (
                <div className="banner ok" role="status">
                  {notice}
                </div>
              )}
              <input
                type="search"
                placeholder="Filter results by id or title…"
                value={text}
                onChange={(e) => setText(e.target.value)}
                aria-label="Filter results"
              />
              <ul className="results">
                {rows.slice(0, shown).map((o) => (
                  <li key={o.ruleId}>
                    <span className={`res r-${o.result}`}>{LABEL[o.result]}</span>
                    <span className="rid">{o.title ?? o.ruleId}</span>
                    {o.severity && <span className="muted"> · {o.severity}</span>}
                    {o.messages.length > 0 && o.result !== "pass" && (
                      <ul className="why">
                        {o.messages.slice(0, 2).map((m, i) => (
                          <li key={i}>{m}</li>
                        ))}
                      </ul>
                    )}
                  </li>
                ))}
              </ul>
              {rows.length > shown && (
                <button onClick={() => setShown((n) => n + PAGE)}>
                  Show {Math.min(PAGE, rows.length - shown)} more ({rows.length - shown} hidden)
                </button>
              )}
              {rows.length === 0 && <p className="muted">No results match the filter.</p>}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
