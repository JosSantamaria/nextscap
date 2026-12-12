// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { useCallback, useEffect, useState } from "react";
import {
  type ArchiveDto,
  type ContentInfo,
  type OpenOutcome,
  contentChooseFolder,
  contentDiscard,
  contentExtract,
  contentFetch,
  contentInfo,
  contentOpenFile,
  contentOpenFolder,
  contentOpenPage,
  contentResetFolder,
  contentSetDownloads,
  onContentProgress,
} from "./api";

interface Props {
  onClose: () => void;
  /** Called with the result of opening a file from the content folder. */
  onOpened: (o: OpenOutcome) => void;
}

function size(bytes: number): string {
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

/** Where SCAP content comes from and lives: references, an optional downloader, a folder. */
export function ContentLibrary({ onClose, onOpened }: Props) {
  const [info, setInfo] = useState<ContentInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [progress, setProgress] = useState<[number, number | null] | null>(null);
  const [archive, setArchive] = useState<ArchiveDto | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());

  const attempt = useCallback(async <T,>(label: string, fn: () => Promise<T>): Promise<T | null> => {
    setBusy(label);
    setError(null);
    try {
      return await fn();
    } catch (e) {
      setError(String(e));
      return null;
    } finally {
      setBusy(null);
    }
  }, []);

  useEffect(() => {
    void attempt("load", contentInfo).then((i) => i && setInfo(i));
  }, [attempt]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, onClose]);

  const fetchArchive = async (id: string) => {
    setProgress(null);
    let off: (() => void) | null = null;
    try {
      off = await onContentProgress((done, total) => setProgress([done, total]));
    } catch {
      // progress is optional
    }
    const a = await attempt(`download ${id}`, () => contentFetch(id));
    off?.();
    setProgress(null);
    if (a) {
      setArchive(a);
      setPicked(new Set());
    }
  };

  const keep = async () => {
    const i = await attempt("extract", () => contentExtract([...picked]));
    if (i) {
      setInfo(i);
      setArchive(null);
    }
  };

  const discard = async () => {
    await attempt("discard", contentDiscard);
    setArchive(null);
  };

  const open = async (name: string) => {
    const o = await attempt("open", () => contentOpenFile(name));
    if (o) onOpened(o);
  };

  const downloading = busy?.startsWith("download") ?? false;

  return (
    <div className="modal-backdrop">
      <section className="modal" role="dialog" aria-modal="true" aria-label="Get SCAP content">
        <header>
          <h2>Get SCAP content</h2>
          <button onClick={onClose} disabled={!!busy}>
            Close
          </button>
        </header>
        {error && (
          <div className="banner" role="alert">
            {error}
          </div>
        )}
        {!info ? (
          <p className="muted pad">Loading…</p>
        ) : (
          <div className="modal-body">
            <h3>Content folder</h3>
            <p className="folder">
              <code>{info.dir}</code>
              <span className="muted">
                {info.portable
                  ? " · portable mode (beside the app)"
                  : info.isDefault
                    ? " · default (your user data folder)"
                    : " · chosen by you"}
              </span>
            </p>
            <div className="row-actions">
              <button onClick={() => void attempt("folder", contentChooseFolder).then((i) => i && setInfo(i))}>
                Choose folder…
              </button>
              <button
                onClick={() => void attempt("reset", contentResetFolder).then((i) => i && setInfo(i))}
                disabled={info.isDefault}
              >
                Use default
              </button>
              <button onClick={() => void attempt("reveal", contentOpenFolder)}>Show in file manager</button>
            </div>

            <h3>Files in the folder</h3>
            {info.files.length === 0 ? (
              <p className="muted">Nothing here yet. Download content below, or copy XML files into the folder.</p>
            ) : (
              <ul className="files">
                {info.files.map((f) => (
                  <li key={f.name}>
                    <span>
                      {f.name} <span className="muted">{size(f.size)}</span>
                    </span>
                    <button onClick={() => void open(f.name)} disabled={!!busy}>
                      Open
                    </button>
                  </li>
                ))}
              </ul>
            )}

            <h3>Where to get content</h3>
            <label className="toggle">
              <input
                type="checkbox"
                checked={info.downloadsEnabled}
                onChange={(e) =>
                  void attempt("toggle", () => contentSetDownloads(e.target.checked)).then((i) => i && setInfo(i))
                }
              />{" "}
              Allow downloads from GitHub (off by default; nothing is downloaded unless you ask)
            </label>
            <ul className="sources">
              {info.sources.map((s) => (
                <li key={s.id}>
                  <strong>{s.name}</strong> <span className="muted">· {s.vendor}</span>
                  <p>{s.description}</p>
                  {s.licenseNote && <p className="muted">{s.licenseNote}</p>}
                  <div className="row-actions">
                    <button onClick={() => void attempt("page", () => contentOpenPage(s.id))}>Open page</button>
                    {s.canDownload && (
                      <button
                        onClick={() => void fetchArchive(s.id)}
                        disabled={!info.downloadsEnabled || !!busy}
                        title={info.downloadsEnabled ? "" : "Turn on downloads first"}
                      >
                        Download latest…
                      </button>
                    )}
                  </div>
                </li>
              ))}
            </ul>

            {downloading && (
              <p aria-live="polite">
                Downloading…{" "}
                {progress
                  ? progress[1]
                    ? `${size(progress[0])} of ${size(progress[1])}`
                    : size(progress[0])
                  : "starting"}
              </p>
            )}

            {archive && (
              <div className="archive" role="region" aria-label="Downloaded archive">
                <h3>
                  {archive.name} <span className="muted">({archive.version})</span>
                </h3>
                <p>Checksum: {archive.checksum}. Choose the files to keep in your content folder.</p>
                <ul className="files">
                  {archive.entries.map((e) => (
                    <li key={e.name}>
                      <label>
                        <input
                          type="checkbox"
                          checked={picked.has(e.name)}
                          onChange={(ev) =>
                            setPicked((p) => {
                              const n = new Set(p);
                              if (ev.target.checked) n.add(e.name);
                              else n.delete(e.name);
                              return n;
                            })
                          }
                        />{" "}
                        {e.name} <span className="muted">{size(e.size)}</span>
                      </label>
                    </li>
                  ))}
                </ul>
                <div className="row-actions">
                  <button className="primary" onClick={() => void keep()} disabled={picked.size === 0 || !!busy}>
                    Keep {picked.size} file{picked.size === 1 ? "" : "s"}
                  </button>
                  <button onClick={() => void discard()} disabled={!!busy}>
                    Discard download
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
