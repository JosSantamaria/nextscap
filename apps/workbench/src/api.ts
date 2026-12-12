// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { invoke } from "@tauri-apps/api/core";

/** Byte range [start, end) in the loaded file. Opaque to the UI. */
export type Range = [number, number];

export interface Counts {
  error: number;
  warning: number;
  info: number;
}

export interface DiagDto {
  severity: "error" | "warning" | "info";
  code: string;
  message: string;
  line: number | null;
  column: number | null;
  range: Range | null;
}

export interface ProfileDto {
  id: string;
  title: string | null;
  extends: string | null;
  selects: number;
  setValues: number;
  /** Rules selected under this profile, or null if it could not be resolved. */
  selectedRules: number | null;
  range: Range;
}

export interface GroupDto {
  id: string;
  title: string | null;
  parent: string | null;
  range: Range;
}

export interface RuleDto {
  id: string;
  title: string | null;
  severity: string | null;
  selected: boolean;
  parent: string | null;
  checks: string[];
  range: Range;
}

export interface ValueDto {
  id: string;
  title: string | null;
  valueType: string;
  default: string | null;
  range: Range;
}

export interface BenchmarkDto {
  id: string;
  title: string | null;
  version: string | null;
  range: Range;
  profiles: ProfileDto[];
  groups: GroupDto[];
  rules: RuleDto[];
  values: ValueDto[];
}

export interface ComponentDto {
  id: string;
  kind: "xccdf" | "oval" | "cpe" | "other";
  summary: string;
  benchmark: BenchmarkDto | null;
}

export interface DocDto {
  name: string;
  size: number;
  kind: "datastream" | "xccdf" | "tailoring" | "oval" | "cpe";
  components: ComponentDto[];
  diagnostics: DiagDto[];
  diagnosticsTruncated: boolean;
  counts: Counts;
}

export interface Fragment {
  text: string;
  truncated: boolean;
  totalBytes: number;
  startLine: number;
}

export interface TailoringProfileDto {
  id: string;
  title: string | null;
  extends: string | null;
  selects: number;
  setValues: number;
  selectedRules: number | null;
  /** False if the profile references ids that are not in the benchmark. */
  valid: boolean;
}

export interface TailoringDto {
  fileName: string;
  profiles: TailoringProfileDto[];
  notes: string[];
}

/** A Tailoring file is added on top of the current benchmark; anything else replaces it. */
export type OpenOutcome =
  | { type: "document"; doc: DocDto }
  | { type: "tailoring"; info: TailoringDto };

/** Opens the native file dialog (driven from Rust). Resolves to null if cancelled. */
export function openDocument(): Promise<OpenOutcome | null> {
  return invoke<OpenOutcome | null>("open_document");
}

/** Native dialog restricted to Tailoring files, applied over the loaded benchmark. */
export function loadTailoring(): Promise<OpenOutcome | null> {
  return invoke<OpenOutcome | null>("load_tailoring");
}

/** Files passed on the command line, already loaded, in order (empty when none). */
export function startupDocument(): Promise<OpenOutcome[]> {
  return invoke<OpenOutcome[]>("startup_document");
}

/** Fetches a bounded fragment of the loaded document. */
export function getSourceRange(range: Range): Promise<Fragment> {
  return invoke<Fragment>("get_source_range", { start: range[0], end: range[1] });
}

// ── tailoring ──────────────────────────────────────────────────────────────

export interface RuleState {
  id: string;
  selected: boolean;
  overridden: boolean;
  severity: string | null;
  severityOverridden: boolean;
}

export interface GroupState {
  id: string;
  selected: boolean;
  overridden: boolean;
}

export interface ValueState {
  id: string;
  value: string | null;
  overridden: boolean;
}

export interface TailorView {
  profileId: string;
  extends: string | null;
  title: string | null;
  description: string | null;
  canUndo: boolean;
  canRedo: boolean;
  dirty: boolean;
  selectedCount: number;
  totalRules: number;
  overrides: number;
  notes: string[];
  rules: RuleState[];
  groups: GroupState[];
  values: ValueState[];
}

export type Op =
  | { kind: "setSelected"; idref: string; selected: boolean }
  | { kind: "clearSelection"; idref: string }
  | { kind: "setValue"; idref: string; value: string }
  | { kind: "clearValue"; idref: string }
  | { kind: "setSeverity"; idref: string; severity: string | null }
  | { kind: "setTitle"; title: string | null }
  | { kind: "setDescription"; description: string | null };

export const SEVERITIES = ["unknown", "info", "low", "medium", "high"] as const;

export function tailorStart(
  componentId: string,
  baseProfile: string | null,
  newId: string,
): Promise<TailorView> {
  return invoke<TailorView>("tailor_start", { componentId, baseProfile, newId });
}

export function tailorApply(op: Op): Promise<TailorView> {
  return invoke<TailorView>("tailor_apply", { op });
}

export const tailorUndo = (): Promise<TailorView> => invoke<TailorView>("tailor_undo");
export const tailorRedo = (): Promise<TailorView> => invoke<TailorView>("tailor_redo");
export const tailorClose = (): Promise<void> => invoke<void>("tailor_close");

/** Native save dialog. Resolves to the saved file name, or null if cancelled. */
export const tailorSave = (): Promise<string | null> => invoke<string | null>("tailor_save");

/** Native open dialog for an existing Tailoring file. Null if cancelled. */
export function tailorOpen(componentId: string): Promise<TailorView | null> {
  return invoke<TailorView | null>("tailor_open", { componentId });
}

/** Current tailoring state, or null when there is no active session. */
export const tailorView = (): Promise<TailorView | null> => invoke<TailorView | null>("tailor_view");

/** Continues editing a profile of the loaded Tailoring file. */
export function tailorEditProfile(componentId: string, profileId: string): Promise<TailorView> {
  return invoke<TailorView>("tailor_edit_profile", { componentId, profileId });
}

export interface PreviewDto {
  selectedRules: string[];
  totalRules: number;
}

/** Chooses which benchmark of a multi-benchmark DataStream is being worked on. */
export const setActiveComponent = (componentId: string): Promise<void> =>
  invoke<void>("set_active_component", { componentId });

/** Rules selected by a profile (benchmark or loaded tailoring). */
export const profilePreview = (componentId: string, profileId: string): Promise<PreviewDto> =>
  invoke<PreviewDto>("profile_preview", { componentId, profileId });

/** Removes a profile from the loaded tailoring. Null when no profiles remain. */
export const tailoringDeleteProfile = (profileId: string): Promise<TailoringDto | null> =>
  invoke<TailoringDto | null>("tailoring_delete_profile", { profileId });

// ── content library ───────────────────────────────────────────────────────

export interface SourceDto {
  id: string;
  name: string;
  vendor: string;
  pageUrl: string;
  description: string;
  licenseNote: string | null;
  canDownload: boolean;
}

export interface ContentFileDto {
  name: string;
  size: number;
}

export interface ContentInfo {
  dir: string;
  isDefault: boolean;
  portable: boolean;
  downloadsEnabled: boolean;
  files: ContentFileDto[];
  sources: SourceDto[];
}

export interface ArchiveEntry {
  name: string;
  size: number;
}

export interface ArchiveDto {
  name: string;
  version: string;
  checksum: string;
  entries: ArchiveEntry[];
}

export const contentInfo = (): Promise<ContentInfo> => invoke<ContentInfo>("content_info");
export const contentSetDownloads = (enabled: boolean): Promise<ContentInfo> =>
  invoke<ContentInfo>("content_set_downloads", { enabled });
export const contentChooseFolder = (): Promise<ContentInfo | null> =>
  invoke<ContentInfo | null>("content_choose_folder");
export const contentResetFolder = (): Promise<ContentInfo> =>
  invoke<ContentInfo>("content_reset_folder");
export const contentOpenFolder = (): Promise<void> => invoke<void>("content_open_folder");
export const contentOpenPage = (sourceId: string): Promise<void> =>
  invoke<void>("content_open_page", { sourceId });
export const contentOpenFile = (name: string): Promise<OpenOutcome> =>
  invoke<OpenOutcome>("content_open_file", { name });
export const contentFetch = (sourceId: string): Promise<ArchiveDto> =>
  invoke<ArchiveDto>("content_fetch", { sourceId });
export const contentExtract = (entries: string[]): Promise<ContentInfo> =>
  invoke<ContentInfo>("content_extract", { entries });
export const contentDiscard = (): Promise<void> => invoke<void>("content_discard");

/** Download progress events: [bytesDone, totalBytes | null]. Returns an unsubscribe function. */
export async function onContentProgress(
  cb: (done: number, total: number | null) => void,
): Promise<() => void> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<[number, number | null]>("content-progress", (e) => cb(e.payload[0], e.payload[1]));
}

// ── scan ──────────────────────────────────────────────────────────────────

export interface ScanKind {
  name: string;
  count: number;
  implemented: boolean;
}

export interface ScanContext {
  hostOs: string;
  rulesSelected: number;
  withOval: number;
  withoutOval: number;
  definitions: number;
  supportedDefinitions: number;
  ratio: number;
  kinds: ScanKind[];
  blockers: [string, number][];
}

export type RuleResultName = "pass" | "fail" | "error" | "unknown" | "notapplicable" | "notchecked";

export interface ScanOutcome {
  ruleId: string;
  title: string | null;
  severity: string | null;
  result: RuleResultName;
  messages: string[];
}

export interface ScanReport {
  profileId: string;
  startedAt: string;
  finishedAt: string;
  /** False when the scan was cancelled: partial results, not saveable. */
  complete: boolean;
  counts: Record<RuleResultName, number>;
  score: number | null;
  outcomes: ScanOutcome[];
}

export const scanContext = (componentId: string, profileId: string): Promise<ScanContext> =>
  invoke<ScanContext>("scan_context", { componentId, profileId });
export const scanStart = (componentId: string, profileId: string): Promise<ScanReport> =>
  invoke<ScanReport>("scan_start", { componentId, profileId });
export const scanCancel = (): Promise<void> => invoke<void>("scan_cancel");
export const scanSaveResults = (): Promise<string | null> => invoke<string | null>("scan_save_results");

/** Scan progress events. Returns an unsubscribe function. */
export async function onScanProgress(
  cb: (p: { done: number; total: number; ruleId: string; result: RuleResultName }) => void,
): Promise<() => void> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<{ done: number; total: number; ruleId: string; result: RuleResultName }>("scan-progress", (e) =>
    cb(e.payload),
  );
}
