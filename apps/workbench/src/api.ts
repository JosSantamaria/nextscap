// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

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
  kind: "datastream" | "xccdf" | "oval" | "cpe";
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

/** Opens the native file dialog (driven from Rust). Resolves to null if cancelled. */
export function openDocument(): Promise<DocDto | null> {
  return invoke<DocDto | null>("open_document");
}

/** Fetches a bounded fragment of the loaded document. */
export function getSourceRange(range: Range): Promise<Fragment> {
  return invoke<Fragment>("get_source_range", { start: range[0], end: range[1] });
}
