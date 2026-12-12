// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Scanning this machine from the workbench.
//!
//! The scan runs in a worker thread with the same engine as the CLI. Progress reaches the UI as
//! events, a cancel flag stops it between rules, and the report stays in Rust until the user
//! saves it through a native dialog. The webview chooses a profile by id and nothing else.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use oval_engine::{LocalSystem, Oval};
use scap_scan::{
    DataStreamSource, DirectorySource, OvalSource, RuleResult, ScanReport, profile_coverage,
    to_results_xml,
};
use scap_tailor::{TailoredProfile, resolve_with};
use serde::Serialize;
use tauri::{Emitter, State};
use tauri_plugin_dialog::DialogExt;

use crate::{AppState, Inner};

/// Where the OVAL documents of the loaded content come from.
pub enum ScanSource {
    /// Components of a Source DataStream.
    DataStream(Arc<DataStreamSource>),
    /// Files next to a standalone XCCDF file (`None` when the location is unknown).
    Directory(Option<PathBuf>),
}

impl Default for ScanSource {
    fn default() -> Self {
        ScanSource::Directory(None)
    }
}

/// Lets a shared `DataStreamSource` be used as a `Box<dyn OvalSource>`.
struct Shared(Arc<DataStreamSource>);

impl OvalSource for Shared {
    fn oval_for(&self, href: &str) -> Option<Arc<Oval>> {
        self.0.oval_for(href)
    }
}

impl ScanSource {
    fn open(&self) -> Box<dyn OvalSource> {
        match self {
            ScanSource::DataStream(a) => Box::new(Shared(Arc::clone(a))),
            ScanSource::Directory(p) => Box::new(DirectorySource::new(
                p.clone().unwrap_or_else(|| PathBuf::from(".")),
            )),
        }
    }
    fn share(&self) -> ScanSource {
        match self {
            ScanSource::DataStream(a) => ScanSource::DataStream(Arc::clone(a)),
            ScanSource::Directory(p) => ScanSource::Directory(p.clone()),
        }
    }
}

/// The last finished scan, kept for saving.
pub struct LastScan {
    report: ScanReport,
    href: String,
}

/// Shared cancel flag (see [`scan_cancel`]).
#[derive(Default)]
pub struct CancelFlag(pub Arc<AtomicBool>);

// ── DTOs ────────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KindDto {
    name: String,
    count: usize,
    implemented: bool,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScanContextDto {
    host_os: &'static str,
    rules_selected: usize,
    with_oval: usize,
    without_oval: usize,
    definitions: usize,
    supported_definitions: usize,
    ratio: f64,
    kinds: Vec<KindDto>,
    blockers: Vec<(String, usize)>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeDto {
    rule_id: String,
    title: Option<String>,
    severity: Option<String>,
    result: &'static str,
    messages: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CountsDto {
    pass: usize,
    fail: usize,
    error: usize,
    unknown: usize,
    notapplicable: usize,
    notchecked: usize,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScanDto {
    profile_id: String,
    started_at: String,
    finished_at: String,
    complete: bool,
    counts: CountsDto,
    score: Option<f64>,
    outcomes: Vec<OutcomeDto>,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ProgressDto {
    done: usize,
    total: usize,
    rule_id: String,
    result: &'static str,
}

fn context_dto(c: scap_scan::ProfileCoverage) -> ScanContextDto {
    let ratio = c.ratio();
    let mut kinds: Vec<KindDto> = c
        .kinds
        .into_iter()
        .map(|(name, (count, implemented))| KindDto {
            name,
            count,
            implemented,
        })
        .collect();
    kinds.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    ScanContextDto {
        host_os: std::env::consts::OS,
        rules_selected: c.rules_selected,
        with_oval: c.with_oval,
        without_oval: c.without_oval,
        definitions: c.definitions,
        supported_definitions: c.supported_definitions,
        ratio,
        kinds,
        blockers: c.blockers.into_iter().collect(),
    }
}

fn scan_dto(r: &ScanReport) -> ScanDto {
    ScanDto {
        profile_id: r.profile_id.clone(),
        started_at: r.started.clone(),
        finished_at: r.finished.clone(),
        complete: r.complete,
        counts: CountsDto {
            pass: r.count(RuleResult::Pass),
            fail: r.count(RuleResult::Fail),
            error: r.count(RuleResult::Error),
            unknown: r.count(RuleResult::Unknown),
            notapplicable: r.count(RuleResult::NotApplicable),
            notchecked: r.count(RuleResult::NotChecked),
        },
        score: r.score(),
        outcomes: r
            .outcomes
            .iter()
            .map(|o| OutcomeDto {
                rule_id: o.rule_id.clone(),
                title: o.title.clone(),
                severity: o.severity.clone(),
                result: o.result.as_str(),
                messages: o.messages.clone(),
            })
            .collect(),
    }
}

// ── helpers ─────────────────────────────────────────────────────────────────

struct Target {
    benchmark: Arc<scap_parser::Benchmark>,
    profile: TailoredProfile,
    extra: Vec<TailoredProfile>,
    source: ScanSource,
    href: String,
}

/// Finds the benchmark, the profile (tailoring first) and the OVAL source for a scan.
fn target(inner: &Inner, component_id: &str, profile_id: &str) -> Result<Target, String> {
    let loaded = inner.loaded.as_ref().ok_or("no document loaded")?;
    let benchmark = loaded
        .benchmarks
        .iter()
        .find(|(id, _)| id == component_id)
        .map(|(_, b)| Arc::clone(b))
        .ok_or_else(|| format!("component '{component_id}' has no benchmark"))?;
    let extra: Vec<TailoredProfile> = loaded
        .tailoring
        .as_ref()
        .map(|t| t.profiles().to_vec())
        .unwrap_or_default();
    let profile = if profile_id.is_empty() {
        TailoredProfile {
            id: "(default)".to_string(),
            ..TailoredProfile::default()
        }
    } else {
        extra
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .or_else(|| {
                benchmark
                    .profiles
                    .iter()
                    .find(|p| p.id == profile_id)
                    .map(TailoredProfile::from)
            })
            .ok_or_else(|| format!("unknown profile '{profile_id}'"))?
    };
    Ok(Target {
        benchmark,
        profile,
        extra,
        source: loaded.source.share(),
        href: loaded.name.clone(),
    })
}

fn lock<'a>(state: &'a State<'_, AppState>) -> Result<std::sync::MutexGuard<'a, Inner>, String> {
    state.inner.lock().map_err(|_| "state poisoned".to_string())
}

// ── commands ────────────────────────────────────────────────────────────────

/// What a scan of this profile will be able to evaluate, before running it. An empty
/// `profile_id` means the benchmark's "(default)" profile.
#[tauri::command]
pub fn scan_context(
    state: State<'_, AppState>,
    component_id: String,
    profile_id: String,
) -> Result<ScanContextDto, String> {
    let t = {
        let guard = lock(&state)?;
        target(&guard, &component_id, &profile_id)?
    };
    let eff = resolve_with(&t.benchmark, &t.extra, &t.profile).map_err(|e| e.to_string())?;
    let source = t.source.open();
    Ok(context_dto(profile_coverage(
        &t.benchmark,
        &eff,
        source.as_ref(),
    )))
}

/// Scans this machine. Emits `scan-progress` events and returns the finished (or cancelled) report.
#[tauri::command]
pub async fn scan_start(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    cancel: State<'_, CancelFlag>,
    component_id: String,
    profile_id: String,
) -> Result<ScanDto, String> {
    let t = {
        let guard = lock(&state)?;
        target(&guard, &component_id, &profile_id)?
    };
    let flag = Arc::clone(&cancel.0);
    flag.store(false, Ordering::SeqCst);
    let href = t.href.clone();

    let report = tauri::async_runtime::spawn_blocking(move || -> Result<ScanReport, String> {
        let eff = resolve_with(&t.benchmark, &t.extra, &t.profile).map_err(|e| e.to_string())?;
        let source = t.source.open();
        let system = LocalSystem::new();
        Ok(scap_scan::scan(
            &t.benchmark,
            &t.profile.id,
            &eff,
            source.as_ref(),
            &system,
            &mut |p| {
                let _ = app.emit(
                    "scan-progress",
                    ProgressDto {
                        done: p.done,
                        total: p.total,
                        rule_id: p.rule_id,
                        result: p.result.as_str(),
                    },
                );
                !flag.load(Ordering::SeqCst)
            },
        ))
    })
    .await
    .map_err(|e| e.to_string())??;

    let dto = scan_dto(&report);
    lock(&state)?.last_scan = Some(LastScan { report, href });
    Ok(dto)
}

/// Asks a running scan to stop after the current rule.
#[tauri::command]
pub fn scan_cancel(cancel: State<'_, CancelFlag>) {
    cancel.0.store(true, Ordering::SeqCst);
}

/// Saves the last complete scan as an XCCDF results file (native save dialog). `None` if cancelled.
#[tauri::command]
pub async fn scan_save_results(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<String>, String> {
    let (xml, name) = {
        let inner = lock(&state)?;
        let last = inner.last_scan.as_ref().ok_or("there is no scan to save")?;
        if !last.report.complete {
            return Err(
                "a cancelled scan has partial results and cannot be saved as an XCCDF results file"
                    .to_string(),
            );
        }
        let target = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_else(|_| "localhost".to_string());
        (
            to_results_xml(&last.report, &last.href, &target),
            format!("{}-results.xml", last.report.profile_id),
        )
    };
    let Some(file) = app
        .dialog()
        .file()
        .add_filter("XCCDF results", &["xml"])
        .set_file_name(&name)
        .blocking_save_file()
    else {
        return Ok(None);
    };
    let path = file.into_path().map_err(|e| e.to_string())?;
    std::fs::write(&path, xml).map_err(|e| format!("cannot write file: {e}"))?;
    Ok(path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use scap_scan::{RuleOutcome, RuleResult};

    fn report() -> ScanReport {
        let o = |id: &str, r: RuleResult| RuleOutcome {
            rule_id: id.into(),
            title: Some(format!("title {id}")),
            severity: Some("high".into()),
            result: r,
            messages: vec!["why".into()],
        };
        ScanReport {
            benchmark_id: "b".into(),
            profile_id: "p".into(),
            started: "2026-01-01T00:00:00".into(),
            finished: "2026-01-01T00:00:05".into(),
            complete: true,
            outcomes: vec![
                o("a", RuleResult::Pass),
                o("b", RuleResult::Fail),
                o("c", RuleResult::Unknown),
                o("d", RuleResult::NotChecked),
            ],
        }
    }

    #[test]
    fn the_dto_carries_counts_score_and_results() {
        let d = scan_dto(&report());
        assert_eq!(
            (
                d.counts.pass,
                d.counts.fail,
                d.counts.unknown,
                d.counts.notchecked
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(d.score, Some(100.0 / 3.0));
        assert_eq!(d.outcomes[1].result, "fail");
        assert_eq!(d.outcomes[0].title.as_deref(), Some("title a"));
        assert!(d.complete);
    }

    #[test]
    fn the_context_dto_orders_test_kinds_by_use() {
        let mut c = scap_scan::ProfileCoverage::default();
        c.kinds.insert("file".into(), (3, true));
        c.kinds.insert("partition".into(), (9, false));
        c.kinds.insert("sysctl".into(), (3, true));
        c.definitions = 4;
        c.supported_definitions = 3;
        let d = context_dto(c);
        let names: Vec<_> = d.kinds.iter().map(|k| k.name.as_str()).collect();
        assert_eq!(names, ["partition", "file", "sysctl"]);
        assert!((d.ratio - 0.75).abs() < 1e-9);
        assert!(!d.host_os.is_empty());
    }

    #[test]
    fn the_directory_source_is_used_for_standalone_content() {
        // A directory source never resolves names that escape its folder.
        let s = ScanSource::Directory(Some(std::env::temp_dir()));
        assert!(s.open().oval_for("../etc/passwd").is_none());
        assert!(matches!(s.share(), ScanSource::Directory(_)));
        assert!(matches!(ScanSource::default(), ScanSource::Directory(None)));
    }
}
