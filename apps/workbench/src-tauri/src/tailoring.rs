// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Tailoring session commands.
//!
//! The editing state lives in Rust. The UI sends validated operations and receives a
//! complete view of the effective state after each change. File access goes through
//! native dialogs driven from Rust; the webview never supplies paths.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use scap_parser::{Benchmark, ScapDocument};
use scap_tailor::{
    Op, Session, TailoredProfile, TailoringFile, resolve, to_xml, utc_now_iso, validate,
};
use serde::{Deserialize, Serialize};
use tauri::State;
use tauri_plugin_dialog::DialogExt;
use xml_hardened::Limits;

use crate::{AppState, Inner, read_bounded};

/// A Tailoring file loaded on top of the benchmark.
pub struct TailoringLoaded {
    file_name: String,
    profiles: Vec<TailoredProfile>,
    /// Profile ids that reference things missing from the benchmark.
    invalid: HashSet<String>,
    notes: Vec<String>,
}

/// One profile of a loaded Tailoring file, as shown in the profile list.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TailoringProfileDto {
    /// Profile id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Base profile.
    pub extends: Option<String>,
    /// Number of explicit selections.
    pub selects: usize,
    /// Number of value assignments.
    pub set_values: usize,
    /// Rules selected under this profile.
    pub selected_rules: Option<usize>,
    /// False if the profile references ids missing from the benchmark.
    pub valid: bool,
}

/// Summary of a loaded Tailoring file for the UI.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TailoringDto {
    /// File name (never the full path).
    pub file_name: String,
    /// Its profiles.
    pub profiles: Vec<TailoringProfileDto>,
    /// Problems found while reading and checking it.
    pub notes: Vec<String>,
}

impl TailoringLoaded {
    /// The profiles of the loaded file.
    pub(crate) fn profiles(&self) -> &[TailoredProfile] {
        &self.profiles
    }

    pub(crate) fn from_parsed(
        name: &str,
        t: &scap_parser::Tailoring,
        diags: &scap_parser::Diagnostics,
    ) -> Self {
        Self {
            file_name: name.to_string(),
            profiles: t.profiles.iter().map(TailoredProfile::from).collect(),
            invalid: HashSet::new(),
            notes: diags
                .items()
                .iter()
                .filter(|d| d.severity != scap_parser::Severity::Info)
                .map(|d| d.message.clone())
                .collect(),
        }
    }

    /// Records which profiles do not match the benchmark.
    pub(crate) fn check_against(&mut self, b: &Benchmark) {
        for p in &self.profiles {
            let problems = validate(b, p);
            for d in problems.items() {
                self.notes.push(format!("{}: {}", p.id, d.message));
            }
            if problems.has_errors() {
                self.invalid.insert(p.id.clone());
            }
        }
    }

    pub(crate) fn dto(&self, b: &Benchmark) -> TailoringDto {
        TailoringDto {
            file_name: self.file_name.clone(),
            profiles: self
                .profiles
                .iter()
                .map(|p| TailoringProfileDto {
                    id: p.id.clone(),
                    title: p.title.clone(),
                    extends: p.extends.clone(),
                    selects: p.selects.len(),
                    set_values: p.set_values.len(),
                    selected_rules: scap_tailor::resolve_with(b, &self.profiles, p)
                        .ok()
                        .map(|e| e.selected_count()),
                    valid: !self.invalid.contains(&p.id),
                })
                .collect(),
            notes: self.notes.clone(),
        }
    }
}

/// Active tailoring session plus bookkeeping for unsaved-change tracking.
pub struct Tailor {
    session: Session,
    saved: TailoredProfile,
    notes: Vec<String>,
}

/// Edit requested by the UI.
#[derive(Debug, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum OpDto {
    /// Force a rule or group on/off.
    SetSelected { idref: String, selected: bool },
    /// Remove a selection override.
    ClearSelection { idref: String },
    /// Assign a value.
    SetValue { idref: String, value: String },
    /// Remove a value assignment.
    ClearValue { idref: String },
    /// Override a severity (`null` removes the override).
    SetSeverity {
        idref: String,
        severity: Option<String>,
    },
    /// Set the title.
    SetTitle { title: Option<String> },
    /// Set the description.
    SetDescription { description: Option<String> },
}

impl From<OpDto> for Op {
    fn from(o: OpDto) -> Self {
        match o {
            OpDto::SetSelected { idref, selected } => Op::SetSelected { idref, selected },
            OpDto::ClearSelection { idref } => Op::ClearSelection { idref },
            OpDto::SetValue { idref, value } => Op::SetValue { idref, value },
            OpDto::ClearValue { idref } => Op::ClearValue { idref },
            OpDto::SetSeverity { idref, severity } => Op::SetSeverity { idref, severity },
            OpDto::SetTitle { title } => Op::SetTitle(title),
            OpDto::SetDescription { description } => Op::SetDescription(description),
        }
    }
}

/// State of one rule under the edited profile.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuleState {
    /// Rule id.
    pub id: String,
    /// Effective selection.
    pub selected: bool,
    /// True if the profile explicitly sets the selection.
    pub overridden: bool,
    /// Effective severity.
    pub severity: Option<String>,
    /// True if the profile overrides the severity.
    pub severity_overridden: bool,
}

/// State of one group.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GroupState {
    /// Group id.
    pub id: String,
    /// Effective selection.
    pub selected: bool,
    /// True if the profile explicitly sets the selection.
    pub overridden: bool,
}

/// State of one value.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ValueState {
    /// Value id.
    pub id: String,
    /// Effective value.
    pub value: Option<String>,
    /// True if the profile assigns the value.
    pub overridden: bool,
}

/// Everything the UI needs to render the current tailoring state.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TailorView {
    /// Edited profile id.
    pub profile_id: String,
    /// Base profile.
    pub extends: Option<String>,
    /// Title.
    pub title: Option<String>,
    /// Description.
    pub description: Option<String>,
    /// History flags.
    pub can_undo: bool,
    /// History flags.
    pub can_redo: bool,
    /// Unsaved changes.
    pub dirty: bool,
    /// Selected rule count.
    pub selected_count: usize,
    /// Total rule count.
    pub total_rules: usize,
    /// Number of explicit overrides in the profile.
    pub overrides: usize,
    /// Warnings found when opening an existing file.
    pub notes: Vec<String>,
    /// Per-rule state.
    pub rules: Vec<RuleState>,
    /// Per-group state.
    pub groups: Vec<GroupState>,
    /// Per-value state.
    pub values: Vec<ValueState>,
}

fn view(t: &Tailor) -> Result<TailorView, String> {
    let profile = t.session.profile();
    let eff = resolve(t.session.benchmark(), profile).map_err(|e| e.to_string())?;
    let selects: HashMap<&str, bool> = profile
        .selects
        .iter()
        .map(|(i, s)| (i.as_str(), *s))
        .collect();
    let sev_over: HashSet<&str> = profile
        .refine_rules
        .iter()
        .filter(|r| r.severity.is_some())
        .map(|r| r.idref.as_str())
        .collect();
    let val_over: HashSet<&str> = profile.set_values.iter().map(|(i, _)| i.as_str()).collect();

    Ok(TailorView {
        profile_id: profile.id.clone(),
        extends: profile.extends.clone(),
        title: profile.title.clone(),
        description: profile.description.clone(),
        can_undo: t.session.can_undo(),
        can_redo: t.session.can_redo(),
        dirty: *profile != t.saved,
        selected_count: eff.selected_count(),
        total_rules: eff.rules.len(),
        overrides: profile.selects.len()
            + profile.set_values.len()
            + profile.refine_values.len()
            + profile.refine_rules.len(),
        notes: t.notes.clone(),
        rules: eff
            .rules
            .iter()
            .map(|r| RuleState {
                id: r.id.clone(),
                selected: r.selected,
                overridden: selects.contains_key(r.id.as_str()),
                severity: r.severity.clone(),
                severity_overridden: sev_over.contains(r.id.as_str()),
            })
            .collect(),
        groups: eff
            .groups
            .iter()
            .map(|g| GroupState {
                id: g.id.clone(),
                selected: g.selected,
                overridden: selects.contains_key(g.id.as_str()),
            })
            .collect(),
        values: eff
            .values
            .iter()
            .map(|(id, v)| ValueState {
                id: id.clone(),
                value: Some(v.clone()),
                overridden: val_over.contains(id.as_str()),
            })
            .collect(),
    })
}

fn lock<'a>(state: &'a State<'_, AppState>) -> Result<std::sync::MutexGuard<'a, Inner>, String> {
    state.inner.lock().map_err(|_| "state poisoned".to_string())
}

fn benchmark_for(inner: &Inner, component_id: &str) -> Result<Arc<Benchmark>, String> {
    inner
        .loaded
        .as_ref()
        .ok_or("no document loaded")?
        .benchmarks
        .iter()
        .find(|(id, _)| id == component_id)
        .map(|(_, b)| Arc::clone(b))
        .ok_or_else(|| format!("component '{component_id}' has no benchmark"))
}

fn tailor_mut(inner: &mut Inner) -> Result<&mut Tailor, String> {
    inner
        .tailor
        .as_mut()
        .ok_or("no tailoring session".to_string())
}

/// Starts a new customized profile on top of `base_profile`.
#[tauri::command]
pub fn tailor_start(
    state: State<'_, AppState>,
    component_id: String,
    base_profile: Option<String>,
    new_id: String,
) -> Result<TailorView, String> {
    let mut inner = lock(&state)?;
    let benchmark = benchmark_for(&inner, &component_id)?;
    let session = Session::new_from_base(benchmark, base_profile.as_deref(), &new_id)
        .map_err(|e| e.to_string())?;
    let tailor = Tailor {
        saved: TailoredProfile::default(),
        session,
        notes: Vec::new(),
    };
    let v = view(&tailor)?;
    inner.tailor = Some(tailor);
    Ok(v)
}

/// Current state, if a session is active.
#[tauri::command]
pub fn tailor_view(state: State<'_, AppState>) -> Result<Option<TailorView>, String> {
    let inner = lock(&state)?;
    inner.tailor.as_ref().map(view).transpose()
}

/// Applies one edit.
#[tauri::command]
pub fn tailor_apply(state: State<'_, AppState>, op: OpDto) -> Result<TailorView, String> {
    let mut inner = lock(&state)?;
    let t = tailor_mut(&mut inner)?;
    t.session.apply(op.into()).map_err(|e| e.to_string())?;
    view(t)
}

/// Undoes the last edit.
#[tauri::command]
pub fn tailor_undo(state: State<'_, AppState>) -> Result<TailorView, String> {
    let mut inner = lock(&state)?;
    let t = tailor_mut(&mut inner)?;
    t.session.undo().map_err(|e| e.to_string())?;
    view(t)
}

/// Redoes the last undone edit.
#[tauri::command]
pub fn tailor_redo(state: State<'_, AppState>) -> Result<TailorView, String> {
    let mut inner = lock(&state)?;
    let t = tailor_mut(&mut inner)?;
    t.session.redo().map_err(|e| e.to_string())?;
    view(t)
}

/// Discards the session.
#[tauri::command]
pub fn tailor_close(state: State<'_, AppState>) -> Result<(), String> {
    lock(&state)?.tailor = None;
    Ok(())
}

fn tailoring_xml(inner: &Inner, t: &Tailor) -> (String, String) {
    let p = t.session.profile();
    let file = TailoringFile {
        id: format!("xccdf_nextscap_tailoring_{}", p.id),
        benchmark_href: inner.loaded.as_ref().map(|l| l.name.clone()),
        version: "1".to_string(),
        version_time: utc_now_iso(),
        profile: p.clone(),
    };
    (to_xml(&file), format!("{}.xml", p.id))
}

/// Saves the tailoring through a native save dialog. Returns the chosen file name,
/// or `None` if the user cancelled.
#[tauri::command]
pub async fn tailor_save(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<String>, String> {
    let (xml, default_name) = {
        let inner = lock(&state)?;
        let t = inner.tailor.as_ref().ok_or("no tailoring session")?;
        tailoring_xml(&inner, t)
    };
    let picked = app
        .dialog()
        .file()
        .add_filter("XCCDF Tailoring", &["xml"])
        .set_file_name(&default_name)
        .blocking_save_file();
    let Some(file) = picked else {
        return Ok(None);
    };
    let path = file.into_path().map_err(|e| e.to_string())?;
    // The native save panel has already asked about overwriting.
    std::fs::write(&path, xml).map_err(|e| format!("cannot write file: {e}"))?;
    let mut inner = lock(&state)?;
    if let Some(t) = inner.tailor.as_mut() {
        t.saved = t.session.profile().clone();
    }
    Ok(path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string))
}

/// Selects which benchmark of a multi-benchmark DataStream tailoring and previews apply to.
/// Any loaded tailoring file and editing session belong to the previous benchmark and are dropped.
#[tauri::command]
pub fn set_active_component(
    state: State<'_, AppState>,
    component_id: String,
) -> Result<(), String> {
    let mut inner = lock(&state)?;
    benchmark_for(&inner, &component_id)?;
    if let Some(l) = inner.loaded.as_mut() {
        l.active = component_id;
        l.tailoring = None;
    }
    inner.tailor = None;
    Ok(())
}

/// Rules selected by a profile (benchmark or tailoring), for the "selected rules only" preview.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PreviewDto {
    /// Ids of the selected rules.
    pub selected_rules: Vec<String>,
    /// Total rules in the benchmark.
    pub total_rules: usize,
}

/// Resolves the effective selection of `profile_id` (looked up in the tailoring file first).
#[tauri::command]
pub fn profile_preview(
    state: State<'_, AppState>,
    component_id: String,
    profile_id: String,
) -> Result<PreviewDto, String> {
    let inner = lock(&state)?;
    let benchmark = benchmark_for(&inner, &component_id)?;
    let extra: Vec<TailoredProfile> = inner
        .loaded
        .as_ref()
        .and_then(|l| l.tailoring.as_ref())
        .map(|t| t.profiles.clone())
        .unwrap_or_default();
    compute_preview(&benchmark, &extra, &profile_id)
}

/// Effective selection of `profile_id`, looked up in `extra` (tailoring profiles) first.
fn compute_preview(
    benchmark: &Benchmark,
    extra: &[TailoredProfile],
    profile_id: &str,
) -> Result<PreviewDto, String> {
    let profile = extra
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
        .ok_or_else(|| format!("unknown profile '{profile_id}'"))?;
    let eff = scap_tailor::resolve_with(benchmark, extra, &profile).map_err(|e| e.to_string())?;
    Ok(PreviewDto {
        total_rules: eff.rules.len(),
        selected_rules: eff
            .rules
            .iter()
            .filter(|r| r.selected)
            .map(|r| r.id.clone())
            .collect(),
    })
}

/// Removes a profile from the loaded tailoring (not from the file on disk). Returns the updated
/// tailoring summary, or `None` when no profiles remain.
#[tauri::command]
pub fn tailoring_delete_profile(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Option<TailoringDto>, String> {
    let mut inner = lock(&state)?;
    let active = inner
        .loaded
        .as_ref()
        .map(|l| l.active.clone())
        .unwrap_or_default();
    let benchmark = benchmark_for(&inner, &active)?;
    let loaded = inner.loaded.as_mut().ok_or("no document loaded")?;
    let tl = loaded.tailoring.as_mut().ok_or("no tailoring loaded")?;
    let before = tl.profiles.len();
    tl.profiles.retain(|p| p.id != profile_id);
    if tl.profiles.len() == before {
        return Err(format!(
            "profile '{profile_id}' is not in the loaded tailoring file"
        ));
    }
    tl.invalid.remove(&profile_id);
    if tl.profiles.is_empty() {
        loaded.tailoring = None;
        return Ok(None);
    }
    let dto = tl.dto(&benchmark);
    Ok(Some(dto))
}

/// Continues editing a profile of the loaded Tailoring file.
#[tauri::command]
pub fn tailor_edit_profile(
    state: State<'_, AppState>,
    component_id: String,
    profile_id: String,
) -> Result<TailorView, String> {
    let mut inner = lock(&state)?;
    let benchmark = benchmark_for(&inner, &component_id)?;
    let profile = inner
        .loaded
        .as_ref()
        .and_then(|l| l.tailoring.as_ref())
        .and_then(|t| t.profiles.iter().find(|p| p.id == profile_id))
        .cloned()
        .ok_or_else(|| format!("profile '{profile_id}' is not in the loaded tailoring file"))?;
    let problems = validate(&benchmark, &profile);
    if problems.has_errors() {
        let msgs: Vec<_> = problems.items().iter().map(|d| d.message.clone()).collect();
        return Err(format!(
            "this profile does not match the loaded benchmark: {}",
            msgs.join("; ")
        ));
    }
    let tailor = Tailor {
        saved: profile.clone(),
        session: Session::from_existing(benchmark, profile),
        notes: problems.items().iter().map(|d| d.message.clone()).collect(),
    };
    let v = view(&tailor)?;
    inner.tailor = Some(tailor);
    Ok(v)
}

/// Opens an existing Tailoring file (native dialog) and continues editing its profile.
#[tauri::command]
pub async fn tailor_open(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    component_id: String,
) -> Result<Option<TailorView>, String> {
    let benchmark = {
        let inner = lock(&state)?;
        benchmark_for(&inner, &component_id)?
    };
    let picked = app
        .dialog()
        .file()
        .add_filter("XCCDF Tailoring", &["xml"])
        .blocking_pick_file();
    let Some(file) = picked else {
        return Ok(None);
    };
    let path = file.into_path().map_err(|e| e.to_string())?;
    let limits = Limits::default();
    let tailor = tauri::async_runtime::spawn_blocking(move || -> Result<Tailor, String> {
        let bytes = read_bounded(&path, &limits)?;
        let parsed = scap_parser::parse_document(&bytes, &limits).map_err(|e| e.to_string())?;
        let ScapDocument::Tailoring(t) = parsed.value else {
            return Err("the file is not an XCCDF Tailoring document".to_string());
        };
        let [profile] = t.profiles.as_slice() else {
            return Err(format!(
                "the file contains {} profiles; editing supports files with exactly one",
                t.profiles.len()
            ));
        };
        let profile = TailoredProfile::from(profile);
        let mut notes: Vec<String> = parsed
            .diagnostics
            .items()
            .iter()
            .filter(|d| d.severity != scap_parser::Severity::Info)
            .map(|d| d.message.clone())
            .collect();
        let problems = validate(&benchmark, &profile);
        if problems.has_errors() {
            let msgs: Vec<_> = problems.items().iter().map(|d| d.message.clone()).collect();
            return Err(format!(
                "the tailoring does not match the loaded benchmark: {}",
                msgs.join("; ")
            ));
        }
        notes.extend(problems.items().iter().map(|d| d.message.clone()));
        Ok(Tailor {
            saved: profile.clone(),
            session: Session::from_existing(benchmark, profile),
            notes,
        })
    })
    .await
    .map_err(|e| e.to_string())??;
    let v = view(&tailor)?;
    lock(&state)?.tailor = Some(tailor);
    Ok(Some(v))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    const MINI: &str = include_str!("../../../../content/samples/mini-datastream.xml");

    fn sample() -> Arc<Benchmark> {
        let (_, benchmarks) =
            crate::dto::build("mini.xml", MINI.as_bytes(), &Limits::default()).unwrap();
        Arc::clone(&benchmarks[0].1)
    }

    fn started() -> Tailor {
        let session = Session::new_from_base(
            sample(),
            Some("xccdf_example_profile_strict"),
            "xccdf_t_profile_mine",
        )
        .unwrap();
        Tailor {
            saved: TailoredProfile::default(),
            session,
            notes: Vec::new(),
        }
    }

    #[test]
    fn view_reflects_inherited_state_and_edits() {
        let mut t = started();
        let v = view(&t).unwrap();
        assert_eq!(v.total_rules, 1);
        assert_eq!(v.selected_count, 1, "selected through the base profile");
        assert_eq!(v.rules[0].severity.as_deref(), Some("high"));
        assert!(!v.rules[0].overridden);
        assert!(v.dirty, "a fresh profile has never been saved");

        t.session
            .apply(
                OpDto::SetSelected {
                    idref: "xccdf_example_rule_ssh_root".into(),
                    selected: false,
                }
                .into(),
            )
            .unwrap();
        let v = view(&t).unwrap();
        assert_eq!(v.selected_count, 0);
        assert!(v.rules[0].overridden && !v.rules[0].selected);
        assert!(v.can_undo && !v.can_redo);
        assert_eq!(v.overrides, 1);
    }

    #[test]
    fn dirty_clears_when_state_matches_saved() {
        let mut t = started();
        t.saved = t.session.profile().clone();
        assert!(!view(&t).unwrap().dirty);
        t.session
            .apply(
                OpDto::SetTitle {
                    title: Some("x".into()),
                }
                .into(),
            )
            .unwrap();
        assert!(view(&t).unwrap().dirty);
        t.session.undo().unwrap();
        assert!(
            !view(&t).unwrap().dirty,
            "undo back to the saved state is clean"
        );
    }

    #[test]
    fn op_dto_deserializes_from_ui_json() {
        let op: OpDto =
            serde_json::from_str(r#"{"kind":"setSelected","idref":"r1","selected":true}"#).unwrap();
        assert!(matches!(op, OpDto::SetSelected { selected: true, .. }));
        let op: OpDto =
            serde_json::from_str(r#"{"kind":"setSeverity","idref":"r1","severity":null}"#).unwrap();
        assert!(matches!(op, OpDto::SetSeverity { severity: None, .. }));
        assert!(serde_json::from_str::<OpDto>(r#"{"kind":"deleteEverything"}"#).is_err());
        assert!(serde_json::from_str::<OpDto>(r#"{"kind":"setSelected","idref":"r1"}"#).is_err());
    }

    #[test]
    fn tailoring_xml_names_benchmark_and_parses_back() {
        let t = started();
        let inner = Inner {
            loaded: Some(crate::Loaded {
                name: "mini.xml".into(),
                bytes: MINI.as_bytes().to_vec(),
                benchmarks: Vec::new(),
                active: String::new(),
                source: crate::scan::ScanSource::default(),
                tailoring: None,
            }),
            tailor: None,
            pending_archive: None,
            last_scan: None,
        };
        let (xml, name) = tailoring_xml(&inner, &t);
        assert_eq!(name, "xccdf_t_profile_mine.xml");
        assert!(xml.contains("<benchmark href=\"mini.xml\"/>"));
        let parsed = scap_parser::parse_document(xml.as_bytes(), &Limits::default()).unwrap();
        assert!(matches!(parsed.value, ScapDocument::Tailoring(_)));
    }

    fn tailoring_file(profile: TailoredProfile) -> String {
        to_xml(&TailoringFile {
            id: "xccdf_t_tailoring_1".into(),
            benchmark_href: Some("mini.xml".into()),
            version: "1".into(),
            version_time: "2026-12-12T00:00:00".into(),
            profile,
        })
    }

    fn loaded_from(xml: &str, b: &Benchmark) -> TailoringLoaded {
        let parsed = scap_parser::parse_document(xml.as_bytes(), &Limits::default()).unwrap();
        let ScapDocument::Tailoring(t) = &parsed.value else {
            panic!("not a tailoring");
        };
        let mut tl = TailoringLoaded::from_parsed("t.xml", t, &parsed.diagnostics);
        tl.check_against(b);
        tl
    }

    #[test]
    fn tailoring_overlay_lists_its_profiles_with_selection_counts() {
        let b = sample();
        let mut p = started().session.profile().clone();
        p.selects
            .push(("xccdf_example_rule_ssh_root".into(), false));
        let tl = loaded_from(&tailoring_file(p), &b);
        let dto = tl.dto(&b);
        assert_eq!(dto.file_name, "t.xml");
        assert_eq!(dto.profiles.len(), 1);
        assert!(dto.profiles[0].valid);
        assert_eq!(
            dto.profiles[0].selected_rules,
            Some(0),
            "rule deselected by the tailoring"
        );
        assert_eq!(
            dto.profiles[0].extends.as_deref(),
            Some("xccdf_example_profile_strict")
        );
        assert!(dto.notes.is_empty());
    }

    #[test]
    fn tailoring_with_unknown_ids_is_flagged_not_hidden() {
        let b = sample();
        let mut p = started().session.profile().clone();
        p.selects.push(("ghost_rule".into(), true));
        let tl = loaded_from(&tailoring_file(p), &b);
        let dto = tl.dto(&b);
        assert!(!dto.profiles[0].valid);
        assert!(dto.notes.iter().any(|n| n.contains("ghost_rule")));
    }

    #[test]
    fn preview_lists_selected_rules_for_benchmark_and_tailoring_profiles() {
        let b = sample();
        let base = compute_preview(&b, &[], "xccdf_example_profile_strict").unwrap();
        assert_eq!(
            base.selected_rules,
            vec!["xccdf_example_rule_ssh_root".to_string()]
        );
        assert_eq!(base.total_rules, 1);

        let mut mine = started().session.profile().clone();
        mine.id = "p_mine".into();
        mine.selects
            .push(("xccdf_example_rule_ssh_root".into(), false));
        let p = compute_preview(&b, std::slice::from_ref(&mine), "p_mine").unwrap();
        assert!(
            p.selected_rules.is_empty(),
            "the tailoring deselects the rule"
        );
        assert!(compute_preview(&b, &[], "nope").is_err());
    }
}
