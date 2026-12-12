// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! NextSCAP Workbench backend.
//!
//! Trust boundary (ADR 0006): the webview can only call the commands below.
//! It never supplies file paths: the native open dialog is driven from Rust.
//! SCAP content is parsed with the hardened parser and stays in Rust memory;
//! the UI requests bounded source fragments by offset.

mod content;
mod dto;
mod scan;
mod tailoring;

use std::io::Read;
use std::path::Path;
use std::sync::Mutex;

use tauri::State;
use tauri_plugin_dialog::DialogExt;
use xml_hardened::Limits;

use dto::DocDto;

/// Largest source fragment returned to the UI in one call.
const MAX_FRAGMENT: usize = 1024 * 1024;

/// The loaded document and its benchmarks.
pub(crate) struct Loaded {
    pub(crate) name: String,
    pub(crate) bytes: Vec<u8>,
    pub(crate) benchmarks: dto::Benchmarks,
    /// Benchmark (component id) that tailoring and previews apply to.
    pub(crate) active: String,
    /// Where OVAL documents for scanning come from.
    pub(crate) source: scan::ScanSource,
    /// Tailoring file loaded on top of the benchmark (its profiles are listed with the
    /// benchmark's own, as SCAP Workbench does).
    pub(crate) tailoring: Option<tailoring::TailoringLoaded>,
}

/// Mutable application state.
#[derive(Default)]
pub(crate) struct Inner {
    pub(crate) loaded: Option<Loaded>,
    pub(crate) tailor: Option<tailoring::Tailor>,
    /// Archive downloaded by the content library, waiting for the user to pick files from it.
    pub(crate) pending_archive: Option<std::path::PathBuf>,
    /// The last finished scan, kept until saved or replaced.
    pub(crate) last_scan: Option<scan::LastScan>,
}

/// Files passed on the command line (`nextscap-workbench content.xml [tailoring.xml]`). They come
/// from the launching process, never from the webview. The first is the content; a Tailoring file
/// given afterwards is applied on top of it.
struct StartupFile(Vec<std::path::PathBuf>);

#[derive(Default)]
pub(crate) struct AppState {
    pub(crate) inner: Mutex<Inner>,
}

pub(crate) fn read_bounded(path: &Path, limits: &Limits) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open file: {e}"))?;
    let cap = u64::try_from(limits.max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut data = Vec::new();
    file.take(cap)
        .read_to_end(&mut data)
        .map_err(|e| format!("cannot read file: {e}"))?;
    Ok(data)
}

/// What a file turned out to be.
enum Opened {
    Document(Box<(DocDto, Loaded)>),
    Tailoring(tailoring::TailoringLoaded),
}

/// Reads and parses `path`. With `as_overlay`, a Tailoring file is returned as such instead of
/// being shown as a standalone document.
fn load_file(path: &Path, as_overlay: bool) -> Result<Opened, String> {
    let limits = Limits::default();
    let bytes = read_bounded(path, &limits)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("document.xml");
    let parsed = scap_parser::parse_document(&bytes, &limits).map_err(|e| e.to_string())?;
    if as_overlay && let scap_parser::ScapDocument::Tailoring(t) = &parsed.value {
        return Ok(Opened::Tailoring(tailoring::TailoringLoaded::from_parsed(
            name,
            t,
            &parsed.diagnostics,
        )));
    }
    let (doc, benchmarks) = dto::build_from(name, &bytes, &parsed)?;
    let source = match &parsed.value {
        scap_parser::ScapDocument::DataStream(c) => {
            scan::ScanSource::DataStream(std::sync::Arc::new(scap_scan::DataStreamSource::new(c)))
        }
        _ => scan::ScanSource::Directory(path.parent().map(std::path::Path::to_path_buf)),
    };
    Ok(Opened::Document(Box::new((
        doc,
        Loaded {
            name: name.to_string(),
            bytes,
            active: benchmarks
                .first()
                .map(|(id, _)| id.clone())
                .unwrap_or_default(),
            benchmarks,
            source,
            tailoring: None,
        },
    ))))
}

/// A bounded piece of the loaded source.
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Fragment {
    /// Text of the fragment.
    pub text: String,
    /// True if the requested range was longer than the display limit and was cut.
    pub truncated: bool,
    /// Size in bytes of the full requested range.
    pub total_bytes: usize,
    /// 1-based line number at which the fragment starts.
    pub start_line: usize,
}

/// Returns `bytes[start..end]` as text, validating bounds. Ranges longer than
/// [`MAX_FRAGMENT`] are cut at a character boundary and flagged as truncated.
fn fragment(bytes: &[u8], start: usize, end: usize) -> Result<Fragment, String> {
    if start > end || end > bytes.len() {
        return Err("range out of bounds".to_string());
    }
    let total_bytes = end - start;
    let mut cut_end = end.min(start + MAX_FRAGMENT);
    let truncated = cut_end < end;
    // A start in the middle of a character is invalid; an end that cuts one is trimmed.
    let text = loop {
        match std::str::from_utf8(&bytes[start..cut_end]) {
            Ok(t) => break t.to_string(),
            // The cut landed inside a multi-byte character: trim back to the last whole one.
            Err(e) if truncated && e.error_len().is_none() => cut_end = start + e.valid_up_to(),
            Err(_) => return Err("range does not fall on character boundaries".to_string()),
        }
    };
    let start_line = bytes[..start].iter().filter(|&&b| b == b'\n').count() + 1;
    Ok(Fragment {
        text,
        truncated,
        total_bytes,
        start_line,
    })
}

/// Result of opening a file.
#[derive(serde::Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub(crate) enum OpenOutcome {
    /// A document replaced the current one.
    Document { doc: Box<DocDto> },
    /// A Tailoring file was added on top of the current benchmark.
    Tailoring { info: tailoring::TailoringDto },
}

/// Loads `path`. A Tailoring file is applied on top of the loaded benchmark (keeping every
/// benchmark profile available) when there is one; otherwise it is shown as a document.
/// With `tailoring_only`, anything that is not a Tailoring file is rejected.
pub(crate) async fn load_into_state(
    state: &State<'_, AppState>,
    path: std::path::PathBuf,
    tailoring_only: bool,
) -> Result<OpenOutcome, String> {
    let has_benchmark = {
        let inner = state
            .inner
            .lock()
            .map_err(|_| "state poisoned".to_string())?;
        inner
            .loaded
            .as_ref()
            .is_some_and(|l| !l.benchmarks.is_empty())
    };
    if tailoring_only && !has_benchmark {
        return Err("open a benchmark or DataStream first, then load a tailoring file".to_string());
    }
    let opened = tauri::async_runtime::spawn_blocking(move || {
        load_file(&path, has_benchmark || tailoring_only)
    })
    .await
    .map_err(|e| e.to_string())??;
    let mut inner = state
        .inner
        .lock()
        .map_err(|_| "state poisoned".to_string())?;
    match opened {
        Opened::Document(b) => {
            if tailoring_only {
                return Err("that file is not an XCCDF Tailoring document".to_string());
            }
            let (doc, loaded) = *b;
            inner.loaded = Some(loaded);
            // A new document invalidates any tailoring session (it referred to the old benchmark).
            inner.tailor = None;
            Ok(OpenOutcome::Document { doc: Box::new(doc) })
        }
        Opened::Tailoring(mut t) => {
            let benchmark = inner
                .loaded
                .as_ref()
                .and_then(|l| l.benchmarks.iter().find(|(id, _)| *id == l.active))
                .map(|(_, b)| std::sync::Arc::clone(b))
                .ok_or("no benchmark loaded")?;
            t.check_against(&benchmark);
            let info = t.dto(&benchmark);
            if let Some(l) = inner.loaded.as_mut() {
                l.tailoring = Some(t);
            }
            // Loading a tailoring file replaces the previous customization, as in SCAP Workbench.
            inner.tailor = None;
            Ok(OpenOutcome::Tailoring { info })
        }
    }
}

fn pick_xml(app: &tauri::AppHandle, label: &str) -> Result<Option<std::path::PathBuf>, String> {
    app.dialog()
        .file()
        .add_filter(label, &["xml"])
        .blocking_pick_file()
        .map(|f| f.into_path().map_err(|e| e.to_string()))
        .transpose()
}

/// Opens the native file dialog and loads the chosen file. A Tailoring file is added on top
/// of the current benchmark instead of replacing it. Returns `None` if the user cancels.
#[tauri::command]
async fn open_document(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<OpenOutcome>, String> {
    let Some(path) = pick_xml(&app, "SCAP / XML")? else {
        return Ok(None);
    };
    load_into_state(&state, path, false).await.map(Some)
}

/// Native dialog restricted to Tailoring files, applied on top of the current benchmark.
#[tauri::command]
async fn load_tailoring(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<OpenOutcome>, String> {
    let Some(path) = pick_xml(&app, "XCCDF Tailoring")? else {
        return Ok(None);
    };
    load_into_state(&state, path, true).await.map(Some)
}

/// Loads the files given on the command line, in order.
#[tauri::command]
async fn startup_document(
    state: State<'_, AppState>,
    startup: State<'_, StartupFile>,
) -> Result<Vec<OpenOutcome>, String> {
    let mut out = Vec::new();
    for path in startup.0.clone() {
        out.push(load_into_state(&state, path, false).await?);
    }
    Ok(out)
}

/// Returns a bounded fragment of the currently loaded document.
#[tauri::command]
fn get_source_range(
    state: State<'_, AppState>,
    start: usize,
    end: usize,
) -> Result<Fragment, String> {
    let guard = state
        .inner
        .lock()
        .map_err(|_| "state poisoned".to_string())?;
    let loaded = guard.loaded.as_ref().ok_or("no document loaded")?;
    fragment(&loaded.bytes, start, end)
}

/// Starts the application.
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .manage(scan::CancelFlag::default())
        .manage(StartupFile(
            std::env::args_os()
                .skip(1)
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_file())
                .collect(),
        ))
        .invoke_handler(tauri::generate_handler![
            open_document,
            startup_document,
            load_tailoring,
            get_source_range,
            tailoring::tailor_start,
            tailoring::tailor_view,
            tailoring::tailor_apply,
            tailoring::tailor_undo,
            tailoring::tailor_redo,
            tailoring::tailor_close,
            tailoring::tailor_save,
            tailoring::tailor_open,
            tailoring::tailor_edit_profile,
            tailoring::set_active_component,
            tailoring::profile_preview,
            tailoring::tailoring_delete_profile,
            content::content_info,
            content::content_set_downloads,
            content::content_choose_folder,
            content::content_reset_folder,
            content::content_open_folder,
            content::content_open_page,
            content::content_open_file,
            content::content_fetch,
            content::content_extract,
            content::content_discard,
            scan::scan_context,
            scan::scan_start,
            scan::scan_cancel,
            scan::scan_save_results
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    #[test]
    fn fragment_validates_bounds_and_utf8() {
        let data = "héllo\n<a/>".as_bytes();
        let f = fragment(data, 7, 11).unwrap();
        assert_eq!(
            (f.text.as_str(), f.truncated, f.start_line),
            ("<a/>", false, 2)
        );
        assert!(fragment(data, 5, 3).is_err());
        assert!(fragment(data, 0, data.len() + 1).is_err());
        // Starts in the middle of the two-byte 'é' (bytes 1..3).
        assert!(fragment(data, 2, 4).is_err());
    }

    #[test]
    fn fragment_truncates_large_ranges_on_a_char_boundary() {
        let big = vec![b'a'; MAX_FRAGMENT + 10];
        let f = fragment(&big, 0, big.len()).unwrap();
        assert!(f.truncated);
        assert_eq!(f.text.len(), MAX_FRAGMENT);
        assert_eq!(f.total_bytes, MAX_FRAGMENT + 10);

        // 'é' straddles the cut: the fragment must end before it, not error out.
        let mut data = vec![b'a'; MAX_FRAGMENT - 1];
        data.extend("é".as_bytes());
        data.extend(vec![b'b'; 5]);
        let f = fragment(&data, 0, data.len()).unwrap();
        assert!(f.truncated);
        assert_eq!(f.text.len(), MAX_FRAGMENT - 1);
    }

    #[test]
    fn load_file_reads_sample_and_hides_path() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../content/samples/mini-datastream.xml");
        let Opened::Document(b) = load_file(&p, false).unwrap() else {
            panic!("expected a document");
        };
        let (doc, loaded) = *b;
        assert_eq!(doc.name, "mini-datastream.xml");
        assert_eq!(doc.size, loaded.bytes.len());
        assert_eq!(loaded.benchmarks.len(), 1);
        assert_eq!(doc.counts.error, 0);
    }

    #[test]
    fn load_file_reports_missing_file() {
        assert!(load_file(Path::new("/nonexistent/x.xml"), false).is_err());
    }
}
