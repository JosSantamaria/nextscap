// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! NextSCAP Workbench backend.
//!
//! Trust boundary (ADR 0006): the webview can only call the commands below.
//! It never supplies file paths: the native open dialog is driven from Rust.
//! SCAP content is parsed with the hardened parser and stays in Rust memory;
//! the UI requests bounded source fragments by offset.

mod dto;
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
}

/// Mutable application state.
#[derive(Default)]
pub(crate) struct Inner {
    pub(crate) loaded: Option<Loaded>,
    pub(crate) tailor: Option<tailoring::Tailor>,
}

/// File passed on the command line (`nextscap-workbench file.xml`). It comes from the
/// launching process, never from the webview.
struct StartupFile(Option<std::path::PathBuf>);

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

fn load_file(path: &Path) -> Result<(DocDto, Loaded), String> {
    let limits = Limits::default();
    let bytes = read_bounded(path, &limits)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("document.xml");
    let (doc, benchmarks) = dto::build(name, &bytes, &limits)?;
    Ok((
        doc,
        Loaded {
            name: name.to_string(),
            bytes,
            benchmarks,
        },
    ))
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

async fn load_into_state(
    state: &State<'_, AppState>,
    path: std::path::PathBuf,
) -> Result<DocDto, String> {
    let (doc, loaded) = tauri::async_runtime::spawn_blocking(move || load_file(&path))
        .await
        .map_err(|e| e.to_string())??;
    let mut inner = state
        .inner
        .lock()
        .map_err(|_| "state poisoned".to_string())?;
    inner.loaded = Some(loaded);
    // A new document invalidates any tailoring session (it referred to the old benchmark).
    inner.tailor = None;
    Ok(doc)
}

/// Opens the native file dialog, parses the chosen file and keeps it in memory.
/// Returns `None` if the user cancels.
#[tauri::command]
async fn open_document(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<DocDto>, String> {
    let picked = app
        .dialog()
        .file()
        .add_filter("SCAP / XML", &["xml"])
        .blocking_pick_file();
    let Some(file) = picked else {
        return Ok(None);
    };
    let path = file.into_path().map_err(|e| e.to_string())?;
    load_into_state(&state, path).await.map(Some)
}

/// Loads the file given on the command line, if any.
#[tauri::command]
async fn startup_document(
    state: State<'_, AppState>,
    startup: State<'_, StartupFile>,
) -> Result<Option<DocDto>, String> {
    match startup.0.clone() {
        Some(path) => load_into_state(&state, path).await.map(Some),
        None => Ok(None),
    }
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
        .manage(StartupFile(
            std::env::args_os()
                .skip(1)
                .map(std::path::PathBuf::from)
                .find(|p| p.is_file()),
        ))
        .invoke_handler(tauri::generate_handler![
            open_document,
            startup_document,
            get_source_range,
            tailoring::tailor_start,
            tailoring::tailor_view,
            tailoring::tailor_apply,
            tailoring::tailor_undo,
            tailoring::tailor_redo,
            tailoring::tailor_close,
            tailoring::tailor_save,
            tailoring::tailor_open
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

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
        let (doc, loaded) = load_file(&p).unwrap();
        assert_eq!(doc.name, "mini-datastream.xml");
        assert_eq!(doc.size, loaded.bytes.len());
        assert_eq!(loaded.benchmarks.len(), 1);
        assert_eq!(doc.counts.error, 0);
    }

    #[test]
    fn load_file_reports_missing_file() {
        assert!(load_file(Path::new("/nonexistent/x.xml")).is_err());
    }
}
