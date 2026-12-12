// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Content library: where SCAP content lives and how to get it.
//!
//! - References to places that publish SCAP content (the index is built into the app).
//! - A content folder chosen by the user. Default: the per-user app data directory, or a
//!   `content` folder next to the executable when a `portable` marker file sits beside it.
//! - Optional downloads, off until the user turns them on. Downloads run in Rust only: HTTPS,
//!   allowlisted hosts (also on every redirect), size caps, checksum verified when published.
//!   Nothing is opened or executed automatically.
//!
//! The webview never supplies paths or URLs: it names an index entry or a file name.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use tauri::{Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;

use crate::{AppState, Inner};

/// Largest archive we will download.
const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;
/// Largest single file we will extract.
const MAX_ENTRY: u64 = 256 * 1024 * 1024;
/// Largest small metadata response (release JSON, checksum files).
const MAX_META: u64 = 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

// ── index ───────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GithubRelease {
    repo: String,
    asset_prefix: String,
    asset_suffix: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Source {
    id: String,
    name: String,
    vendor: String,
    page_url: String,
    description: String,
    #[serde(default)]
    license_note: Option<String>,
    #[serde(default)]
    github_release: Option<GithubRelease>,
}

fn index() -> Vec<Source> {
    // The index is part of the build; a malformed one is a build-time bug caught by a test.
    serde_json::from_str(include_str!("../content_index.json")).unwrap_or_default()
}

fn source(id: &str) -> Result<Source, String> {
    index()
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| format!("unknown content source '{id}'"))
}

// ── settings ────────────────────────────────────────────────────────────────

#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Settings {
    #[serde(default)]
    content_dir: Option<PathBuf>,
    #[serde(default)]
    downloads_enabled: bool,
}

fn settings_file(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    Ok(app
        .path()
        .app_config_dir()
        .map_err(|e| e.to_string())?
        .join("settings.json"))
}

fn load_settings(app: &tauri::AppHandle) -> Settings {
    settings_file(app)
        .ok()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_settings(app: &tauri::AppHandle, s: &Settings) -> Result<(), String> {
    let path = settings_file(app)?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("cannot create settings folder: {e}"))?;
    }
    let text = serde_json::to_string_pretty(s).map_err(|e| e.to_string())?;
    fs::write(path, text).map_err(|e| format!("cannot save settings: {e}"))
}

/// Portable mode: a file named `portable` next to the executable keeps content beside the app.
fn portable_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    dir.join("portable").is_file().then(|| dir.join("content"))
}

fn default_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    if let Some(p) = portable_dir() {
        return Ok(p);
    }
    Ok(app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("content"))
}

fn content_dir(app: &tauri::AppHandle, s: &Settings) -> Result<PathBuf, String> {
    match &s.content_dir {
        Some(p) => Ok(p.clone()),
        None => default_dir(app),
    }
}

// ── pure helpers (unit tested) ──────────────────────────────────────────────

/// Host of an `https://` URL, or `None` for anything else (other schemes, user info, odd ports).
fn https_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if port.is_some_and(|p| p != "443") || host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Hosts we are willing to talk to: GitHub (API, release pages and the asset CDN).
fn host_allowed(url: &str) -> bool {
    https_host(url).is_some_and(|h| {
        h == "api.github.com" || h == "github.com" || h.ends_with(".githubusercontent.com")
    })
}

/// Extracts a SHA-512 from a `sha512sum`-style file (`<hex>  name`) or a bare hex string.
fn parse_sha512(text: &str, file_name: &str) -> Option<String> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next().map(|n| n.trim_start_matches('*'));
        let valid = hash.len() == 128 && hash.chars().all(|c| c.is_ascii_hexdigit());
        if valid && name.is_none_or(|n| n == file_name) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// A safe destination file name for an archive entry: its last path component, plain
/// characters only, `.xml` extension. Anything else is refused.
fn safe_name(entry: &str) -> Option<String> {
    let name = entry.rsplit(['/', '\\']).next()?;
    let ok = !name.is_empty()
        && !name.starts_with('.')
        && name.len() <= 200
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && name.to_ascii_lowercase().ends_with(".xml");
    ok.then(|| name.to_string())
}

/// A file name that may be opened from the content folder (no separators, `.xml`).
fn is_plain_xml_name(name: &str) -> bool {
    safe_name(name).as_deref() == Some(name) && !name.contains('/') && !name.contains('\\')
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveEntry {
    /// Entry path inside the archive.
    pub name: String,
    /// Uncompressed size.
    pub size: u64,
}

fn list_entries(zip_path: &Path) -> Result<Vec<ArchiveEntry>, String> {
    let file = File::open(zip_path).map_err(|e| format!("cannot open archive: {e}"))?;
    let mut zip =
        zip::ZipArchive::new(file).map_err(|e| format!("not a valid zip archive: {e}"))?;
    let mut out = Vec::new();
    for i in 0..zip.len() {
        let Ok(entry) = zip.by_index(i) else { continue };
        if entry.is_dir() || entry.size() > MAX_ENTRY {
            continue;
        }
        let Ok(name) = entry.name().map(|n| n.to_string()) else {
            continue;
        };
        if safe_name(&name).is_some() {
            out.push(ArchiveEntry {
                name,
                size: entry.size(),
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Extracts `wanted` entries into `dest`, flattened to safe file names. Refuses to overwrite
/// existing files; checks everything before writing anything.
fn extract(zip_path: &Path, dest: &Path, wanted: &[String]) -> Result<Vec<String>, String> {
    let available = list_entries(zip_path)?;
    let mut plan = Vec::new();
    for w in wanted {
        if !available.iter().any(|e| e.name == *w) {
            return Err(format!("'{w}' is not in the archive"));
        }
        let name = safe_name(w).ok_or_else(|| format!("'{w}' has an unsafe file name"))?;
        if dest.join(&name).exists() {
            return Err(format!("{name} already exists in the content folder"));
        }
        if plan.iter().any(|(_, n): &(String, String)| *n == name) {
            return Err(format!(
                "two selected entries would both be saved as {name}"
            ));
        }
        plan.push((w.clone(), name));
    }
    fs::create_dir_all(dest).map_err(|e| format!("cannot create the content folder: {e}"))?;
    let file = File::open(zip_path).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
    let mut written = Vec::new();
    for (entry_name, name) in plan {
        let entry = zip.by_name(&entry_name).map_err(|e| e.to_string())?;
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest.join(&name))
            .map_err(|e| format!("cannot write {name}: {e}"))?;
        let copied = std::io::copy(&mut entry.take(MAX_ENTRY + 1), &mut out)
            .map_err(|e| format!("cannot extract {name}: {e}"))?;
        if copied > MAX_ENTRY {
            drop(out);
            let _ = fs::remove_file(dest.join(&name));
            return Err(format!(
                "{name} is larger than the allowed {MAX_ENTRY} bytes"
            ));
        }
        written.push(name);
    }
    Ok(written)
}

// ── network ─────────────────────────────────────────────────────────────────

/// Streams `url` into `sink` and returns the SHA-512 of what was written. Redirects are followed
/// by hand so every hop is checked against `allow`.
fn fetch(
    url: &str,
    max_bytes: u64,
    allow: &dyn Fn(&str) -> bool,
    sink: &mut dyn Write,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<String, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(900)))
        .user_agent("NextSCAP-Workbench")
        .build()
        .into();
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        if !allow(&current) {
            return Err("the download address is not on the allowed list".to_string());
        }
        let mut resp = agent
            .get(&current)
            .call()
            .map_err(|e| format!("network error: {e}"))?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            current = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or("redirect without a location")?
                .to_string();
            continue;
        }
        if status != 200 {
            return Err(format!("the server answered HTTP {status}"));
        }
        let total = resp.body().content_length();
        if total.is_some_and(|t| t > max_bytes) {
            return Err(format!(
                "the file is larger than the allowed {max_bytes} bytes"
            ));
        }
        let mut reader = resp.body_mut().with_config().limit(max_bytes + 1).reader();
        let mut hasher = Sha512::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut done = 0u64;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("download interrupted: {e}"))?;
            if n == 0 {
                break;
            }
            done += n as u64;
            if done > max_bytes {
                return Err(format!(
                    "the file is larger than the allowed {max_bytes} bytes"
                ));
            }
            hasher.update(&buf[..n]);
            sink.write_all(&buf[..n])
                .map_err(|e| format!("cannot write the file: {e}"))?;
            progress(done, total);
        }
        if total.is_some_and(|t| t != done) {
            return Err("the download ended early".to_string());
        }
        return Ok(hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect());
    }
    Err("too many redirects".to_string())
}

fn fetch_text(url: &str) -> Result<String, String> {
    let mut buf = Vec::new();
    fetch(url, MAX_META, &host_allowed, &mut buf, &mut |_, _| {})?;
    String::from_utf8(buf).map_err(|_| "the response is not text".to_string())
}

struct ReleaseAsset {
    name: String,
    url: String,
    size: u64,
    sha_url: Option<String>,
    tag: String,
}

fn latest_release(spec: &GithubRelease) -> Result<ReleaseAsset, String> {
    let api = format!("https://api.github.com/repos/{}/releases/latest", spec.repo);
    let json: serde_json::Value =
        serde_json::from_str(&fetch_text(&api)?).map_err(|e| format!("bad release data: {e}"))?;
    let tag = json["tag_name"].as_str().unwrap_or("").to_string();
    let assets = json["assets"]
        .as_array()
        .ok_or("the release has no assets")?;
    let find = |pred: &dyn Fn(&str) -> bool| {
        assets.iter().find_map(|a| {
            let name = a["name"].as_str()?;
            pred(name).then(|| {
                (
                    name.to_string(),
                    a["browser_download_url"].as_str().unwrap_or("").to_string(),
                    a["size"].as_u64().unwrap_or(0),
                )
            })
        })
    };
    let (name, url, size) =
        find(&|n| n.starts_with(&spec.asset_prefix) && n.ends_with(&spec.asset_suffix))
            .ok_or("no matching asset in the latest release")?;
    let sha_name = format!("{name}.sha512");
    let sha_url = find(&|n| n == sha_name).map(|(_, u, _)| u);
    Ok(ReleaseAsset {
        name,
        url,
        size,
        sha_url,
        tag,
    })
}

// ── commands ────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceDto {
    id: String,
    name: String,
    vendor: String,
    page_url: String,
    description: String,
    license_note: Option<String>,
    can_download: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentFileDto {
    name: String,
    size: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentInfo {
    dir: String,
    is_default: bool,
    portable: bool,
    downloads_enabled: bool,
    files: Vec<ContentFileDto>,
    sources: Vec<SourceDto>,
}

fn build_info(app: &tauri::AppHandle) -> Result<ContentInfo, String> {
    let settings = load_settings(app);
    let dir = content_dir(app, &settings)?;
    let mut files = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if is_plain_xml_name(&name)
                && let Ok(meta) = e.metadata()
                && meta.is_file()
            {
                files.push(ContentFileDto {
                    name,
                    size: meta.len(),
                });
            }
        }
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ContentInfo {
        dir: dir.display().to_string(),
        is_default: settings.content_dir.is_none(),
        portable: portable_dir().is_some(),
        downloads_enabled: settings.downloads_enabled,
        files,
        sources: index()
            .into_iter()
            .map(|s| SourceDto {
                can_download: s.github_release.is_some(),
                id: s.id,
                name: s.name,
                vendor: s.vendor,
                page_url: s.page_url,
                description: s.description,
                license_note: s.license_note,
            })
            .collect(),
    })
}

/// Content folder, files in it and the reference list.
#[tauri::command]
pub fn content_info(app: tauri::AppHandle) -> Result<ContentInfo, String> {
    build_info(&app)
}

/// Turns downloads on or off (off by default).
#[tauri::command]
pub fn content_set_downloads(app: tauri::AppHandle, enabled: bool) -> Result<ContentInfo, String> {
    let mut s = load_settings(&app);
    s.downloads_enabled = enabled;
    save_settings(&app, &s)?;
    build_info(&app)
}

/// Lets the user pick the content folder (native dialog).
#[tauri::command]
pub async fn content_choose_folder(app: tauri::AppHandle) -> Result<Option<ContentInfo>, String> {
    let Some(picked) = app.dialog().file().blocking_pick_folder() else {
        return Ok(None);
    };
    let path = picked.into_path().map_err(|e| e.to_string())?;
    let mut s = load_settings(&app);
    s.content_dir = Some(path);
    save_settings(&app, &s)?;
    build_info(&app).map(Some)
}

/// Goes back to the default content folder.
#[tauri::command]
pub fn content_reset_folder(app: tauri::AppHandle) -> Result<ContentInfo, String> {
    let mut s = load_settings(&app);
    s.content_dir = None;
    save_settings(&app, &s)?;
    build_info(&app)
}

fn launch(target: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let program = "open";
    #[cfg(target_os = "windows")]
    let program = "explorer";
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let program = "xdg-open";
    std::process::Command::new(program)
        .arg(target)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("cannot open it: {e}"))
}

/// Shows the content folder in the system file manager (creating it if needed).
#[tauri::command]
pub fn content_open_folder(app: tauri::AppHandle) -> Result<(), String> {
    let dir = content_dir(&app, &load_settings(&app))?;
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create the content folder: {e}"))?;
    launch(&dir.display().to_string())
}

/// Opens the web page of an index entry in the default browser. The URL comes from the
/// built-in index, never from the UI.
#[tauri::command]
pub fn content_open_page(source_id: String) -> Result<(), String> {
    let s = source(&source_id)?;
    if https_host(&s.page_url).is_none() {
        return Err("this reference has no valid https address".to_string());
    }
    launch(&s.page_url)
}

/// Loads a file of the content folder as if it had been opened with the file dialog.
#[tauri::command]
pub async fn content_open_file(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    name: String,
) -> Result<crate::OpenOutcome, String> {
    if !is_plain_xml_name(&name) {
        return Err("invalid file name".to_string());
    }
    let dir = content_dir(&app, &load_settings(&app))?;
    let path = dir.join(&name);
    if !path.is_file() {
        return Err(format!("{name} is not in the content folder"));
    }
    crate::load_into_state(&state, path, false).await
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveDto {
    /// Release asset name.
    pub name: String,
    /// Release tag.
    pub version: String,
    /// SHA-512 check result: `verified`, or `not published`.
    pub checksum: String,
    /// XML files that can be kept.
    pub entries: Vec<ArchiveEntry>,
}

fn pending_zip(dir: &Path) -> PathBuf {
    dir.join(".download").join("pending.zip")
}

/// Downloads the latest release archive of an index entry (only when downloads are enabled),
/// verifies its checksum when one is published, and lists the XML files inside.
#[tauri::command]
pub async fn content_fetch(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    source_id: String,
) -> Result<ArchiveDto, String> {
    let settings = load_settings(&app);
    if !settings.downloads_enabled {
        return Err(
            "downloads are turned off; enable them in the content library first".to_string(),
        );
    }
    let spec = source(&source_id)?
        .github_release
        .ok_or("this source has no direct download; use its web page")?;
    let dir = content_dir(&app, &settings)?;
    let emit_app = app.clone();

    let (dto, zip_path) = tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
        let asset = latest_release(&spec)?;
        if asset.size > MAX_ARCHIVE {
            return Err(format!(
                "the archive is {} bytes, over the allowed {MAX_ARCHIVE}",
                asset.size
            ));
        }
        let expected = match &asset.sha_url {
            Some(u) => parse_sha512(&fetch_text(u)?, &asset.name),
            None => None,
        };
        let zip_path = pending_zip(&dir);
        fs::create_dir_all(zip_path.parent().ok_or("bad folder")?)
            .map_err(|e| format!("cannot create the download folder: {e}"))?;
        let mut file =
            File::create(&zip_path).map_err(|e| format!("cannot create the file: {e}"))?;
        let mut last = 0u64;
        let actual = fetch(
            &asset.url,
            MAX_ARCHIVE,
            &host_allowed,
            &mut file,
            &mut |done, total| {
                // At most ~100 progress events per download.
                if done - last >= MAX_ARCHIVE / 100 || Some(done) == total {
                    last = done;
                    let _ = emit_app.emit("content-progress", (done, total));
                }
            },
        );
        drop(file);
        let actual = match actual {
            Ok(h) => h,
            Err(e) => {
                let _ = fs::remove_file(&zip_path);
                return Err(e);
            }
        };
        if let Some(exp) = &expected
            && *exp != actual
        {
            let _ = fs::remove_file(&zip_path);
            return Err(
                "the checksum of the download does not match the published one; it was discarded"
                    .to_string(),
            );
        }
        let entries = match list_entries(&zip_path) {
            Ok(e) => e,
            Err(e) => {
                let _ = fs::remove_file(&zip_path);
                return Err(e);
            }
        };
        let checksum = if expected.is_some() {
            "verified (SHA-512)".to_string()
        } else {
            "not published".to_string()
        };
        Ok((
            ArchiveDto {
                name: asset.name,
                version: asset.tag,
                checksum,
                entries,
            },
            zip_path,
        ))
    })
    .await
    .map_err(|e| e.to_string())??;

    let mut inner = state
        .inner
        .lock()
        .map_err(|_| "state poisoned".to_string())?;
    inner.pending_archive = Some(zip_path);
    Ok(dto)
}

/// Keeps the chosen files of the downloaded archive in the content folder, then deletes the archive.
#[tauri::command]
pub fn content_extract(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    entries: Vec<String>,
) -> Result<ContentInfo, String> {
    let dir = content_dir(&app, &load_settings(&app))?;
    let mut inner = state
        .inner
        .lock()
        .map_err(|_| "state poisoned".to_string())?;
    let zip_path = inner
        .pending_archive
        .clone()
        .ok_or("there is no downloaded archive")?;
    extract(&zip_path, &dir, &entries)?;
    discard(&mut inner);
    build_info(&app)
}

fn discard(inner: &mut Inner) {
    if let Some(p) = inner.pending_archive.take() {
        let _ = fs::remove_file(p);
    }
}

/// Throws away a downloaded archive without keeping anything.
#[tauri::command]
pub fn content_discard(state: State<'_, AppState>) -> Result<(), String> {
    let mut inner = state
        .inner
        .lock()
        .map_err(|_| "state poisoned".to_string())?;
    discard(&mut inner);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    #[test]
    fn the_built_in_index_is_valid() {
        let idx: Vec<Source> = serde_json::from_str(include_str!("../content_index.json")).unwrap();
        assert!(idx.len() >= 4);
        let mut ids: Vec<_> = idx.iter().map(|s| s.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), idx.len(), "ids are unique");
        assert!(idx.iter().all(|s| https_host(&s.page_url).is_some()));
        // CIS is a reference only.
        assert!(
            idx.iter()
                .find(|s| s.id == "cis")
                .unwrap()
                .github_release
                .is_none()
        );
        assert!(idx.iter().any(|s| s.github_release.is_some()));
    }

    #[test]
    fn only_https_github_hosts_are_allowed() {
        for ok in [
            "https://api.github.com/repos/x/y/releases/latest",
            "https://github.com/a/b/releases/download/v1/x.zip",
            "https://release-assets.githubusercontent.com/abc?x=1",
            "https://objects.githubusercontent.com/z",
        ] {
            assert!(host_allowed(ok), "{ok}");
        }
        for bad in [
            "http://github.com/x",
            "https://github.com.evil.example/x",
            "https://evilgithub.com/x",
            "https://user@github.com/x",
            "https://github.com:8443/x",
            "https://githubusercontent.com.evil.example/x",
            "ftp://github.com/x",
            "file:///etc/passwd",
            "https:///x",
        ] {
            assert!(!host_allowed(bad), "{bad}");
        }
    }

    #[test]
    fn sha512_files_are_parsed() {
        let h = "a".repeat(128);
        assert_eq!(
            parse_sha512(&format!("{h}  file.zip\n"), "file.zip"),
            Some(h.clone())
        );
        assert_eq!(
            parse_sha512(&format!("{h} *file.zip"), "file.zip"),
            Some(h.clone())
        );
        assert_eq!(parse_sha512(&h, "file.zip"), Some(h.clone()));
        assert_eq!(parse_sha512(&format!("{h}  other.zip"), "file.zip"), None);
        assert_eq!(parse_sha512("not a hash  file.zip", "file.zip"), None);
        assert_eq!(parse_sha512(&"g".repeat(128), "x"), None);
    }

    #[test]
    fn entry_names_are_sanitized() {
        assert_eq!(
            safe_name("pkg/ssg-rhel9-ds.xml").as_deref(),
            Some("ssg-rhel9-ds.xml")
        );
        assert_eq!(safe_name("a\\b\\x.XML").as_deref(), Some("x.XML"));
        for bad in [
            "../../etc/passwd",
            "x.sh",
            ".hidden.xml",
            "",
            "dir/",
            "a b.xml",
            "é.xml",
            "x.xml.exe",
        ] {
            assert_eq!(safe_name(bad), None, "{bad}");
        }
        assert!(is_plain_xml_name("ok-1.2_x.xml"));
        assert!(!is_plain_xml_name("sub/ok.xml"));
        assert!(!is_plain_xml_name("../ok.xml"));
    }

    fn make_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let mut w = zip::ZipWriter::new(File::create(path).unwrap());
        let opts = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
    }

    fn tmp(name: &str) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("nextscap-content-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn archive_listing_and_extraction() {
        let dir = tmp("zip");
        let z = dir.join("a.zip");
        make_zip(
            &z,
            &[
                ("pkg/ssg-a-ds.xml", b"<a/>"),
                ("pkg/readme.txt", b"hi"),
                ("pkg/ssg-b-ds.xml", b"<b/>"),
                ("../evil.xml", b"<x/>"),
            ],
        );
        let names: Vec<_> = list_entries(&z)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(
            names,
            vec!["../evil.xml", "pkg/ssg-a-ds.xml", "pkg/ssg-b-ds.xml"]
        );

        let dest = dir.join("content");
        let got = extract(&z, &dest, &["pkg/ssg-a-ds.xml".to_string()]).unwrap();
        assert_eq!(got, vec!["ssg-a-ds.xml"]);
        assert_eq!(fs::read(dest.join("ssg-a-ds.xml")).unwrap(), b"<a/>");

        // refuses to overwrite and to extract what is not in the archive
        assert!(
            extract(&z, &dest, &["pkg/ssg-a-ds.xml".to_string()])
                .unwrap_err()
                .contains("already exists")
        );
        assert!(extract(&z, &dest, &["pkg/nope.xml".to_string()]).is_err());
        assert!(extract(&z, &dest, &["pkg/readme.txt".to_string()]).is_err());
        // a traversal name is flattened into the folder, never written outside it
        extract(&z, &dest, &["../evil.xml".to_string()]).unwrap();
        assert!(dest.join("evil.xml").exists());
        assert!(!dir.join("evil.xml").exists());
        // nothing is written when any requested entry is invalid
        let before = fs::read_dir(&dest).unwrap().count();
        assert!(
            extract(
                &z,
                &dest,
                &["pkg/ssg-b-ds.xml".to_string(), "pkg/nope.xml".to_string()]
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(&dest).unwrap().count(), before);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_archives_are_rejected() {
        let dir = tmp("bad");
        let z = dir.join("x.zip");
        fs::write(&z, b"this is not a zip").unwrap();
        assert!(list_entries(&z).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    /// Serves canned HTTP responses on a local port, one per connection.
    fn serve(responses: Vec<String>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for resp in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok() && line != "\r\n" && !line.is_empty() {
                    line.clear();
                }
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn loopback(url: &str) -> bool {
        url.starts_with("http://127.0.0.1:")
    }

    fn run(url: &str, max: u64) -> Result<(String, Vec<u8>), String> {
        let mut sink = Vec::new();
        fetch(url, max, &loopback, &mut sink, &mut |_, _| {}).map(|h| (h, sink))
    }

    #[test]
    fn fetch_returns_the_body_and_its_sha512() {
        let base = serve(vec![ok("hello")]);
        let (hash, body) = run(&format!("{base}/a"), 1000).unwrap();
        assert_eq!(body, b"hello");
        let expected: String = Sha512::digest(b"hello")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hash, expected);
    }

    #[test]
    fn fetch_enforces_size_status_and_redirect_rules() {
        let base = serve(vec![ok("0123456789")]);
        assert!(
            run(&format!("{base}/big"), 5)
                .unwrap_err()
                .contains("larger")
        );

        let base = serve(vec![
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        ]);
        assert!(run(&format!("{base}/x"), 100).unwrap_err().contains("404"));

        // a redirect to a host that is not allowed is refused before it is requested
        let base = serve(vec![
            "HTTP/1.1 302 Found\r\nLocation: https://evil.example/payload\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        ]);
        assert!(
            run(&format!("{base}/r"), 100)
                .unwrap_err()
                .contains("allowed list")
        );

        // an allowed redirect is followed
        let target = serve(vec![ok("final")]);
        let base = serve(vec![format!(
            "HTTP/1.1 302 Found\r\nLocation: {target}/f\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )]);
        assert_eq!(run(&format!("{base}/r"), 100).unwrap().1, b"final");

        // the real allowlist rejects loopback
        let mut sink = Vec::new();
        assert!(
            fetch(
                "http://127.0.0.1:1/x",
                10,
                &host_allowed,
                &mut sink,
                &mut |_, _| {}
            )
            .is_err()
        );
    }

    #[test]
    fn settings_round_trip_and_defaults() {
        let s: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, Settings::default());
        assert!(!s.downloads_enabled, "downloads are off by default");
        let s: Settings =
            serde_json::from_str(r#"{"contentDir":"/x","downloadsEnabled":true}"#).unwrap();
        assert_eq!(s.content_dir, Some(PathBuf::from("/x")));
        assert!(s.downloads_enabled);
    }

    /// Talks to the real GitHub API (HTTPS, rustls). Run with `cargo test -- --ignored`.
    #[test]
    #[ignore = "needs network access"]
    fn real_release_lookup_and_checksum_file() {
        let spec = index()
            .into_iter()
            .find_map(|s| s.github_release)
            .expect("an index entry with a release");
        let asset = latest_release(&spec).unwrap();
        assert!(asset.name.starts_with("scap-security-guide-") && asset.name.ends_with(".zip"));
        assert!(asset.url.starts_with("https://github.com/"));
        assert!(
            asset.size > 1_000_000 && asset.size < MAX_ARCHIVE,
            "{}",
            asset.size
        );
        let sha = parse_sha512(&fetch_text(&asset.sha_url.unwrap()).unwrap(), &asset.name);
        assert!(sha.is_some(), "the published checksum is readable");
        eprintln!("{} {} {} bytes", asset.tag, asset.name, asset.size);
    }
}
