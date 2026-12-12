// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Serializable view of a parsed SCAP document for the UI.
//!
//! Offsets are byte offsets into the loaded file. The UI treats them as opaque
//! numbers and hands them back to Rust to fetch source fragments.

use scap_parser::{Benchmark, ComponentContent, Diagnostics, LineIndex, ScapDocument, Severity};
use std::sync::Arc;

use scap_tailor::{TailoredProfile, resolve};
use serde::Serialize;

/// Byte range `[start, end)`.
pub type Range = [usize; 2];

fn r(range: &std::ops::Range<usize>) -> Range {
    [range.start, range.end]
}

/// Whole-document view.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DocDto {
    /// Display name (file name only, never the full path).
    pub name: String,
    /// File size in bytes.
    pub size: usize,
    /// `datastream`, `xccdf`, `tailoring`, `oval` or `cpe`.
    pub kind: &'static str,
    /// Components (a standalone XCCDF file yields exactly one).
    pub components: Vec<ComponentDto>,
    /// Validation findings.
    pub diagnostics: Vec<DiagDto>,
    /// True if findings were dropped because of the cap.
    pub diagnostics_truncated: bool,
    /// Error/warning/info counts.
    pub counts: Counts,
}

/// Diagnostic counts.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Counts {
    /// Errors.
    pub error: usize,
    /// Warnings.
    pub warning: usize,
    /// Info.
    pub info: usize,
}

/// One data stream component.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ComponentDto {
    /// Component id.
    pub id: String,
    /// `xccdf`, `oval`, `cpe` or `other`.
    pub kind: &'static str,
    /// Human summary for non-benchmark components.
    pub summary: String,
    /// Benchmark content, for `xccdf` components.
    pub benchmark: Option<BenchmarkDto>,
}

/// Benchmark view.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkDto {
    /// Id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Version.
    pub version: Option<String>,
    /// Source range.
    pub range: Range,
    /// Profiles.
    pub profiles: Vec<ProfileDto>,
    /// Groups (flat; use `parent`).
    pub groups: Vec<GroupDto>,
    /// Rules (flat; use `parent`).
    pub rules: Vec<RuleDto>,
    /// Values.
    pub values: Vec<ValueDto>,
}

/// Profile view.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDto {
    /// Id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Extended profile id.
    pub extends: Option<String>,
    /// Number of `select` entries.
    pub selects: usize,
    /// Number of `set-value` entries.
    pub set_values: usize,
    /// Rules selected under this profile (after inheritance and group cascade).
    pub selected_rules: Option<usize>,
    /// Source range.
    pub range: Range,
}

/// Group view.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GroupDto {
    /// Id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Parent group.
    pub parent: Option<String>,
    /// Source range.
    pub range: Range,
}

/// Rule view.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuleDto {
    /// Id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Severity.
    pub severity: Option<String>,
    /// Selected by default.
    pub selected: bool,
    /// Parent group.
    pub parent: Option<String>,
    /// Check references as `system | href#name`.
    pub checks: Vec<String>,
    /// Source range.
    pub range: Range,
}

/// Value view.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ValueDto {
    /// Id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Declared type.
    pub value_type: String,
    /// Default.
    pub default: Option<String>,
    /// Source range.
    pub range: Range,
}

/// Diagnostic view with resolved position.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiagDto {
    /// `error`, `warning` or `info`.
    pub severity: &'static str,
    /// Stable code.
    pub code: &'static str,
    /// Message.
    pub message: String,
    /// 1-based line, if located.
    pub line: Option<usize>,
    /// 1-based column, if located.
    pub column: Option<usize>,
    /// Source range, if located.
    pub range: Option<Range>,
}

fn benchmark_dto(b: &Benchmark) -> BenchmarkDto {
    BenchmarkDto {
        id: b.id.clone(),
        title: b.title.clone(),
        version: b.version.clone(),
        range: r(&b.range),
        profiles: b
            .profiles
            .iter()
            .map(|p| ProfileDto {
                id: p.id.clone(),
                title: p.title.clone(),
                extends: p.extends.clone(),
                selects: p.selects.len(),
                set_values: p.set_values.len(),
                selected_rules: resolve(b, &TailoredProfile::from(p))
                    .ok()
                    .map(|e| e.selected_count()),
                range: r(&p.range),
            })
            .collect(),
        groups: b
            .groups
            .iter()
            .map(|g| GroupDto {
                id: g.id.clone(),
                title: g.title.clone(),
                parent: g.parent.clone(),
                range: r(&g.range),
            })
            .collect(),
        rules: b
            .rules
            .iter()
            .map(|x| RuleDto {
                id: x.id.clone(),
                title: x.title.clone(),
                severity: x.severity.clone(),
                selected: x.selected,
                parent: x.parent.clone(),
                checks: x
                    .checks
                    .iter()
                    .map(|c| {
                        format!(
                            "{} | {}#{}",
                            c.system.as_deref().unwrap_or("?"),
                            c.href
                                .as_deref()
                                .unwrap_or(if c.inline { "(inline)" } else { "?" }),
                            c.name.as_deref().unwrap_or("")
                        )
                    })
                    .collect(),
                range: r(&x.range),
            })
            .collect(),
        values: b
            .values
            .iter()
            .map(|v| ValueDto {
                id: v.id.clone(),
                title: v.title.clone(),
                value_type: v.value_type.clone(),
                // Content often has no <default>; the <value> without a selector is the default.
                default: v.default.clone().or_else(|| {
                    v.options
                        .iter()
                        .find(|(selector, _)| selector.is_none())
                        .map(|(_, text)| text.clone())
                }),
                range: r(&v.range),
            })
            .collect(),
    }
}

fn component_dto(id: &str, content: &ComponentContent) -> ComponentDto {
    match content {
        ComponentContent::Xccdf(b) => ComponentDto {
            id: id.to_string(),
            kind: "xccdf",
            summary: format!("{} profiles, {} rules", b.profiles.len(), b.rules.len()),
            benchmark: Some(benchmark_dto(b)),
        },
        ComponentContent::Oval(o) => ComponentDto {
            id: id.to_string(),
            kind: "oval",
            summary: format!(
                "OVAL {}: {} definitions, {} tests, {} objects, {} states, {} variables",
                o.schema_version.as_deref().unwrap_or("?"),
                o.definitions,
                o.tests,
                o.objects,
                o.states,
                o.variables
            ),
            benchmark: None,
        },
        ComponentContent::Cpe(c) => ComponentDto {
            id: id.to_string(),
            kind: "cpe",
            summary: format!("CPE dictionary, {} items", c.items),
            benchmark: None,
        },
        ComponentContent::Other { root } => ComponentDto {
            id: id.to_string(),
            kind: "other",
            summary: format!("{root} (not interpreted)"),
            benchmark: None,
        },
    }
}

fn diag_dtos(source: &str, d: &Diagnostics) -> Vec<DiagDto> {
    let index = LineIndex::new(source);
    d.items()
        .iter()
        .map(|item| {
            let located = item.range.as_ref().map(|rg| index.locate(source, rg.start));
            DiagDto {
                severity: match item.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                    Severity::Info => "info",
                },
                code: item.code,
                message: item.message.clone(),
                line: located.map(|l| l.0),
                column: located.map(|l| l.1),
                range: item.range.as_ref().map(r),
            }
        })
        .collect()
}

/// Parses `bytes` and builds the UI view.
///
/// # Errors
/// Returns a user-presentable message if the content is rejected.
#[cfg(test)]
pub fn build_doc(
    name: &str,
    bytes: &[u8],
    limits: &xml_hardened::Limits,
) -> Result<DocDto, String> {
    build(name, bytes, limits).map(|(doc, _)| doc)
}

/// Benchmarks found in a document, keyed by component id.
pub type Benchmarks = Vec<(String, Arc<Benchmark>)>;

/// Like [`build_doc`], but also returns the parsed benchmarks (needed for tailoring).
///
/// # Errors
/// Returns a user-presentable message if the content is rejected.
#[cfg(test)]
pub fn build(
    name: &str,
    bytes: &[u8],
    limits: &xml_hardened::Limits,
) -> Result<(DocDto, Benchmarks), String> {
    let parsed = scap_parser::parse_document(bytes, limits).map_err(|e| e.to_string())?;
    build_from(name, bytes, &parsed)
}

/// Builds the UI view from an already parsed document.
///
/// # Errors
/// Fails only if `bytes` is not valid UTF-8 (cannot happen for successfully parsed input).
pub fn build_from(
    name: &str,
    bytes: &[u8],
    parsed: &scap_parser::Parsed<ScapDocument>,
) -> Result<(DocDto, Benchmarks), String> {
    // A successful parse implies valid UTF-8.
    let source = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;

    let (kind, components) = match &parsed.value {
        ScapDocument::DataStream(c) => (
            "datastream",
            c.components
                .iter()
                .map(|x| component_dto(&x.id, &x.content))
                .collect(),
        ),
        ScapDocument::Xccdf(b) => (
            "xccdf",
            vec![component_dto(&b.id, &ComponentContent::Xccdf(b.clone()))],
        ),
        ScapDocument::Tailoring(t) => (
            "tailoring",
            vec![ComponentDto {
                id: t.id.clone(),
                kind: "other",
                summary: format!(
                    "Tailoring for {}: {} profile(s)",
                    t.benchmark_href
                        .as_deref()
                        .unwrap_or("(unspecified benchmark)"),
                    t.profiles.len()
                ),
                benchmark: None,
            }],
        ),
        ScapDocument::Oval(o) => (
            "oval",
            vec![component_dto("oval", &ComponentContent::Oval(o.clone()))],
        ),
        ScapDocument::Cpe(c) => (
            "cpe",
            vec![component_dto("cpe", &ComponentContent::Cpe(c.clone()))],
        ),
    };
    let benchmarks: Benchmarks = match &parsed.value {
        ScapDocument::DataStream(c) => c
            .components
            .iter()
            .filter_map(|x| match &x.content {
                ComponentContent::Xccdf(b) => Some((x.id.clone(), Arc::new(b.as_ref().clone()))),
                _ => None,
            })
            .collect(),
        ScapDocument::Xccdf(b) => vec![(b.id.clone(), Arc::new(b.as_ref().clone()))],
        _ => Vec::new(),
    };
    let d = &parsed.diagnostics;
    let doc = DocDto {
        name: name.to_string(),
        size: bytes.len(),
        kind,
        components,
        diagnostics: diag_dtos(source, d),
        diagnostics_truncated: d.truncated(),
        counts: Counts {
            error: d.count(Severity::Error),
            warning: d.count(Severity::Warning),
            info: d.count(Severity::Info),
        },
    };
    Ok((doc, benchmarks))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const MINI: &str = include_str!("../../../../content/samples/mini-datastream.xml");

    #[test]
    fn builds_view_of_sample_datastream() {
        let doc = build_doc(
            "mini.xml",
            MINI.as_bytes(),
            &xml_hardened::Limits::default(),
        )
        .unwrap();
        assert_eq!(doc.kind, "datastream");
        assert_eq!(doc.counts.error, 0);
        let b = doc
            .components
            .iter()
            .find_map(|c| c.benchmark.as_ref())
            .unwrap();
        assert_eq!(b.profiles.len(), 2);
        assert_eq!(
            b.rules[0].checks[0],
            "http://oval.mitre.org/XMLSchema/oval-definitions-5 | mini-oval.xml#oval:example:def:1"
        );
        let [s, e] = b.rules[0].range;
        assert!(MINI[s..e].starts_with("<xccdf:Rule"));
    }

    #[test]
    fn diagnostics_have_positions() {
        let broken = MINI.replace("#mini_comp_oval", "#nowhere");
        let doc = build_doc("b.xml", broken.as_bytes(), &xml_hardened::Limits::default()).unwrap();
        let d = doc
            .diagnostics
            .iter()
            .find(|d| d.code == "DS-DANGLING-COMPONENT-REF")
            .unwrap();
        assert_eq!(d.severity, "error");
        assert!(d.line.is_some() && d.column.is_some());
        assert_eq!(doc.counts.error, 1);
    }

    #[test]
    fn hostile_input_is_rejected_with_message() {
        let evil = br#"<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>"#;
        let err = build_doc("e.xml", evil, &xml_hardened::Limits::default()).unwrap_err();
        assert!(err.contains("DTD"));
    }

    #[test]
    fn name_never_contains_a_path() {
        let doc = build_doc(
            "mini.xml",
            MINI.as_bytes(),
            &xml_hardened::Limits::default(),
        )
        .unwrap();
        assert!(!doc.name.contains('/'));
    }

    #[test]
    fn value_default_falls_back_to_the_selectorless_value() {
        let xml = r#"<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b">
          <Value id="v_a" type="boolean"><value>false</value><value selector="on">true</value></Value>
          <Value id="v_b" type="number"><default>5</default><value>9</value></Value>
          <Value id="v_c" type="string"><value selector="x">only-selector</value></Value></Benchmark>"#;
        let doc = build_doc("b.xml", xml.as_bytes(), &xml_hardened::Limits::default()).unwrap();
        let vals = &doc.components[0].benchmark.as_ref().unwrap().values;
        assert_eq!(vals[0].default.as_deref(), Some("false"));
        assert_eq!(
            vals[1].default.as_deref(),
            Some("5"),
            "explicit <default> wins"
        );
        assert_eq!(vals[2].default, None);
    }
}
