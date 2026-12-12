// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Parser and validator for SCAP content.
//!
//! Input is always treated as untrusted and goes through [`xml_hardened`].
//! Parsing never fails because of semantic problems in the content; those are
//! reported as [`Diagnostics`]. Features that are valid but not implemented are
//! reported explicitly (never silently ignored), in line with ADR 0003.

mod datastream;
mod diag;
mod model;
mod xccdf;

use std::fmt;

use xml_hardened::roxmltree::Node;
use xml_hardened::{Limits, XmlError};

pub use diag::{Diagnostic, Diagnostics, LineIndex, MAX_DIAGNOSTICS, Severity, line_col};
pub use model::*;

/// Result of parsing: the typed value plus validation diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed<T> {
    /// Parsed content.
    pub value: T,
    /// Findings from parsing and validation.
    pub diagnostics: Diagnostics,
}

/// Top-level SCAP document kinds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScapDocument {
    /// `ds:data-stream-collection`.
    DataStream(DataStreamCollection),
    /// Standalone XCCDF Benchmark.
    Xccdf(Box<Benchmark>),
    /// Standalone XCCDF Tailoring file.
    Tailoring(Box<Tailoring>),
    /// Standalone OVAL definitions file.
    Oval(OvalSummary),
    /// Standalone CPE dictionary.
    Cpe(CpeSummary),
}

/// Errors that prevent parsing at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScapError {
    /// The XML layer rejected the input (limits, DTD, malformed).
    Xml(XmlError),
    /// The root element is not a supported SCAP document.
    UnsupportedRoot {
        /// Local name of the root element.
        name: String,
        /// Namespace of the root element.
        namespace: Option<String>,
    },
}

impl fmt::Display for ScapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScapError::Xml(e) => write!(f, "{e}"),
            ScapError::UnsupportedRoot { name, namespace } => write!(
                f,
                "unsupported root element <{name}> (namespace: {})",
                namespace.as_deref().unwrap_or("none")
            ),
        }
    }
}

impl std::error::Error for ScapError {}

impl From<XmlError> for ScapError {
    fn from(e: XmlError) -> Self {
        ScapError::Xml(e)
    }
}

/// Parses any supported SCAP document and validates it.
///
/// # Errors
/// Returns [`ScapError`] when the input is rejected by the hardened XML layer
/// or its root element is not a supported SCAP document.
pub fn parse_document(input: &[u8], limits: &Limits) -> Result<Parsed<ScapDocument>, ScapError> {
    let parsed = xml_hardened::parse(input, limits)?;
    let root: Node<'_, '_> = parsed.doc.root_element();
    let mut cx = xccdf::Cx::default();
    let ns = root.tag_name().namespace();
    let local = root.tag_name().name();

    let value = if ns == Some(datastream::NS_DS) && local == "data-stream-collection" {
        ScapDocument::DataStream(datastream::parse_collection(root, &mut cx))
    } else if xccdf::is_xccdf(root) && local == "Benchmark" {
        let b = xccdf::parse_benchmark(root, &mut cx);
        xccdf::validate_benchmark(&b, &mut cx);
        ScapDocument::Xccdf(Box::new(b))
    } else if xccdf::is_xccdf(root) && local == "Tailoring" {
        ScapDocument::Tailoring(Box::new(xccdf::parse_tailoring(root, &mut cx)))
    } else if ns == Some(datastream::NS_OVAL_DEF) && local == "oval_definitions" {
        ScapDocument::Oval(datastream::parse_oval_root(root))
    } else if ns == Some(datastream::NS_CPE_DICT) && local == "cpe-list" {
        ScapDocument::Cpe(datastream::summarize_cpe(root))
    } else {
        return Err(ScapError::UnsupportedRoot {
            name: local.to_string(),
            namespace: ns.map(str::to_string),
        });
    };
    cx.finish();
    Ok(Parsed {
        value,
        diagnostics: cx.diags,
    })
}

#[cfg(test)]
mod tests;
