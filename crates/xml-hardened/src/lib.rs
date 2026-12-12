// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

//! Hardened XML reader for untrusted SCAP content (ADR 0006).
//!
//! Guarantees enforced here, independent of the underlying parser:
//! - input must be valid UTF-8 and at most [`Limits::max_bytes`] long;
//! - DTDs (and therefore entity expansion and external entities) are rejected;
//! - no network or filesystem access is ever performed while parsing;
//! - the number of nodes and the element nesting depth are bounded.
//!
//! Wall-clock limits are not enforced inside the parser (it is synchronous);
//! callers that need them must run parsing in a separate process or thread
//! with a deadline, as the evaluator isolation design (Task 7) requires.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::fmt;

pub use roxmltree;

/// Hard limits applied while reading untrusted XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum input size in bytes.
    pub max_bytes: usize,
    /// Maximum element nesting depth.
    pub max_depth: usize,
    /// Maximum number of nodes (elements, text, comments, ...).
    pub max_nodes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 64 * 1024 * 1024,
            max_depth: 256,
            max_nodes: 5_000_000,
        }
    }
}

/// Reasons why untrusted XML was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlError {
    /// Input is larger than [`Limits::max_bytes`].
    TooLarge {
        /// Configured maximum.
        limit: usize,
    },
    /// Input is not valid UTF-8.
    NotUtf8,
    /// A DOCTYPE/DTD was found. DTDs are never accepted.
    DtdNotAllowed,
    /// Element nesting exceeds [`Limits::max_depth`].
    TooDeep {
        /// Configured maximum.
        limit: usize,
    },
    /// Node count exceeds [`Limits::max_nodes`].
    TooManyNodes {
        /// Configured maximum.
        limit: u32,
    },
    /// The document is not well-formed XML (or exceeds a parser-internal limit).
    Malformed(String),
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            XmlError::TooLarge { limit } => write!(f, "input exceeds size limit of {limit} bytes"),
            XmlError::NotUtf8 => write!(f, "input is not valid UTF-8"),
            XmlError::DtdNotAllowed => write!(f, "DTD/DOCTYPE is not allowed"),
            XmlError::TooDeep { limit } => {
                write!(f, "element nesting exceeds depth limit of {limit}")
            }
            XmlError::TooManyNodes { limit } => write!(f, "document exceeds node limit of {limit}"),
            XmlError::Malformed(msg) => write!(f, "malformed XML: {msg}"),
        }
    }
}

impl std::error::Error for XmlError {}

/// Structural summary of a parsed document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    /// Local name of the root element.
    pub root_name: String,
    /// Namespace URI of the root element, if any.
    pub root_namespace: Option<String>,
    /// Number of elements.
    pub elements: usize,
    /// Number of attributes.
    pub attributes: usize,
    /// Total nodes (elements, text, comments, processing instructions).
    pub nodes: usize,
    /// Maximum element nesting depth (root = 1).
    pub max_depth: usize,
}

/// A parsed document that satisfies every limit, plus its structural summary.
pub struct Parsed<'a> {
    /// The parsed document (borrows the input text).
    pub doc: roxmltree::Document<'a>,
    /// Structural statistics computed while enforcing limits.
    pub stats: Inspection,
}

/// Parses `input` under `limits`. Every consumer of untrusted XML should go
/// through this function so limits are enforced in one place.
///
/// # Errors
/// Returns an [`XmlError`] if any limit is exceeded or the input is not
/// acceptable XML. Rejection is the safe default; this function never panics
/// on hostile input.
pub fn parse<'a>(input: &'a [u8], limits: &Limits) -> Result<Parsed<'a>, XmlError> {
    if input.len() > limits.max_bytes {
        return Err(XmlError::TooLarge {
            limit: limits.max_bytes,
        });
    }
    let text = std::str::from_utf8(input).map_err(|_| XmlError::NotUtf8)?;

    let options = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: limits.max_nodes,
        ..roxmltree::ParsingOptions::default()
    };
    let doc = roxmltree::Document::parse_with_options(text, options).map_err(|e| match e {
        roxmltree::Error::DtdDetected => XmlError::DtdNotAllowed,
        roxmltree::Error::NodesLimitReached => XmlError::TooManyNodes {
            limit: limits.max_nodes,
        },
        other => XmlError::Malformed(other.to_string()),
    })?;

    let root = doc.root_element();
    let mut elements = 0usize;
    let mut attributes = 0usize;
    let mut nodes = 0usize;
    let mut depth = 0usize;
    let mut max_depth = 0usize;

    // Iterative depth-first walk (no recursion, so depth cannot exhaust the stack).
    let mut current = doc.root().first_child();
    while let Some(node) = current {
        nodes += 1;
        if node.is_element() {
            elements += 1;
            attributes += node.attributes().len();
            depth += 1;
            max_depth = max_depth.max(depth);
            if max_depth > limits.max_depth {
                return Err(XmlError::TooDeep {
                    limit: limits.max_depth,
                });
            }
        }
        if let Some(child) = node.first_child() {
            current = Some(child);
            continue;
        }
        // Leaf: move to the next sibling, climbing as needed.
        let mut n = node;
        current = loop {
            if n.is_element() {
                depth = depth.saturating_sub(1);
            }
            if let Some(sib) = n.next_sibling() {
                break Some(sib);
            }
            match n.parent() {
                Some(p) if p.parent().is_some() => n = p,
                _ => break None,
            }
        };
    }

    let stats = Inspection {
        root_name: root.tag_name().name().to_string(),
        root_namespace: root.tag_name().namespace().map(str::to_string),
        elements,
        attributes,
        nodes,
        max_depth,
    };
    Ok(Parsed { doc, stats })
}

/// Parses `input` under `limits` and returns only the structural summary.
///
/// # Errors
/// See [`parse`].
pub fn inspect(input: &[u8], limits: &Limits) -> Result<Inspection, XmlError> {
    parse(input, limits).map(|p| p.stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lim() -> Limits {
        Limits::default()
    }

    #[test]
    fn inspects_simple_document() {
        let xml = br#"<a xmlns="urn:x"><b k="v"/><c>t</c></a>"#;
        let i = inspect(xml, &lim()).unwrap();
        assert_eq!(i.root_name, "a");
        assert_eq!(i.root_namespace.as_deref(), Some("urn:x"));
        assert_eq!(i.elements, 3);
        assert_eq!(i.attributes, 1);
        assert_eq!(i.max_depth, 2);
    }

    #[test]
    fn rejects_billion_laughs() {
        let xml = br#"<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
]>
<lolz>&lol3;</lolz>"#;
        assert_eq!(inspect(xml, &lim()), Err(XmlError::DtdNotAllowed));
    }

    #[test]
    fn rejects_external_entity() {
        let xml = br#"<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<foo>&xxe;</foo>"#;
        assert_eq!(inspect(xml, &lim()), Err(XmlError::DtdNotAllowed));
    }

    #[test]
    fn rejects_oversized_input() {
        let limits = Limits {
            max_bytes: 8,
            ..Limits::default()
        };
        assert_eq!(
            inspect(b"<a>0123456789</a>", &limits),
            Err(XmlError::TooLarge { limit: 8 })
        );
    }

    #[test]
    fn rejects_invalid_utf8() {
        assert_eq!(inspect(b"<a>\xff\xfe</a>", &lim()), Err(XmlError::NotUtf8));
    }

    #[test]
    fn rejects_deep_nesting() {
        let limits = Limits {
            max_depth: 10,
            ..Limits::default()
        };
        let xml = format!("{}{}", "<a>".repeat(50), "</a>".repeat(50));
        assert_eq!(
            inspect(xml.as_bytes(), &limits),
            Err(XmlError::TooDeep { limit: 10 })
        );
    }

    #[test]
    fn extreme_nesting_is_rejected_not_crashed() {
        let xml = format!("{}{}", "<a>".repeat(200_000), "</a>".repeat(200_000));
        assert!(inspect(xml.as_bytes(), &lim()).is_err());
    }

    #[test]
    fn rejects_too_many_nodes() {
        let limits = Limits {
            max_nodes: 20,
            ..Limits::default()
        };
        let xml = format!("<r>{}</r>", "<x/>".repeat(100));
        assert_eq!(
            inspect(xml.as_bytes(), &limits),
            Err(XmlError::TooManyNodes { limit: 20 })
        );
    }

    #[test]
    fn rejects_malformed() {
        assert!(matches!(
            inspect(b"<a><b></a>", &lim()),
            Err(XmlError::Malformed(_))
        ));
        assert!(matches!(inspect(b"", &lim()), Err(XmlError::Malformed(_))));
    }

    #[test]
    fn mutated_inputs_never_panic() {
        // Deterministic xorshift mutation of a seed document. Not a replacement
        // for coverage-guided fuzzing (see /fuzz), but runs in every `cargo test`.
        let seed: &[u8] = br#"<a xmlns="urn:x" k="v"><b>text</b><!-- c --><?pi x?><c d="1"/></a>"#;
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let mut buf = seed.to_vec();
            for _ in 0..(next() % 6 + 1) {
                let idx = (next() as usize) % buf.len();
                buf[idx] = (next() & 0xFF) as u8;
            }
            let _ = inspect(&buf, &lim());
        }
    }
}
