// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

//! Validation diagnostics.

use std::ops::Range;

/// Maximum diagnostics kept; protects against hostile content producing unbounded output.
pub const MAX_DIAGNOSTICS: usize = 10_000;

/// Severity of a diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informational (e.g. valid but not interpreted features).
    Info,
    /// Suspicious or non-conformant, but content is still usable.
    Warning,
    /// Content is invalid or references are broken.
    Error,
}

/// One finding produced while parsing or validating content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Severity.
    pub severity: Severity,
    /// Stable machine-readable code, e.g. `XCCDF-DANGLING-IDREF`.
    pub code: &'static str,
    /// Human-readable message.
    pub message: String,
    /// Byte range in the source text, when known.
    pub range: Option<Range<usize>>,
}

/// Bounded collection of diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diagnostics {
    items: Vec<Diagnostic>,
    truncated: bool,
}

impl Diagnostics {
    /// Adds a diagnostic unless the cap has been reached.
    pub fn push(
        &mut self,
        severity: Severity,
        code: &'static str,
        message: impl Into<String>,
        range: Option<Range<usize>>,
    ) {
        if self.items.len() >= MAX_DIAGNOSTICS {
            self.truncated = true;
            return;
        }
        self.items.push(Diagnostic {
            severity,
            code,
            message: message.into(),
            range,
        });
    }

    /// All diagnostics in insertion order.
    #[must_use]
    pub fn items(&self) -> &[Diagnostic] {
        &self.items
    }

    /// True if some diagnostics were dropped because of the cap.
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Number of diagnostics with the given severity.
    #[must_use]
    pub fn count(&self, severity: Severity) -> usize {
        self.items.iter().filter(|d| d.severity == severity).count()
    }

    /// True if at least one error is present.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.items.iter().any(|d| d.severity == Severity::Error)
    }

    /// True if there are no diagnostics at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Converts a byte offset into a 1-based (line, column) pair. Columns count characters.
#[must_use]
pub fn line_col(source: &str, offset: usize) -> (usize, usize) {
    let mut end = offset.min(source.len());
    while !source.is_char_boundary(end) {
        end -= 1;
    }
    let before = &source[..end];
    let line = before.matches('\n').count() + 1;
    let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, col)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_col_basic() {
        let s = "ab\ncd\nef";
        assert_eq!(line_col(s, 0), (1, 1));
        assert_eq!(line_col(s, 4), (2, 2));
        assert_eq!(line_col(s, 100), (3, 3));
    }

    #[test]
    fn cap_is_enforced() {
        let mut d = Diagnostics::default();
        for _ in 0..(MAX_DIAGNOSTICS + 5) {
            d.push(Severity::Info, "X", "m", None);
        }
        assert_eq!(d.items().len(), MAX_DIAGNOSTICS);
        assert!(d.truncated());
    }
}
