// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Editing session: validated operations with undo/redo over a [`TailoredProfile`].

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use scap_parser::{Benchmark, Diagnostics, Severity, Value};

use crate::profile::{RuleRefinement, TailoredProfile};

/// Allowed severity values (XCCDF `severity` enumeration).
pub const SEVERITIES: &[&str] = &["unknown", "info", "low", "medium", "high"];

/// Why an operation was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailorError {
    /// The id does not exist in the benchmark.
    UnknownId(String),
    /// The id exists but is not the right kind of item for this operation.
    WrongKind {
        /// Offending id.
        id: String,
        /// What was expected.
        expected: &'static str,
    },
    /// Value rejected by the value's declared type.
    InvalidValue {
        /// Value id.
        id: String,
        /// Reason.
        reason: String,
    },
    /// Severity is not one of [`SEVERITIES`].
    InvalidSeverity(String),
    /// Profile id is not a valid XML identifier.
    InvalidIdentifier(String),
    /// Base profile not found in the benchmark.
    UnknownProfile(String),
    /// Profile inheritance forms a cycle.
    InheritanceCycle(String),
    /// Nothing to undo.
    NothingToUndo,
    /// Nothing to redo.
    NothingToRedo,
}

impl fmt::Display for TailorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TailorError::UnknownId(i) => write!(f, "unknown id '{i}'"),
            TailorError::WrongKind { id, expected } => {
                write!(f, "'{id}' is not a {expected}")
            }
            TailorError::InvalidValue { id, reason } => {
                write!(f, "invalid value for '{id}': {reason}")
            }
            TailorError::InvalidSeverity(s) => write!(
                f,
                "invalid severity '{s}' (expected one of {})",
                SEVERITIES.join(", ")
            ),
            TailorError::InvalidIdentifier(i) => write!(f, "invalid identifier '{i}'"),
            TailorError::UnknownProfile(i) => write!(f, "unknown profile '{i}'"),
            TailorError::InheritanceCycle(i) => {
                write!(f, "profile inheritance cycle involving '{i}'")
            }
            TailorError::NothingToUndo => write!(f, "nothing to undo"),
            TailorError::NothingToRedo => write!(f, "nothing to redo"),
        }
    }
}

impl std::error::Error for TailorError {}

/// True if `s` is usable as an XML `ID` (letter or underscore first, then letters,
/// digits, `_`, `-`, `.`).
#[must_use]
pub fn is_valid_id(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Rule,
    Group,
    Value,
}

pub(crate) fn kinds(b: &Benchmark) -> HashMap<&str, Kind> {
    let mut m = HashMap::new();
    for r in &b.rules {
        m.insert(r.id.as_str(), Kind::Rule);
    }
    for g in &b.groups {
        m.insert(g.id.as_str(), Kind::Group);
    }
    for v in &b.values {
        m.insert(v.id.as_str(), Kind::Value);
    }
    m
}

/// Checks a value against the type declared by its `Value` element.
///
/// # Errors
/// Returns [`TailorError::InvalidValue`] when the text does not satisfy the type.
pub fn check_value(v: &Value, text: &str) -> Result<(), TailorError> {
    let bad = |reason: &str| TailorError::InvalidValue {
        id: v.id.clone(),
        reason: reason.to_string(),
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return Err(bad("contains control characters"));
    }
    match v.value_type.as_str() {
        "number" => match text.trim().parse::<f64>() {
            Ok(n) if n.is_finite() => Ok(()),
            _ => Err(bad("expected a number")),
        },
        "boolean" => match text.trim() {
            "true" | "false" | "1" | "0" => Ok(()),
            _ => Err(bad("expected true, false, 1 or 0")),
        },
        _ => Ok(()),
    }
}

/// An edit to the profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Force a rule or group on or off.
    SetSelected {
        /// Rule or group id.
        idref: String,
        /// New state.
        selected: bool,
    },
    /// Remove an explicit selection override (back to inherited behavior).
    ClearSelection {
        /// Rule or group id.
        idref: String,
    },
    /// Assign a value.
    SetValue {
        /// Value id.
        idref: String,
        /// Text.
        value: String,
    },
    /// Remove a value assignment.
    ClearValue {
        /// Value id.
        idref: String,
    },
    /// Override (or with `None` remove the override of) a rule's severity.
    SetSeverity {
        /// Rule or group id.
        idref: String,
        /// New severity.
        severity: Option<String>,
    },
    /// Set the profile title.
    SetTitle(Option<String>),
    /// Set the profile description.
    SetDescription(Option<String>),
    /// Set the profile id.
    SetId(String),
}

/// An editing session over one benchmark.
pub struct Session {
    benchmark: Arc<Benchmark>,
    current: TailoredProfile,
    undo: Vec<TailoredProfile>,
    redo: Vec<TailoredProfile>,
}

impl Session {
    /// Starts a new profile that extends `base` (or stands alone when `None`).
    ///
    /// # Errors
    /// Fails if `new_id` is not a valid identifier or `base` is not in the benchmark.
    pub fn new_from_base(
        benchmark: Arc<Benchmark>,
        base: Option<&str>,
        new_id: &str,
    ) -> Result<Self, TailorError> {
        if !is_valid_id(new_id) {
            return Err(TailorError::InvalidIdentifier(new_id.to_string()));
        }
        let mut profile = TailoredProfile {
            id: new_id.to_string(),
            ..TailoredProfile::default()
        };
        if let Some(b) = base {
            let bp = benchmark
                .profiles
                .iter()
                .find(|p| p.id == b)
                .ok_or_else(|| TailorError::UnknownProfile(b.to_string()))?;
            profile.extends = Some(b.to_string());
            profile.title = Some(format!("{} (customized)", bp.title.as_deref().unwrap_or(b)));
            profile.description = bp.description.clone();
        }
        Ok(Self {
            benchmark,
            current: profile,
            undo: Vec::new(),
            redo: Vec::new(),
        })
    }

    /// Continues editing an existing profile (for example one read from a Tailoring file).
    #[must_use]
    pub fn from_existing(benchmark: Arc<Benchmark>, profile: TailoredProfile) -> Self {
        Self {
            benchmark,
            current: profile,
            undo: Vec::new(),
            redo: Vec::new(),
        }
    }

    /// The profile being edited.
    #[must_use]
    pub fn benchmark(&self) -> &Arc<Benchmark> {
        &self.benchmark
    }

    /// The profile being edited.
    #[must_use]
    pub fn profile(&self) -> &TailoredProfile {
        &self.current
    }

    /// True if [`Session::undo`] would do something.
    #[must_use]
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    /// True if [`Session::redo`] would do something.
    #[must_use]
    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    /// Validates and applies an operation. Rejected operations leave the session untouched.
    ///
    /// # Errors
    /// Returns a [`TailorError`] describing why the operation is invalid.
    pub fn apply(&mut self, op: Op) -> Result<(), TailorError> {
        let benchmark = Arc::clone(&self.benchmark);
        let kinds = kinds(&benchmark);
        let mut next = self.current.clone();
        match op {
            Op::SetSelected { idref, selected } => {
                match kinds.get(idref.as_str()) {
                    None => return Err(TailorError::UnknownId(idref)),
                    Some(Kind::Value) => {
                        return Err(TailorError::WrongKind {
                            id: idref,
                            expected: "rule or group",
                        });
                    }
                    Some(_) => {}
                }
                upsert(&mut next.selects, idref, selected);
            }
            Op::ClearSelection { idref } => next.selects.retain(|(i, _)| *i != idref),
            Op::SetValue { idref, value } => {
                let v = self.value(&idref, &kinds)?;
                check_value(v, &value)?;
                upsert(&mut next.set_values, idref, value);
            }
            Op::ClearValue { idref } => next.set_values.retain(|(i, _)| *i != idref),
            Op::SetSeverity { idref, severity } => {
                match kinds.get(idref.as_str()) {
                    None => return Err(TailorError::UnknownId(idref)),
                    Some(Kind::Value) => {
                        return Err(TailorError::WrongKind {
                            id: idref,
                            expected: "rule or group",
                        });
                    }
                    Some(_) => {}
                }
                if let Some(s) = &severity
                    && !SEVERITIES.contains(&s.as_str())
                {
                    return Err(TailorError::InvalidSeverity(s.clone()));
                }
                match next.refine_rules.iter_mut().find(|r| r.idref == idref) {
                    Some(r) => r.severity = severity,
                    None => next.refine_rules.push(RuleRefinement {
                        idref: idref.clone(),
                        severity,
                        ..RuleRefinement::default()
                    }),
                }
                next.refine_rules.retain(|r| !r.is_empty());
            }
            Op::SetTitle(t) => next.title = t.filter(|s| !s.is_empty()),
            Op::SetDescription(d) => next.description = d.filter(|s| !s.is_empty()),
            Op::SetId(id) => {
                if !is_valid_id(&id) {
                    return Err(TailorError::InvalidIdentifier(id));
                }
                next.id = id;
            }
        }
        if next != self.current {
            self.undo.push(std::mem::replace(&mut self.current, next));
            self.redo.clear();
        }
        Ok(())
    }

    fn value(&self, idref: &str, kinds: &HashMap<&str, Kind>) -> Result<&Value, TailorError> {
        match kinds.get(idref) {
            None => Err(TailorError::UnknownId(idref.to_string())),
            Some(Kind::Value) => self
                .benchmark
                .values
                .iter()
                .find(|v| v.id == idref)
                .ok_or_else(|| TailorError::UnknownId(idref.to_string())),
            Some(_) => Err(TailorError::WrongKind {
                id: idref.to_string(),
                expected: "value",
            }),
        }
    }

    /// Reverts the last change.
    ///
    /// # Errors
    /// [`TailorError::NothingToUndo`] when the history is empty.
    pub fn undo(&mut self) -> Result<(), TailorError> {
        let prev = self.undo.pop().ok_or(TailorError::NothingToUndo)?;
        self.redo.push(std::mem::replace(&mut self.current, prev));
        Ok(())
    }

    /// Re-applies the last undone change.
    ///
    /// # Errors
    /// [`TailorError::NothingToRedo`] when there is nothing to redo.
    pub fn redo(&mut self) -> Result<(), TailorError> {
        let next = self.redo.pop().ok_or(TailorError::NothingToRedo)?;
        self.undo.push(std::mem::replace(&mut self.current, next));
        Ok(())
    }
}

fn upsert<T: PartialEq + Clone>(list: &mut Vec<(String, T)>, key: String, value: T) {
    match list.iter_mut().find(|(k, _)| *k == key) {
        Some(entry) => entry.1 = value,
        None => list.push((key, value)),
    }
}

/// Validates a (possibly externally authored) profile against a benchmark.
#[must_use]
pub fn validate(benchmark: &Benchmark, p: &TailoredProfile) -> Diagnostics {
    let kinds = kinds(benchmark);
    let mut d = Diagnostics::default();
    let mut check = |id: &str, ok: &[Kind], what: &str, expected: &'static str| match kinds.get(id)
    {
        None => d.push(
            Severity::Error,
            "TAILOR-UNKNOWN-IDREF",
            format!("{what} references unknown id '{id}'"),
            None,
        ),
        Some(k) if !ok.contains(k) => d.push(
            Severity::Error,
            "TAILOR-WRONG-KIND",
            format!("{what} references '{id}', which is not a {expected}"),
            None,
        ),
        Some(_) => {}
    };
    for (id, _) in &p.selects {
        check(id, &[Kind::Rule, Kind::Group], "select", "rule or group");
    }
    for r in &p.refine_rules {
        check(
            &r.idref,
            &[Kind::Rule, Kind::Group],
            "refine-rule",
            "rule or group",
        );
    }
    for (id, _) in &p.set_values {
        check(id, &[Kind::Value], "set-value", "value");
    }
    for (id, _) in &p.refine_values {
        check(id, &[Kind::Value], "refine-value", "value");
    }
    for (id, text) in &p.set_values {
        if let Some(v) = benchmark.values.iter().find(|v| v.id == *id)
            && let Err(e) = check_value(v, text)
        {
            d.push(Severity::Error, "TAILOR-INVALID-VALUE", e.to_string(), None);
        }
    }
    for r in &p.refine_rules {
        if let Some(s) = &r.severity
            && !SEVERITIES.contains(&s.as_str())
        {
            d.push(
                Severity::Error,
                "TAILOR-INVALID-SEVERITY",
                TailorError::InvalidSeverity(s.clone()).to_string(),
                None,
            );
        }
    }
    if let Some(base) = &p.extends
        && !benchmark.profiles.iter().any(|x| x.id == *base)
    {
        d.push(
            Severity::Error,
            "TAILOR-EXTENDS-MISSING",
            format!("profile extends '{base}', which is not in the benchmark"),
            None,
        );
    }
    d
}
