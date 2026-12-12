// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

//! Common types for NextSCAP compliance evaluation.
//!
//! Foundation placeholder: it fixes the semantics of evaluation outcomes so that
//! later crates cannot silently turn failures into passes.

/// Outcome of evaluating a single check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvaluationStatus {
    /// Sufficient evidence that the control is satisfied.
    Pass,
    /// Sufficient evidence that the control is not satisfied.
    Fail,
    /// The state could not be determined (including unimplemented features).
    Unknown,
    /// The control does not apply to the asset.
    NotApplicable,
    /// A technical error happened during collection or evaluation.
    Error,
}

/// Reason a check could not be evaluated to a definitive result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inconclusive {
    /// Evidence collection failed.
    CollectionFailed,
    /// The feature required by the check is not implemented.
    Unsupported,
}

impl From<Inconclusive> for EvaluationStatus {
    /// Collection errors map to `Error` and unsupported features to `Unknown`.
    /// Neither can ever map to `Pass`.
    fn from(reason: Inconclusive) -> Self {
        match reason {
            Inconclusive::CollectionFailed => EvaluationStatus::Error,
            Inconclusive::Unsupported => EvaluationStatus::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inconclusive_never_becomes_pass() {
        for reason in [Inconclusive::CollectionFailed, Inconclusive::Unsupported] {
            assert_ne!(EvaluationStatus::from(reason), EvaluationStatus::Pass);
        }
    }

    #[test]
    fn collection_failure_is_error_and_unsupported_is_unknown() {
        assert_eq!(
            EvaluationStatus::from(Inconclusive::CollectionFailed),
            EvaluationStatus::Error
        );
        assert_eq!(
            EvaluationStatus::from(Inconclusive::Unsupported),
            EvaluationStatus::Unknown
        );
    }
}
