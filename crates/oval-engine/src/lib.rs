// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! OVAL engine: parse definitions, evaluate them against a system through typed probes.
//!
//! Compatibility is reported, not claimed: [`coverage`] says which object types of a document
//! the local probes implement, and evaluation turns anything unsupported into `unknown`.

mod coverage;
mod eval;
mod model;
mod parse;
mod system;
mod value;

pub use coverage::{Coverage, coverage};
pub use eval::{Evaluator, Outcome, OvalResult, combine};
pub use model::*;
pub use parse::{parse_oval, parse_oval_bytes};
pub use system::{
    CommandRunner, Item, LocalSystem, ProbeError, ProcessRunner, ResolvedEntity, ResolvedObject,
    SUPPORTED_KINDS, System,
};
pub use value::{RegexCache, compare};

#[cfg(test)]
mod tests;
