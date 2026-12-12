// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Scanning: evaluate the selected rules of a profile and report XCCDF-style results.
//!
//! Only OVAL checks are run. Rules that rely on anything else (SCE scripts, OCIL questionnaires,
//! no check at all) are reported as `notchecked`, and rules whose OVAL needs probes this engine
//! does not have come out as `unknown`. A result is never invented: see ADR 0003.

mod coverage;
mod report;
mod run;
mod source;

pub use coverage::{ProfileCoverage, profile_coverage};
pub use report::{RuleOutcome, RuleResult, ScanReport, to_results_xml};
pub use run::{Progress, scan};
pub use source::{DataStreamSource, DirectorySource, OvalSource};

#[cfg(test)]
mod tests;
