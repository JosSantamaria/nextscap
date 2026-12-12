// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! XCCDF tailoring: customize benchmark profiles without touching the benchmark.
//!
//! - [`Session`] applies validated edits with undo/redo.
//! - [`resolve`] computes the effective rule selection and values of a profile.
//! - [`to_xml`] writes a standards-shaped `Tailoring` document.

mod effective;
mod profile;
mod session;
mod time;
mod write;

pub use effective::{Effective, EffectiveGroup, EffectiveRule, resolve, resolve_with};
pub use profile::{RuleRefinement, TailoredProfile, TailoringFile};
pub use session::{Op, SEVERITIES, Session, TailorError, check_value, is_valid_id, validate};
pub use time::utc_now_iso;
pub use write::to_xml;

#[cfg(test)]
mod tests;
