// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! How much of a profile this version can evaluate, before running anything.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use oval_engine::Oval;
use scap_parser::Benchmark;
use scap_tailor::Effective;

use crate::source::OvalSource;

const OVAL_SYSTEM: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5";

/// Coverage of the selected rules of a profile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileCoverage {
    /// Rules the profile selects.
    pub rules_selected: usize,
    /// Of those, rules with an OVAL check that can be read.
    pub with_oval: usize,
    /// Rules with no usable OVAL check (manual, SCE, OCIL, missing content).
    pub without_oval: usize,
    /// OVAL definitions reached.
    pub definitions: usize,
    /// Definitions every part of which this version implements.
    pub supported_definitions: usize,
    /// Test types reached: (count, implemented).
    pub kinds: BTreeMap<String, (usize, bool)>,
    /// Other blockers and how often they occur.
    pub blockers: BTreeMap<String, usize>,
}

impl ProfileCoverage {
    /// Share of definitions that can be evaluated, 0.0 to 1.0.
    #[must_use]
    pub fn ratio(&self) -> f64 {
        if self.definitions == 0 {
            1.0
        } else {
            self.supported_definitions as f64 / self.definitions as f64
        }
    }
}

/// Static analysis of the OVAL definitions the selected rules point at.
#[must_use]
pub fn profile_coverage(
    benchmark: &Benchmark,
    effective: &Effective,
    source: &dyn OvalSource,
) -> ProfileCoverage {
    let selected: HashSet<&str> = effective
        .rules
        .iter()
        .filter(|r| r.selected)
        .map(|r| r.id.as_str())
        .collect();
    let mut out = ProfileCoverage {
        rules_selected: selected.len(),
        ..ProfileCoverage::default()
    };
    let mut groups: Vec<(Arc<Oval>, Vec<String>)> = Vec::new();
    for rule in benchmark
        .rules
        .iter()
        .filter(|r| selected.contains(r.id.as_str()))
    {
        let check = rule
            .checks
            .iter()
            .find(|c| c.system.as_deref() == Some(OVAL_SYSTEM));
        let found = check
            .and_then(|c| Some((c.href.as_deref()?, c.name.as_deref()?)))
            .and_then(|(href, name)| source.oval_for(href).map(|o| (o, name.to_string())));
        let Some((oval, name)) = found else {
            out.without_oval += 1;
            continue;
        };
        out.with_oval += 1;
        match groups.iter_mut().find(|(o, _)| Arc::ptr_eq(o, &oval)) {
            Some((_, ids)) => ids.push(name),
            None => groups.push((oval, vec![name])),
        }
    }
    for (oval, ids) in &groups {
        let c = oval_engine::coverage(oval, Some(ids));
        out.definitions += c.definitions;
        out.supported_definitions += c.supported_definitions;
        for (k, (n, ok)) in c.kinds {
            out.kinds.entry(k).or_insert((0, ok)).0 += n;
        }
        for (k, n) in c.blockers {
            *out.blockers.entry(k).or_default() += n;
        }
    }
    out
}
