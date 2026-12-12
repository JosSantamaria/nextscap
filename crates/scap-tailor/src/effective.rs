// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Resolution of the effective state of a profile (inheritance, group cascade).

use std::collections::{BTreeMap, HashMap, HashSet};

use scap_parser::Benchmark;

use crate::profile::TailoredProfile;
use crate::session::TailorError;

/// Final state of one rule under a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveRule {
    /// Rule id.
    pub id: String,
    /// True if the rule will be evaluated.
    pub selected: bool,
    /// Severity after refinements.
    pub severity: Option<String>,
}

/// Final state of one group under a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveGroup {
    /// Group id.
    pub id: String,
    /// True if the group (and all its ancestors) are on.
    pub selected: bool,
}

/// Final state of a benchmark under a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    /// Every group of the benchmark, parents first.
    pub groups: Vec<EffectiveGroup>,
    /// Every rule of the benchmark, in document order.
    pub rules: Vec<EffectiveRule>,
    /// Final value of every `Value` that has one.
    pub values: BTreeMap<String, String>,
}

impl Effective {
    /// Number of selected rules.
    #[must_use]
    pub fn selected_count(&self) -> usize {
        self.rules.iter().filter(|r| r.selected).count()
    }
}

/// Profiles to apply, root ancestor first, `profile` last.
fn chain(
    b: &Benchmark,
    extra: &[TailoredProfile],
    profile: &TailoredProfile,
) -> Result<Vec<TailoredProfile>, TailorError> {
    let mut out = vec![profile.clone()];
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(profile.id.clone());
    let mut next = profile.extends.clone();
    while let Some(id) = next {
        if !seen.insert(id.clone()) {
            return Err(TailorError::InheritanceCycle(id));
        }
        // Profiles from the tailoring itself take precedence over the benchmark's.
        let tp = match extra.iter().find(|p| p.id == id) {
            Some(p) => p.clone(),
            None => b
                .profiles
                .iter()
                .find(|p| p.id == id)
                .map(TailoredProfile::from)
                .ok_or_else(|| TailorError::UnknownProfile(id.clone()))?,
        };
        next = tp.extends.clone();
        out.push(tp);
    }
    out.reverse();
    Ok(out)
}

/// Computes which rules are selected, their severities and the final values.
///
/// A rule is selected when its own state (latest profile override, else its default)
/// is on and every ancestor group is on as well.
///
/// # Errors
/// Fails if the profile extends an unknown profile or inheritance has a cycle.
pub fn resolve(b: &Benchmark, profile: &TailoredProfile) -> Result<Effective, TailorError> {
    resolve_with(b, &[], profile)
}

/// Like [`resolve`], but `extra` profiles (for example the other profiles of a Tailoring
/// file) can also be used as bases through `extends`.
///
/// # Errors
/// Fails if a base profile is unknown or inheritance has a cycle.
pub fn resolve_with(
    b: &Benchmark,
    extra: &[TailoredProfile],
    profile: &TailoredProfile,
) -> Result<Effective, TailorError> {
    let chain = chain(b, extra, profile)?;

    let mut selection: HashMap<&str, bool> = HashMap::new();
    let mut severity: HashMap<&str, &str> = HashMap::new();
    let mut value_override: HashMap<&str, Option<String>> = HashMap::new();
    for p in &chain {
        for (id, sel) in &p.selects {
            selection.insert(id.as_str(), *sel);
        }
        for r in &p.refine_rules {
            if let Some(s) = &r.severity {
                severity.insert(r.idref.as_str(), s.as_str());
            }
        }
        for (id, sel) in &p.refine_values {
            let option = b
                .values
                .iter()
                .find(|v| v.id == *id)
                .and_then(|v| {
                    v.options
                        .iter()
                        .find(|(s, _)| s.as_deref() == Some(sel.as_str()))
                })
                .map(|(_, text)| text.clone());
            if option.is_some() {
                value_override.insert(id.as_str(), option);
            }
        }
        for (id, v) in &p.set_values {
            value_override.insert(id.as_str(), Some(v.clone()));
        }
    }

    // Groups are listed parents-first, so one pass suffices.
    let mut group_on: HashMap<&str, bool> = HashMap::new();
    for g in &b.groups {
        let own = selection.get(g.id.as_str()).copied().unwrap_or(g.selected);
        let parent_on = g
            .parent
            .as_deref()
            .and_then(|p| group_on.get(p).copied())
            .unwrap_or(true);
        group_on.insert(g.id.as_str(), own && parent_on);
    }

    let groups = b
        .groups
        .iter()
        .map(|g| EffectiveGroup {
            id: g.id.clone(),
            selected: group_on.get(g.id.as_str()).copied().unwrap_or(true),
        })
        .collect();

    let rules = b
        .rules
        .iter()
        .map(|r| {
            let own = selection.get(r.id.as_str()).copied().unwrap_or(r.selected);
            let parent_on = r
                .parent
                .as_deref()
                .and_then(|p| group_on.get(p).copied())
                .unwrap_or(true);
            EffectiveRule {
                id: r.id.clone(),
                selected: own && parent_on,
                severity: severity
                    .get(r.id.as_str())
                    .map(|s| (*s).to_string())
                    .or_else(|| r.severity.clone()),
            }
        })
        .collect();

    let mut values = BTreeMap::new();
    for v in &b.values {
        let chosen = value_override
            .get(v.id.as_str())
            .cloned()
            .flatten()
            .or_else(|| v.default.clone())
            .or_else(|| {
                v.options
                    .iter()
                    .find(|(s, _)| s.is_none())
                    .map(|(_, t)| t.clone())
            });
        if let Some(text) = chosen {
            values.insert(v.id.clone(), text);
        }
    }
    Ok(Effective {
        groups,
        rules,
        values,
    })
}
