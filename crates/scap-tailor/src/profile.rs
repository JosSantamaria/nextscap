// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Editable profile model.

use scap_parser::Profile;

/// Per-rule refinement (`refine-rule`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleRefinement {
    /// Rule (or group) id.
    pub idref: String,
    /// Overridden severity.
    pub severity: Option<String>,
    /// Overridden weight.
    pub weight: Option<String>,
    /// Chosen selector.
    pub selector: Option<String>,
}

impl RuleRefinement {
    pub(crate) fn is_empty(&self) -> bool {
        self.severity.is_none() && self.weight.is_none() && self.selector.is_none()
    }
}

/// A profile as edited by the user: overrides on top of an optional base profile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TailoredProfile {
    /// Profile id.
    pub id: String,
    /// Extended profile (from the benchmark).
    pub extends: Option<String>,
    /// Title.
    pub title: Option<String>,
    /// Description.
    pub description: Option<String>,
    /// Selection overrides: (rule/group id, selected).
    pub selects: Vec<(String, bool)>,
    /// Value assignments: (value id, value).
    pub set_values: Vec<(String, String)>,
    /// Value selector choices: (value id, selector).
    pub refine_values: Vec<(String, String)>,
    /// Rule refinements.
    pub refine_rules: Vec<RuleRefinement>,
}

impl From<&Profile> for TailoredProfile {
    fn from(p: &Profile) -> Self {
        Self {
            id: p.id.clone(),
            extends: p.extends.clone(),
            title: p.title.clone(),
            description: p.description.clone(),
            selects: p
                .selects
                .iter()
                .map(|s| (s.target.idref.clone(), s.selected))
                .collect(),
            set_values: p
                .set_values
                .iter()
                .map(|v| (v.target.idref.clone(), v.value.clone()))
                .collect(),
            refine_values: p
                .refine_values
                .iter()
                .filter_map(|v| v.selector.clone().map(|s| (v.target.idref.clone(), s)))
                .collect(),
            refine_rules: p
                .refine_rules
                .iter()
                .map(|r| RuleRefinement {
                    idref: r.target.idref.clone(),
                    severity: r.severity.clone(),
                    weight: r.weight.clone(),
                    selector: r.selector.clone(),
                })
                .collect(),
        }
    }
}

/// A complete tailoring document holding one customized profile (as OpenSCAP Workbench does).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailoringFile {
    /// Tailoring id.
    pub id: String,
    /// File name of the tailored benchmark.
    pub benchmark_href: Option<String>,
    /// Version text.
    pub version: String,
    /// Version timestamp (`xs:dateTime`, e.g. `2026-12-12T00:00:00`).
    pub version_time: String,
    /// The customized profile.
    pub profile: TailoredProfile,
}
