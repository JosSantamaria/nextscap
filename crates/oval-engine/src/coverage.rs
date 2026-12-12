// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Static analysis: how much of a document the engine can evaluate.

use std::collections::{BTreeMap, HashSet};

use crate::model::{Component, Criteria, Oval, Variable};
use crate::system::SUPPORTED_KINDS;

/// Functions of local variables that [`crate::Evaluator`] implements.
const SUPPORTED_FUNCTIONS: &[&str] = &[
    "concat",
    "count",
    "unique",
    "escape_regex",
    "substring",
    "regex_capture",
    "arithmetic",
];

/// Result of the analysis of a set of definitions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    /// Definitions analysed.
    pub definitions: usize,
    /// Definitions whose every test, object and variable is supported.
    pub supported_definitions: usize,
    /// Tests reached, by object kind, with whether the kind is implemented.
    pub kinds: BTreeMap<String, (usize, bool)>,
    /// Other blockers (sets, filters, unsupported variable functions) and how often they occur.
    pub blockers: BTreeMap<String, usize>,
}

impl Coverage {
    /// Share of definitions that can be evaluated, from 0.0 to 1.0.
    #[must_use]
    pub fn ratio(&self) -> f64 {
        if self.definitions == 0 {
            1.0
        } else {
            self.supported_definitions as f64 / self.definitions as f64
        }
    }
}

struct Walk<'a> {
    oval: &'a Oval,
    kinds: BTreeMap<String, (usize, bool)>,
    blockers: BTreeMap<String, usize>,
}

impl Walk<'_> {
    /// Returns true when everything reachable from `c` is supported.
    fn criteria(&mut self, c: &Criteria, seen: &mut HashSet<String>) -> bool {
        match c {
            Criteria::Group { children, .. } => {
                let mut ok = true;
                for ch in children {
                    ok &= self.criteria(ch, seen);
                }
                ok
            }
            Criteria::Extend { definition_ref, .. } => {
                if !seen.insert(definition_ref.clone()) {
                    return true;
                }
                match self
                    .oval
                    .definitions
                    .get(definition_ref)
                    .and_then(|d| d.criteria.as_ref())
                {
                    Some(c) => self.criteria(c, seen),
                    None => false,
                }
            }
            Criteria::Criterion { test_ref, .. } => self.test(test_ref),
        }
    }

    fn test(&mut self, id: &str) -> bool {
        let Some(t) = self.oval.tests.get(id) else {
            *self.blockers.entry("missing test".into()).or_default() += 1;
            return false;
        };
        let supported = SUPPORTED_KINDS.contains(&t.kind.as_str());
        let entry = self.kinds.entry(t.kind.clone()).or_insert((0, supported));
        entry.0 += 1;
        let mut ok = supported;
        if let Some(o) = t.object_ref.as_ref().and_then(|r| self.oval.objects.get(r)) {
            if let Some(why) = &o.unsupported {
                *self.blockers.entry(why.clone()).or_default() += 1;
                ok = false;
            }
            for e in &o.entities {
                if let Some(v) = &e.var_ref {
                    ok &= self.variable(v, &mut HashSet::new());
                }
            }
        }
        for s in &t.state_refs {
            if let Some(st) = self.oval.states.get(s) {
                for e in &st.entities {
                    if let Some(v) = &e.var_ref {
                        ok &= self.variable(v, &mut HashSet::new());
                    }
                }
            }
        }
        ok
    }

    fn variable(&mut self, id: &str, seen: &mut HashSet<String>) -> bool {
        if !seen.insert(id.to_string()) {
            return true;
        }
        match self.oval.variables.get(id) {
            Some(Variable::Local { component }) => self.component(component, seen),
            Some(_) => true,
            None => {
                *self
                    .blockers
                    .entry("undefined variable".into())
                    .or_default() += 1;
                false
            }
        }
    }

    fn component(&mut self, c: &Component, seen: &mut HashSet<String>) -> bool {
        match c {
            Component::Literal(_) => true,
            Component::Variable(v) => self.variable(v, seen),
            Component::ObjectComponent { object_ref, .. } => {
                match self.oval.objects.get(object_ref) {
                    Some(o)
                        if o.unsupported.is_none()
                            && SUPPORTED_KINDS.contains(&o.kind.as_str()) =>
                    {
                        true
                    }
                    Some(o) => {
                        let why = o
                            .unsupported
                            .clone()
                            .unwrap_or_else(|| format!("object type '{}'", o.kind));
                        *self.blockers.entry(why).or_default() += 1;
                        false
                    }
                    None => false,
                }
            }
            Component::Function { name, args, .. } => {
                let mut ok = true;
                if !SUPPORTED_FUNCTIONS.contains(&name.as_str()) {
                    *self
                        .blockers
                        .entry(format!("variable function '{name}'"))
                        .or_default() += 1;
                    ok = false;
                }
                for a in args {
                    ok &= self.component(a, seen);
                }
                ok
            }
        }
    }
}

/// Analyses the given definitions (all of them when `only` is `None`).
#[must_use]
pub fn coverage(oval: &Oval, only: Option<&[String]>) -> Coverage {
    let mut w = Walk {
        oval,
        kinds: BTreeMap::new(),
        blockers: BTreeMap::new(),
    };
    let mut ids: Vec<&String> = match only {
        Some(list) => list
            .iter()
            .filter(|i| oval.definitions.contains_key(*i))
            .collect(),
        None => oval.definitions.keys().collect(),
    };
    ids.sort();
    let mut out = Coverage::default();
    for id in ids {
        out.definitions += 1;
        let ok = oval
            .definitions
            .get(id)
            .and_then(|d| d.criteria.as_ref())
            .is_some_and(|c| w.criteria(c, &mut HashSet::from([id.clone()])));
        if ok {
            out.supported_definitions += 1;
        }
    }
    out.kinds = w.kinds;
    out.blockers = w.blockers;
    out
}
