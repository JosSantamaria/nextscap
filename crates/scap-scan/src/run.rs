// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! The scan loop.

use std::collections::HashMap;

use oval_engine::{Evaluator, OvalResult, System};
use scap_parser::{Benchmark, CheckRef};
use scap_tailor::{Effective, utc_now_iso};

use crate::report::{RuleOutcome, RuleResult, ScanReport};
use crate::source::OvalSource;

const OVAL_SYSTEM: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5";
/// Most messages kept per rule, so a hostile document cannot make a report huge.
const MAX_MESSAGES: usize = 5;

/// Progress callback payload: how far the scan is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    /// Rules finished so far.
    pub done: usize,
    /// Rules to run.
    pub total: usize,
    /// The rule that just finished.
    pub rule_id: String,
    /// Its result.
    pub result: RuleResult,
}

fn from_oval(r: OvalResult) -> RuleResult {
    match r {
        OvalResult::True => RuleResult::Pass,
        OvalResult::False => RuleResult::Fail,
        OvalResult::Error => RuleResult::Error,
        OvalResult::Unknown => RuleResult::Unknown,
        OvalResult::NotEvaluated => RuleResult::NotChecked,
        OvalResult::NotApplicable => RuleResult::NotApplicable,
    }
}

fn run_check(
    check: &CheckRef,
    effective: &Effective,
    source: &dyn OvalSource,
    system: &dyn System,
) -> (RuleResult, Vec<String>) {
    let (Some(href), Some(def_id)) = (check.href.as_deref(), check.name.as_deref()) else {
        return (
            RuleResult::NotChecked,
            vec!["the OVAL check has no reference".to_string()],
        );
    };
    let Some(oval) = source.oval_for(href) else {
        return (
            RuleResult::Error,
            vec![format!("OVAL content '{href}' was not found")],
        );
    };
    // check-export: XCCDF value -> OVAL external variable
    let mut externals: HashMap<String, Vec<String>> = HashMap::new();
    for (value_id, export_name) in &check.exports {
        if let Some(v) = effective.values.get(value_id) {
            externals
                .entry(export_name.clone())
                .or_default()
                .push(v.clone());
        }
    }
    let out = Evaluator::new(&oval, system, externals).evaluate_definition(def_id);
    let mut messages = out.messages;
    messages.truncate(MAX_MESSAGES);
    (from_oval(out.result), messages)
}

/// Runs every selected rule of `effective` against `system`.
///
/// `progress` is called after each rule; return `false` from it to cancel. A cancelled scan
/// is returned with `complete == false`. Errors in one rule never stop the scan.
pub fn scan(
    benchmark: &Benchmark,
    profile_id: &str,
    effective: &Effective,
    source: &dyn OvalSource,
    system: &dyn System,
    progress: &mut dyn FnMut(Progress) -> bool,
) -> ScanReport {
    let started = utc_now_iso();
    let by_id: HashMap<&str, &scap_parser::Rule> =
        benchmark.rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let selected: Vec<_> = effective.rules.iter().filter(|r| r.selected).collect();
    let total = selected.len();
    let mut outcomes = Vec::with_capacity(total);
    let mut complete = true;
    for (i, er) in selected.iter().enumerate() {
        let rule = by_id.get(er.id.as_str());
        let (result, messages) = match rule {
            None => (
                RuleResult::Error,
                vec!["rule not found in the benchmark".to_string()],
            ),
            Some(rule) => match rule
                .checks
                .iter()
                .find(|c| c.system.as_deref() == Some(OVAL_SYSTEM))
            {
                Some(check) => run_check(check, effective, source, system),
                None => {
                    let what = rule
                        .checks
                        .iter()
                        .find_map(|c| c.system.clone())
                        .map_or_else(
                            || "the rule has no automated check".to_string(),
                            |s| format!("check system '{s}' is not supported"),
                        );
                    (RuleResult::NotChecked, vec![what])
                }
            },
        };
        outcomes.push(RuleOutcome {
            rule_id: er.id.clone(),
            title: rule.and_then(|r| r.title.clone()),
            severity: er.severity.clone(),
            result,
            messages,
        });
        let keep_going = progress(Progress {
            done: i + 1,
            total,
            rule_id: er.id.clone(),
            result,
        });
        if !keep_going && i + 1 < total {
            complete = false;
            break;
        }
    }
    ScanReport {
        benchmark_id: benchmark.id.clone(),
        profile_id: profile_id.to_string(),
        started,
        finished: utc_now_iso(),
        complete,
        outcomes,
    }
}
