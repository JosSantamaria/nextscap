// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Scan results and their XCCDF representation.

use std::fmt::Write as _;

/// XCCDF rule result values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleResult {
    /// The rule's check holds.
    Pass,
    /// The rule's check does not hold.
    Fail,
    /// Checking failed.
    Error,
    /// Could not be determined (unsupported probe or feature).
    Unknown,
    /// Not applicable to this system.
    NotApplicable,
    /// No check could be run (no automated check, or a check system we do not run).
    NotChecked,
}

impl RuleResult {
    /// The XCCDF token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RuleResult::Pass => "pass",
            RuleResult::Fail => "fail",
            RuleResult::Error => "error",
            RuleResult::Unknown => "unknown",
            RuleResult::NotApplicable => "notapplicable",
            RuleResult::NotChecked => "notchecked",
        }
    }
}

/// Outcome of one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOutcome {
    /// Rule id.
    pub rule_id: String,
    /// Rule title.
    pub title: Option<String>,
    /// Severity (after profile refinements).
    pub severity: Option<String>,
    /// Result.
    pub result: RuleResult,
    /// Why, for anything that is not a plain pass or fail.
    pub messages: Vec<String>,
}

/// A finished scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    /// Benchmark id.
    pub benchmark_id: String,
    /// Profile id.
    pub profile_id: String,
    /// Start time (`xs:dateTime`, UTC).
    pub started: String,
    /// End time.
    pub finished: String,
    /// False when the scan was cancelled before every selected rule ran. Partial results are
    /// for viewing only and are not written as an XCCDF results file.
    pub complete: bool,
    /// Selected rules, in benchmark order.
    pub outcomes: Vec<RuleOutcome>,
}

impl ScanReport {
    /// How many rules ended with `result`.
    #[must_use]
    pub fn count(&self, result: RuleResult) -> usize {
        self.outcomes.iter().filter(|o| o.result == result).count()
    }

    /// XCCDF default score: passes over everything that was counted, 0 to 100. `None` when no
    /// rule counted (nothing to score).
    #[must_use]
    pub fn score(&self) -> Option<f64> {
        let counted = self.count(RuleResult::Pass)
            + self.count(RuleResult::Fail)
            + self.count(RuleResult::Error)
            + self.count(RuleResult::Unknown);
        (counted > 0).then(|| self.count(RuleResult::Pass) as f64 * 100.0 / counted as f64)
    }

    /// True if any rule failed, errored or could not be determined.
    #[must_use]
    pub fn has_problems(&self) -> bool {
        self.count(RuleResult::Fail)
            + self.count(RuleResult::Error)
            + self.count(RuleResult::Unknown)
            > 0
    }
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars().filter(|c| is_xml_char(*c)) {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            _ => o.push(c),
        }
    }
    o
}

/// Writes the results as an XCCDF 1.2 document: a results-only `Benchmark` holding one
/// `TestResult`. `benchmark_href` names the content that was scanned and `target` the machine.
#[must_use]
pub fn to_results_xml(report: &ScanReport, benchmark_href: &str, target: &str) -> String {
    let mut x = String::new();
    x.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        x,
        "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.2\" id=\"{}\" resolved=\"1\">",
        esc(&report.benchmark_id)
    );
    x.push_str(
        "  <status>incomplete</status>\n  <title>Scan results</title>\n  <version>1</version>\n",
    );
    let _ = writeln!(
        x,
        "  <TestResult id=\"xccdf_nextscap_testresult_{}\" start-time=\"{}\" end-time=\"{}\" version=\"1\">",
        esc(&report.profile_id),
        esc(&report.started),
        esc(&report.finished)
    );
    let _ = writeln!(x, "    <benchmark href=\"{}\"/>", esc(benchmark_href));
    x.push_str("    <title>NextSCAP scan</title>\n");
    let _ = writeln!(x, "    <profile idref=\"{}\"/>", esc(&report.profile_id));
    let _ = writeln!(x, "    <target>{}</target>", esc(target));
    for o in &report.outcomes {
        let _ = write!(
            x,
            "    <rule-result idref=\"{}\" time=\"{}\"",
            esc(&o.rule_id),
            esc(&report.finished)
        );
        if let Some(s) = &o.severity {
            let _ = write!(x, " severity=\"{}\"", esc(s));
        }
        x.push_str(">\n");
        let _ = writeln!(x, "      <result>{}</result>", o.result.as_str());
        for m in &o.messages {
            let _ = writeln!(x, "      <message severity=\"info\">{}</message>", esc(m));
        }
        x.push_str("    </rule-result>\n");
    }
    if let Some(score) = report.score() {
        let _ = writeln!(
            x,
            "    <score system=\"urn:xccdf:scoring:default\" maximum=\"100.0\">{score:.6}</score>"
        );
    }
    x.push_str("  </TestResult>\n</Benchmark>\n");
    x
}
