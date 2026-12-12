// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! XCCDF 1.1/1.2 Benchmark parsing and semantic validation.

use std::collections::{BTreeMap, HashMap, HashSet};

use xml_hardened::roxmltree::Node;

use crate::diag::{Diagnostics, Severity};
use crate::model::{
    Benchmark, CheckRef, Group, IdRef, Profile, RefineRule, RefineValue, Rule, Select, SetValue,
    Tailoring, Value,
};

pub(crate) const NS_XCCDF_12: &str = "http://checklists.nist.gov/xccdf/1.2";
pub(crate) const NS_XCCDF_11: &str = "http://checklists.nist.gov/xccdf/1.1";

/// Deepest group nesting we will recurse into (recursion is bounded, never unbounded).
const MAX_GROUP_DEPTH: usize = 256;

// Valid XCCDF children that carry descriptive text only.
const DESCRIPTIVE: &[&str] = &[
    "status",
    "dc-status",
    "description",
    "notice",
    "front-matter",
    "rear-matter",
    "reference",
    "plain-text",
    "platform",
    "version",
    "metadata",
    "model",
    "warning",
    "question",
    "rationale",
    "ident",
    "fixtext",
    "fix",
    "profile-note",
    "title",
];

// Valid XCCDF elements that carry semantics NextSCAP does not interpret yet.
const NOT_INTERPRETED: &[&str] = &[
    "complex-check",
    "set-complex-value",
    "requires",
    "conflicts",
    "impact-metric",
    "TestResult",
    "signature",
    "choices",
    "match",
    "lower-bound",
    "upper-bound",
    "source",
    "refine-profile",
];

pub(crate) fn is_xccdf(node: Node<'_, '_>) -> bool {
    matches!(
        node.tag_name().namespace(),
        Some(NS_XCCDF_12) | Some(NS_XCCDF_11)
    )
}

pub(crate) fn name<'a>(node: Node<'a, '_>) -> &'a str {
    node.tag_name().name()
}

pub(crate) fn elements<'a, 'i>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(Node::is_element)
}

pub(crate) fn attr(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.attribute(name).map(str::to_string)
}

/// Collapses whitespace in the concatenated text of a node.
pub(crate) fn text_of(node: Node<'_, '_>) -> String {
    let mut out = String::new();
    for d in node.descendants().filter(Node::is_text) {
        if let Some(t) = d.text() {
            out.push_str(t);
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn title_of(node: Node<'_, '_>) -> Option<String> {
    elements(node)
        .find(|c| is_xccdf(*c) && name(*c) == "title")
        .map(text_of)
        .filter(|t| !t.is_empty())
}

fn parse_bool(s: Option<&str>, default: bool) -> bool {
    match s {
        Some("true" | "1") => true,
        Some("false" | "0") => false,
        _ => default,
    }
}

/// Tracks valid-but-uninterpreted elements for an aggregated report.
#[derive(Default)]
pub(crate) struct Cx {
    pub(crate) diags: Diagnostics,
    pub(crate) not_interpreted: BTreeMap<String, usize>,
}

impl Cx {
    pub(crate) fn finish(&mut self) {
        let items: Vec<(String, usize)> = std::mem::take(&mut self.not_interpreted)
            .into_iter()
            .collect();
        for (n, count) in items {
            self.diags.push(
                Severity::Info,
                "XCCDF-NOT-INTERPRETED",
                format!("{count} <{n}> element(s) are valid XCCDF but not interpreted yet"),
                None,
            );
        }
    }
}

fn check_children(node: Node<'_, '_>, structural: &[&str], cx: &mut Cx) {
    for c in elements(node) {
        if !is_xccdf(c) {
            continue;
        }
        let n = name(c);
        if structural.contains(&n) || DESCRIPTIVE.contains(&n) {
            continue;
        }
        if NOT_INTERPRETED.contains(&n) {
            *cx.not_interpreted.entry(n.to_string()).or_insert(0) += 1;
        } else {
            cx.diags.push(
                Severity::Warning,
                "XCCDF-UNKNOWN-ELEMENT",
                format!("unknown XCCDF element <{n}> inside <{}>", name(node)),
                Some(c.range()),
            );
        }
    }
}

fn required_id(node: Node<'_, '_>, cx: &mut Cx) -> Option<String> {
    match node.attribute("id") {
        Some(id) if !id.is_empty() => Some(id.to_string()),
        _ => {
            cx.diags.push(
                Severity::Error,
                "XCCDF-MISSING-ID",
                format!("<{}> without id attribute", name(node)),
                Some(node.range()),
            );
            None
        }
    }
}

pub(crate) fn parse_benchmark(node: Node<'_, '_>, cx: &mut Cx) -> Benchmark {
    let mut b = Benchmark {
        id: node.attribute("id").unwrap_or_default().to_string(),
        title: title_of(node),
        version: elements(node)
            .find(|c| is_xccdf(*c) && name(*c) == "version")
            .map(text_of),
        profiles: Vec::new(),
        groups: Vec::new(),
        rules: Vec::new(),
        values: Vec::new(),
        range: node.range(),
    };
    if b.id.is_empty() {
        cx.diags.push(
            Severity::Error,
            "XCCDF-MISSING-ID",
            "<Benchmark> without id attribute",
            Some(node.range()),
        );
    }
    check_children(node, &["Profile", "Value", "Group", "Rule"], cx);
    for child in elements(node).filter(|c| is_xccdf(*c)) {
        match name(child) {
            "Profile" => parse_profile(child, &mut b, cx),
            "Value" => parse_value(child, &mut b, cx),
            "Group" => parse_group(child, None, &mut b, cx, 0),
            "Rule" => parse_rule(child, None, &mut b, cx),
            _ => {}
        }
    }
    b
}

fn parse_group(
    node: Node<'_, '_>,
    parent: Option<&str>,
    b: &mut Benchmark,
    cx: &mut Cx,
    depth: usize,
) {
    if depth >= MAX_GROUP_DEPTH {
        cx.diags.push(
            Severity::Error,
            "XCCDF-GROUP-TOO-DEEP",
            format!("group nesting exceeds {MAX_GROUP_DEPTH}"),
            Some(node.range()),
        );
        return;
    }
    check_children(node, &["Value", "Group", "Rule"], cx);
    let Some(id) = required_id(node, cx) else {
        return;
    };
    b.groups.push(Group {
        id: id.clone(),
        title: title_of(node),
        parent: parent.map(str::to_string),
        selected: parse_bool(node.attribute("selected"), true),
        range: node.range(),
    });
    for child in elements(node).filter(|c| is_xccdf(*c)) {
        match name(child) {
            "Value" => parse_value(child, b, cx),
            "Group" => parse_group(child, Some(&id), b, cx, depth + 1),
            "Rule" => parse_rule(child, Some(&id), b, cx),
            _ => {}
        }
    }
}

fn parse_rule(node: Node<'_, '_>, parent: Option<&str>, b: &mut Benchmark, cx: &mut Cx) {
    check_children(node, &["check"], cx);
    let Some(id) = required_id(node, cx) else {
        return;
    };
    let mut checks = Vec::new();
    for c in elements(node).filter(|c| is_xccdf(*c) && name(*c) == "check") {
        let system = attr(c, "system");
        let exports: Vec<(String, String)> = elements(c)
            .filter(|r| is_xccdf(*r) && name(*r) == "check-export")
            .filter_map(|r| Some((attr(r, "value-id")?, attr(r, "export-name")?)))
            .collect();
        let mut pushed = false;
        for r in elements(c).filter(|r| is_xccdf(*r) && name(*r) == "check-content-ref") {
            checks.push(CheckRef {
                system: system.clone(),
                href: attr(r, "href"),
                name: attr(r, "name"),
                inline: false,
                exports: exports.clone(),
            });
            pushed = true;
        }
        if elements(c).any(|r| is_xccdf(r) && name(r) == "check-content") {
            checks.push(CheckRef {
                system: system.clone(),
                href: None,
                name: None,
                inline: true,
                exports: exports.clone(),
            });
            pushed = true;
        }
        if !pushed {
            checks.push(CheckRef {
                system,
                href: None,
                name: None,
                inline: false,
                exports,
            });
        }
    }
    b.rules.push(Rule {
        id,
        title: title_of(node),
        severity: attr(node, "severity"),
        selected: parse_bool(node.attribute("selected"), true),
        parent: parent.map(str::to_string),
        checks,
        range: node.range(),
    });
}

fn parse_value(node: Node<'_, '_>, b: &mut Benchmark, cx: &mut Cx) {
    check_children(node, &["value", "default"], cx);
    let Some(id) = required_id(node, cx) else {
        return;
    };
    let mut default = None;
    let mut options = Vec::new();
    for c in elements(node).filter(|c| is_xccdf(*c)) {
        match name(c) {
            "default" => default = Some(text_of(c)),
            "value" => options.push((attr(c, "selector"), text_of(c))),
            _ => {}
        }
    }
    b.values.push(Value {
        id,
        title: title_of(node),
        value_type: node.attribute("type").unwrap_or("string").to_string(),
        default,
        options,
        range: node.range(),
    });
}

fn idref_of(node: Node<'_, '_>, cx: &mut Cx) -> Option<IdRef> {
    match node.attribute("idref") {
        Some(r) if !r.is_empty() => Some(IdRef {
            idref: r.to_string(),
            range: node.range(),
        }),
        _ => {
            cx.diags.push(
                Severity::Error,
                "XCCDF-MISSING-IDREF",
                format!("<{}> without idref attribute", name(node)),
                Some(node.range()),
            );
            None
        }
    }
}

fn parse_profile(node: Node<'_, '_>, b: &mut Benchmark, cx: &mut Cx) {
    if let Some(p) = parse_profile_node(node, cx) {
        b.profiles.push(p);
    }
}

pub(crate) fn parse_profile_node(node: Node<'_, '_>, cx: &mut Cx) -> Option<Profile> {
    check_children(
        node,
        &["select", "set-value", "refine-value", "refine-rule"],
        cx,
    );
    let id = required_id(node, cx)?;
    let mut p = Profile {
        id,
        title: title_of(node),
        description: elements(node)
            .find(|c| is_xccdf(*c) && name(*c) == "description")
            .map(text_of)
            .filter(|t| !t.is_empty()),
        extends: attr(node, "extends"),
        is_abstract: parse_bool(node.attribute("abstract"), false),
        selects: Vec::new(),
        set_values: Vec::new(),
        refine_values: Vec::new(),
        refine_rules: Vec::new(),
        range: node.range(),
    };
    for c in elements(node).filter(|c| is_xccdf(*c)) {
        match name(c) {
            "select" => {
                if let Some(target) = idref_of(c, cx) {
                    p.selects.push(Select {
                        target,
                        selected: parse_bool(c.attribute("selected"), true),
                    });
                }
            }
            "set-value" => {
                if let Some(target) = idref_of(c, cx) {
                    p.set_values.push(SetValue {
                        target,
                        value: text_of(c),
                    });
                }
            }
            "refine-value" => {
                if let Some(target) = idref_of(c, cx) {
                    p.refine_values.push(RefineValue {
                        target,
                        selector: attr(c, "selector"),
                    });
                }
            }
            "refine-rule" => {
                if let Some(target) = idref_of(c, cx) {
                    p.refine_rules.push(RefineRule {
                        target,
                        severity: attr(c, "severity"),
                        weight: attr(c, "weight"),
                        selector: attr(c, "selector"),
                    });
                }
            }
            _ => {}
        }
    }
    Some(p)
}

pub(crate) fn parse_tailoring(node: Node<'_, '_>, cx: &mut Cx) -> Tailoring {
    check_children(node, &["benchmark", "Profile"], cx);
    let mut t = Tailoring {
        id: node.attribute("id").unwrap_or_default().to_string(),
        benchmark_href: None,
        version: None,
        version_time: None,
        profiles: Vec::new(),
        range: node.range(),
    };
    if t.id.is_empty() {
        cx.diags.push(
            Severity::Error,
            "XCCDF-MISSING-ID",
            "<Tailoring> without id attribute",
            Some(node.range()),
        );
    }
    for c in elements(node).filter(|c| is_xccdf(*c)) {
        match name(c) {
            "benchmark" => t.benchmark_href = attr(c, "href"),
            "version" => {
                t.version = Some(text_of(c));
                t.version_time = attr(c, "time");
            }
            "Profile" => {
                if let Some(p) = parse_profile_node(c, cx) {
                    t.profiles.push(p);
                }
            }
            _ => {}
        }
    }
    let mut seen = HashSet::new();
    for p in &t.profiles {
        if !seen.insert(p.id.as_str()) {
            cx.diags.push(
                Severity::Error,
                "XCCDF-DUPLICATE-ID",
                format!("duplicate profile id '{}' in tailoring", p.id),
                Some(p.range.clone()),
            );
        }
    }
    t
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Rule,
    Group,
    Value,
    Profile,
}

/// Semantic checks: unique ids, resolvable references, profile inheritance.
pub(crate) fn validate_benchmark(b: &Benchmark, cx: &mut Cx) {
    let mut kinds: HashMap<&str, Kind> = HashMap::new();

    let all = b
        .rules
        .iter()
        .map(|r| (r.id.as_str(), Kind::Rule, &r.range))
        .chain(
            b.groups
                .iter()
                .map(|g| (g.id.as_str(), Kind::Group, &g.range)),
        )
        .chain(
            b.values
                .iter()
                .map(|v| (v.id.as_str(), Kind::Value, &v.range)),
        )
        .chain(
            b.profiles
                .iter()
                .map(|p| (p.id.as_str(), Kind::Profile, &p.range)),
        );
    for (id, kind, range) in all {
        if kinds.insert(id, kind).is_some() {
            cx.diags.push(
                Severity::Error,
                "XCCDF-DUPLICATE-ID",
                format!("duplicate id '{id}'"),
                Some(range.clone()),
            );
        }
    }

    for p in &b.profiles {
        let check = |target: &IdRef, allowed: &[Kind], what: &str, cx: &mut Cx| match kinds
            .get(target.idref.as_str())
        {
            None => cx.diags.push(
                Severity::Error,
                "XCCDF-DANGLING-IDREF",
                format!(
                    "profile '{}': {what} references unknown id '{}'",
                    p.id, target.idref
                ),
                Some(target.range.clone()),
            ),
            Some(k) if !allowed.contains(k) => cx.diags.push(
                Severity::Error,
                "XCCDF-WRONG-IDREF-KIND",
                format!(
                    "profile '{}': {what} references '{}' which is the wrong kind of item",
                    p.id, target.idref
                ),
                Some(target.range.clone()),
            ),
            Some(_) => {}
        };
        for s in &p.selects {
            check(&s.target, &[Kind::Rule, Kind::Group], "select", cx);
        }
        for r in &p.refine_rules {
            check(&r.target, &[Kind::Rule, Kind::Group], "refine-rule", cx);
        }
        for v in &p.set_values {
            check(&v.target, &[Kind::Value], "set-value", cx);
        }
        for v in &p.refine_values {
            check(&v.target, &[Kind::Value], "refine-value", cx);
        }
    }

    // Inheritance: extends must exist, be a profile, and not form a cycle.
    let profile_ids: HashMap<&str, &Profile> =
        b.profiles.iter().map(|p| (p.id.as_str(), p)).collect();
    for p in &b.profiles {
        let Some(first) = p.extends.as_deref() else {
            continue;
        };
        if !profile_ids.contains_key(first) {
            cx.diags.push(
                Severity::Error,
                "XCCDF-EXTENDS-MISSING",
                format!("profile '{}' extends unknown profile '{first}'", p.id),
                Some(p.range.clone()),
            );
            continue;
        }
        let mut seen: HashSet<&str> = HashSet::new();
        seen.insert(p.id.as_str());
        let mut cur = Some(first);
        while let Some(id) = cur {
            if !seen.insert(id) {
                cx.diags.push(
                    Severity::Error,
                    "XCCDF-EXTENDS-CYCLE",
                    format!("profile '{}' is part of an inheritance cycle", p.id),
                    Some(p.range.clone()),
                );
                break;
            }
            cur = profile_ids.get(id).and_then(|q| q.extends.as_deref());
        }
    }
}
