// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! SCAP source DataStream collection parsing and reference validation.

use std::collections::HashSet;

use xml_hardened::roxmltree::Node;

use crate::diag::Severity;
use crate::model::{
    Component, ComponentContent, ComponentRef, CpeSummary, DataStream, DataStreamCollection,
    OvalSummary,
};
use crate::xccdf::{self, Cx, attr, elements, name, text_of};

pub(crate) const NS_DS: &str = "http://scap.nist.gov/schema/scap/source/1.2";
pub(crate) const NS_OVAL_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5";
pub(crate) const NS_CPE_DICT: &str = "http://cpe.mitre.org/dictionary/2.0";
const NS_XLINK: &str = "http://www.w3.org/1999/xlink";
const NS_CATALOG: &str = "urn:oasis:names:tc:entity:xmlns:xml:catalog";

fn in_ns(node: Node<'_, '_>, ns: &str) -> bool {
    node.tag_name().namespace() == Some(ns)
}

fn summarize_oval(root: Node<'_, '_>) -> OvalSummary {
    let mut s = OvalSummary {
        model: std::sync::Arc::new(oval_engine::parse_oval(root)),
        ..OvalSummary::default()
    };
    for section in elements(root).filter(|c| in_ns(*c, NS_OVAL_DEF)) {
        let count = elements(section).count();
        match name(section) {
            "definitions" => s.definitions = count,
            "tests" => s.tests = count,
            "objects" => s.objects = count,
            "states" => s.states = count,
            "variables" => s.variables = count,
            _ => {}
        }
    }
    s.schema_version = elements(root)
        .find(|c| name(*c) == "generator")
        .and_then(|g| elements(g).find(|c| name(*c) == "schema_version"))
        .map(text_of);
    s
}

pub(crate) fn summarize_cpe(root: Node<'_, '_>) -> CpeSummary {
    CpeSummary {
        items: elements(root)
            .filter(|c| in_ns(*c, NS_CPE_DICT) && name(*c) == "cpe-item")
            .count(),
    }
}

pub(crate) fn parse_oval_root(root: Node<'_, '_>) -> OvalSummary {
    summarize_oval(root)
}

fn parse_component(node: Node<'_, '_>, cx: &mut Cx) -> Option<Component> {
    let Some(id) = node.attribute("id").filter(|i| !i.is_empty()) else {
        cx.diags.push(
            Severity::Error,
            "DS-COMPONENT-MISSING-ID",
            "<component> without id",
            Some(node.range()),
        );
        return None;
    };
    let content = match elements(node).next() {
        None => {
            cx.diags.push(
                Severity::Error,
                "DS-COMPONENT-EMPTY",
                format!("component '{id}' has no content"),
                Some(node.range()),
            );
            ComponentContent::Other {
                root: String::new(),
            }
        }
        Some(root) if xccdf::is_xccdf(root) && name(root) == "Benchmark" => {
            let b = xccdf::parse_benchmark(root, cx);
            xccdf::validate_benchmark(&b, cx);
            ComponentContent::Xccdf(Box::new(b))
        }
        Some(root) if in_ns(root, NS_OVAL_DEF) && name(root) == "oval_definitions" => {
            ComponentContent::Oval(summarize_oval(root))
        }
        Some(root) if in_ns(root, NS_CPE_DICT) && name(root) == "cpe-list" => {
            ComponentContent::Cpe(summarize_cpe(root))
        }
        Some(root) => ComponentContent::Other {
            root: name(root).to_string(),
        },
    };
    Some(Component {
        id: id.to_string(),
        content,
        range: node.range(),
    })
}

fn parse_refs(section: Node<'_, '_>, cx: &mut Cx) -> Vec<ComponentRef> {
    let mut out = Vec::new();
    for r in elements(section).filter(|c| in_ns(*c, NS_DS) && name(*c) == "component-ref") {
        let id = attr(r, "id").unwrap_or_default();
        let href = r
            .attribute((NS_XLINK, "href"))
            .unwrap_or_default()
            .to_string();
        if id.is_empty() || href.is_empty() {
            cx.diags.push(
                Severity::Error,
                "DS-COMPONENT-REF-INCOMPLETE",
                "<component-ref> needs both id and xlink:href",
                Some(r.range()),
            );
            continue;
        }
        let mut catalog = Vec::new();
        for cat in elements(r).filter(|c| in_ns(*c, NS_CATALOG) && name(*c) == "catalog") {
            for u in elements(cat).filter(|c| in_ns(*c, NS_CATALOG) && name(*c) == "uri") {
                if let (Some(n), Some(uri)) = (attr(u, "name"), attr(u, "uri")) {
                    catalog.push((n, uri));
                }
            }
        }
        out.push(ComponentRef {
            id,
            href,
            catalog,
            range: r.range(),
        });
    }
    out
}

fn parse_data_stream(node: Node<'_, '_>, cx: &mut Cx) -> Option<DataStream> {
    let Some(id) = node.attribute("id").filter(|i| !i.is_empty()) else {
        cx.diags.push(
            Severity::Error,
            "DS-STREAM-MISSING-ID",
            "<data-stream> without id",
            Some(node.range()),
        );
        return None;
    };
    let mut ds = DataStream {
        id: id.to_string(),
        scap_version: attr(node, "scap-version"),
        use_case: attr(node, "use-case"),
        dictionaries: Vec::new(),
        checklists: Vec::new(),
        checks: Vec::new(),
        range: node.range(),
    };
    for section in elements(node).filter(|c| in_ns(*c, NS_DS)) {
        match name(section) {
            "dictionaries" => ds.dictionaries = parse_refs(section, cx),
            "checklists" => ds.checklists = parse_refs(section, cx),
            "checks" => ds.checks = parse_refs(section, cx),
            _ => {}
        }
    }
    Some(ds)
}

pub(crate) fn parse_collection(root: Node<'_, '_>, cx: &mut Cx) -> DataStreamCollection {
    let mut c = DataStreamCollection {
        id: attr(root, "id"),
        data_streams: Vec::new(),
        components: Vec::new(),
    };
    for child in elements(root).filter(|n| in_ns(*n, NS_DS)) {
        match name(child) {
            "data-stream" => {
                if let Some(ds) = parse_data_stream(child, cx) {
                    c.data_streams.push(ds);
                }
            }
            "component" => {
                if let Some(comp) = parse_component(child, cx) {
                    c.components.push(comp);
                }
            }
            // Extended components (e.g. SCE scripts) are tracked so references to
            // them resolve, but their content is not interpreted.
            "extended-component" => match child.attribute("id").filter(|i| !i.is_empty()) {
                Some(id) => c.components.push(Component {
                    id: id.to_string(),
                    content: ComponentContent::Other {
                        root: "extended-component".to_string(),
                    },
                    range: child.range(),
                }),
                None => cx.diags.push(
                    Severity::Error,
                    "DS-COMPONENT-MISSING-ID",
                    "<extended-component> without id",
                    Some(child.range()),
                ),
            },
            _ => {}
        }
    }
    validate_collection(&c, cx);
    c
}

fn validate_collection(c: &DataStreamCollection, cx: &mut Cx) {
    let mut ids: HashSet<&str> = HashSet::new();
    for comp in &c.components {
        if !ids.insert(comp.id.as_str()) {
            cx.diags.push(
                Severity::Error,
                "DS-DUPLICATE-COMPONENT",
                format!("duplicate component id '{}'", comp.id),
                Some(comp.range.clone()),
            );
        }
    }
    let ref_ids: HashSet<&str> = c
        .data_streams
        .iter()
        .flat_map(|ds| {
            ds.dictionaries
                .iter()
                .chain(&ds.checklists)
                .chain(&ds.checks)
        })
        .map(|r| r.id.as_str())
        .collect();
    let mut catalog_names: HashSet<&str> = HashSet::new();
    for ds in &c.data_streams {
        for r in ds
            .dictionaries
            .iter()
            .chain(&ds.checklists)
            .chain(&ds.checks)
        {
            let target = r.href.strip_prefix('#');
            match target {
                Some(t) if ids.contains(t) => {}
                Some(t) => cx.diags.push(
                    Severity::Error,
                    "DS-DANGLING-COMPONENT-REF",
                    format!(
                        "data-stream '{}': component-ref '{}' points to missing component '{t}'",
                        ds.id, r.id
                    ),
                    Some(r.range.clone()),
                ),
                None => cx.diags.push(
                    Severity::Warning,
                    "DS-EXTERNAL-COMPONENT-REF",
                    format!(
                        "data-stream '{}': component-ref '{}' uses non-local href '{}' (never fetched)",
                        ds.id, r.id, r.href
                    ),
                    Some(r.range.clone()),
                ),
            }
            for (n, uri) in &r.catalog {
                catalog_names.insert(n.as_str());
                match uri.strip_prefix('#') {
                    Some(t) if !ref_ids.contains(t) => {
                        cx.diags.push(
                            Severity::Error,
                            "DS-DANGLING-CATALOG-URI",
                            format!("catalog entry '{n}' points to missing component-ref '{t}'"),
                            Some(r.range.clone()),
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    // Rule check hrefs should be resolvable through a catalog entry.
    let mut unresolved = 0usize;
    let mut first: Option<(String, std::ops::Range<usize>)> = None;
    for comp in &c.components {
        if let ComponentContent::Xccdf(b) = &comp.content {
            for r in &b.rules {
                for chk in &r.checks {
                    if let Some(h) = chk.href.as_deref().filter(|h| !h.is_empty())
                        && !h.starts_with('#')
                        && !catalog_names.contains(h)
                    {
                        unresolved += 1;
                        first.get_or_insert_with(|| (h.to_string(), r.range.clone()));
                    }
                }
            }
        }
    }
    if let Some((h, range)) = first {
        cx.diags.push(
            Severity::Warning,
            "DS-UNRESOLVED-CHECK-HREF",
            format!(
                "{unresolved} rule check(s) reference content not resolvable through a catalog (first: '{h}')"
            ),
            Some(range),
        );
    }
}
