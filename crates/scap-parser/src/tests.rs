// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const MINI: &str = include_str!("../../../content/samples/mini-datastream.xml");

fn parse(s: &str) -> Result<Parsed<ScapDocument>, ScapError> {
    parse_document(s.as_bytes(), &Limits::default())
}

fn codes(p: &Parsed<ScapDocument>) -> Vec<&'static str> {
    p.diagnostics.items().iter().map(|d| d.code).collect()
}

fn benchmark(p: &Parsed<ScapDocument>) -> &Benchmark {
    match &p.value {
        ScapDocument::Xccdf(b) => b,
        other => panic!("expected benchmark, got {other:?}"),
    }
}

fn xccdf(body: &str) -> String {
    format!(r#"<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b">{body}</Benchmark>"#)
}

#[test]
fn mini_datastream_is_valid_and_complete() {
    let p = parse(MINI).unwrap();
    assert!(
        !p.diagnostics.has_errors(),
        "unexpected: {:?}",
        p.diagnostics.items()
    );
    let ScapDocument::DataStream(c) = &p.value else {
        panic!("not a datastream");
    };
    assert_eq!(c.data_streams.len(), 1);
    assert_eq!(c.data_streams[0].scap_version.as_deref(), Some("1.3"));
    let ComponentContent::Xccdf(b) = &c.component("mini_comp_xccdf").unwrap().content else {
        panic!("no benchmark");
    };
    assert_eq!(b.profiles.len(), 2);
    assert_eq!(b.rules.len(), 1);
    assert_eq!(
        b.rules[0].parent.as_deref(),
        Some("xccdf_example_group_ssh")
    );
    assert!(!b.rules[0].selected);
    assert_eq!(
        b.rules[0].checks[0].name.as_deref(),
        Some("oval:example:def:1")
    );
    assert_eq!(b.values[0].default.as_deref(), Some("900"));
    let ComponentContent::Oval(o) = &c.component("mini_comp_oval").unwrap().content else {
        panic!("no oval");
    };
    assert_eq!(
        (o.definitions, o.schema_version.as_deref()),
        (1, Some("5.11"))
    );
}

#[test]
fn ranges_point_at_the_element_source() {
    let p = parse(MINI).unwrap();
    let ScapDocument::DataStream(c) = &p.value else {
        panic!()
    };
    let ComponentContent::Xccdf(b) = &c.component("mini_comp_xccdf").unwrap().content else {
        panic!()
    };
    let src = &MINI[b.rules[0].range.clone()];
    assert!(src.starts_with("<xccdf:Rule id=\"xccdf_example_rule_ssh_root\""));
    assert!(src.ends_with("</xccdf:Rule>"));
}

#[test]
fn dangling_select_is_an_error() {
    let x = xccdf(r#"<Profile id="p"><select idref="nope" selected="true"/></Profile>"#);
    let p = parse(&x).unwrap();
    assert!(codes(&p).contains(&"XCCDF-DANGLING-IDREF"));
}

#[test]
fn set_value_must_target_a_value() {
    let x = xccdf(r#"<Rule id="r"/><Profile id="p"><set-value idref="r">1</set-value></Profile>"#);
    let p = parse(&x).unwrap();
    assert!(codes(&p).contains(&"XCCDF-WRONG-IDREF-KIND"));
}

#[test]
fn duplicate_ids_are_reported() {
    let x = xccdf(r#"<Rule id="r"/><Group id="r"/>"#);
    assert!(codes(&parse(&x).unwrap()).contains(&"XCCDF-DUPLICATE-ID"));
}

#[test]
fn extends_missing_and_cycle() {
    let x = xccdf(r#"<Profile id="a" extends="zzz"/>"#);
    assert!(codes(&parse(&x).unwrap()).contains(&"XCCDF-EXTENDS-MISSING"));
    let x = xccdf(r#"<Profile id="a" extends="b"/><Profile id="b" extends="a"/>"#);
    assert!(codes(&parse(&x).unwrap()).contains(&"XCCDF-EXTENDS-CYCLE"));
    let x = xccdf(r#"<Profile id="self" extends="self"/>"#);
    assert!(codes(&parse(&x).unwrap()).contains(&"XCCDF-EXTENDS-CYCLE"));
}

#[test]
fn missing_ids_are_errors_and_items_are_skipped() {
    let x = xccdf(r"<Rule/><Group/>");
    let p = parse(&x).unwrap();
    assert_eq!(
        codes(&p)
            .iter()
            .filter(|c| **c == "XCCDF-MISSING-ID")
            .count(),
        2
    );
    assert!(benchmark(&p).rules.is_empty());
}

#[test]
fn not_interpreted_features_are_reported_not_hidden() {
    let x = xccdf(r#"<Rule id="r"><complex-check operator="AND"/></Rule>"#);
    let p = parse(&x).unwrap();
    assert!(codes(&p).contains(&"XCCDF-NOT-INTERPRETED"));
    assert!(!p.diagnostics.has_errors());
}

#[test]
fn unknown_xccdf_element_warns() {
    let x = xccdf(r#"<Rule id="r"><bogus/></Rule>"#);
    assert!(codes(&parse(&x).unwrap()).contains(&"XCCDF-UNKNOWN-ELEMENT"));
}

#[test]
fn dangling_component_ref_is_an_error() {
    let broken = MINI.replace("#mini_comp_oval", "#nowhere");
    let p = parse(&broken).unwrap();
    assert!(codes(&p).contains(&"DS-DANGLING-COMPONENT-REF"));
}

#[test]
fn unresolved_check_href_warns() {
    let broken = MINI.replace(
        r#"<cat:uri name="mini-oval.xml""#,
        r#"<cat:uri name="other.xml""#,
    );
    let p = parse(&broken).unwrap();
    assert!(codes(&p).contains(&"DS-UNRESOLVED-CHECK-HREF"));
}

#[test]
fn xccdf_11_namespace_is_accepted() {
    let x = r#"<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.1" id="b"><Rule id="r"/></Benchmark>"#;
    assert_eq!(benchmark(&parse(x).unwrap()).rules.len(), 1);
}

#[test]
fn unsupported_root_is_rejected() {
    assert!(matches!(
        parse("<html/>"),
        Err(ScapError::UnsupportedRoot { .. })
    ));
}

#[test]
fn hostile_xml_is_rejected_by_the_xml_layer() {
    let evil = r#"<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b">&e;</Benchmark>"#;
    assert_eq!(parse(evil), Err(ScapError::Xml(XmlError::DtdNotAllowed)));
}

#[test]
fn deep_group_nesting_is_bounded() {
    let limits = Limits {
        max_depth: 5_000,
        ..Limits::default()
    };
    let n = 400;
    let mut s = String::from(r#"<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b">"#);
    for i in 0..n {
        s.push_str(&format!(r#"<Group id="g{i}">"#));
    }
    for _ in 0..n {
        s.push_str("</Group>");
    }
    s.push_str("</Benchmark>");
    let p = parse_document(s.as_bytes(), &limits).unwrap();
    assert!(codes(&p).contains(&"XCCDF-GROUP-TOO-DEEP"));
}

/// Runs against real, externally downloaded content when `NEXTSCAP_FIXTURES`
/// points at a directory of `*-ds.xml` files. Skipped otherwise. Real content
/// is never committed (see docs/licensing/AUDIT.md).
#[test]
fn external_real_datastreams_parse_without_errors() {
    let Ok(dir) = std::env::var("NEXTSCAP_FIXTURES") else {
        eprintln!("NEXTSCAP_FIXTURES not set; skipping");
        return;
    };
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.to_string_lossy().ends_with("-ds.xml") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let p = parse_document(&bytes, &Limits::default()).unwrap();
        let errors: Vec<_> = p
            .diagnostics
            .items()
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{}: {errors:?}", path.display());
        seen += 1;
    }
    assert!(seen > 0, "no *-ds.xml files found");
}
