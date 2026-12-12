// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use scap_parser::{Benchmark, ComponentContent, ScapDocument, Severity, parse_document};
use xml_hardened::Limits;

use std::sync::Arc;

use super::*;

const BENCH: &str = r#"<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b">
  <Profile id="p_base">
    <title>Base</title>
    <select idref="r1" selected="true"/>
    <set-value idref="v_num">7</set-value>
    <refine-rule idref="r2" severity="high"/>
  </Profile>
  <Profile id="p_child" extends="p_base">
    <select idref="r2" selected="false"/>
  </Profile>
  <Value id="v_num" type="number"><default>5</default><value selector="strict">10</value></Value>
  <Value id="v_bool" type="boolean"><default>true</default></Value>
  <Value id="v_str" type="string"><default>x</default></Value>
  <Group id="g_a">
    <Rule id="r1" selected="false" severity="medium"/>
    <Rule id="r2" selected="true" severity="low"/>
  </Group>
  <Group id="g_off" selected="false">
    <Rule id="r3" selected="true"/>
  </Group>
</Benchmark>"#;

fn bench() -> Benchmark {
    match parse_document(BENCH.as_bytes(), &Limits::default())
        .unwrap()
        .value
    {
        ScapDocument::Xccdf(b) => *b,
        _ => panic!("not a benchmark"),
    }
}

fn rule<'a>(e: &'a Effective, id: &str) -> &'a EffectiveRule {
    e.rules.iter().find(|r| r.id == id).unwrap()
}

#[test]
fn resolves_base_profile() {
    let b = bench();
    let p = TailoredProfile::from(&b.profiles[0]);
    let e = resolve(&b, &p).unwrap();
    assert!(
        rule(&e, "r1").selected,
        "explicit select overrides default off"
    );
    assert!(rule(&e, "r2").selected);
    assert!(
        !rule(&e, "r3").selected,
        "deselected group switches its rules off"
    );
    assert_eq!(rule(&e, "r2").severity.as_deref(), Some("high"));
    assert_eq!(rule(&e, "r1").severity.as_deref(), Some("medium"));
    assert_eq!(e.values["v_num"], "7");
    assert_eq!(e.values["v_bool"], "true");
    assert_eq!(e.selected_count(), 2);
}

#[test]
fn child_inherits_and_overrides() {
    let b = bench();
    let p = TailoredProfile::from(&b.profiles[1]);
    let e = resolve(&b, &p).unwrap();
    assert!(rule(&e, "r1").selected, "inherited select");
    assert!(!rule(&e, "r2").selected, "child override");
    assert_eq!(
        rule(&e, "r2").severity.as_deref(),
        Some("high"),
        "inherited refine"
    );
    assert_eq!(e.values["v_num"], "7", "inherited set-value");
}

#[test]
fn group_selection_cascades_both_ways() {
    let b = bench();
    let mut p = TailoredProfile {
        id: "x".into(),
        extends: Some("p_base".into()),
        ..TailoredProfile::default()
    };
    p.selects.push(("g_off".into(), true));
    assert!(rule(&resolve(&b, &p).unwrap(), "r3").selected);
    p.selects.push(("g_a".into(), false));
    let e = resolve(&b, &p).unwrap();
    assert!(
        !rule(&e, "r1").selected,
        "group off beats explicit rule select"
    );
    assert!(!rule(&e, "r2").selected);
}

#[test]
fn refine_value_picks_the_selector_option() {
    let b = bench();
    let p = TailoredProfile {
        id: "x".into(),
        refine_values: vec![("v_num".into(), "strict".into())],
        ..TailoredProfile::default()
    };
    assert_eq!(resolve(&b, &p).unwrap().values["v_num"], "10");
    // an explicit set-value wins over a selector
    let p = TailoredProfile {
        set_values: vec![("v_num".into(), "99".into())],
        ..p
    };
    assert_eq!(resolve(&b, &p).unwrap().values["v_num"], "99");
}

#[test]
fn unknown_base_and_cycles_are_errors() {
    let b = bench();
    let p = TailoredProfile {
        id: "x".into(),
        extends: Some("nope".into()),
        ..TailoredProfile::default()
    };
    assert_eq!(
        resolve(&b, &p),
        Err(TailorError::UnknownProfile("nope".into()))
    );

    let cyclic = r#"<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b">
      <Profile id="a" extends="c"/><Profile id="c" extends="a"/></Benchmark>"#;
    let ScapDocument::Xccdf(cb) = parse_document(cyclic.as_bytes(), &Limits::default())
        .unwrap()
        .value
    else {
        panic!()
    };
    let p = TailoredProfile {
        id: "x".into(),
        extends: Some("a".into()),
        ..TailoredProfile::default()
    };
    assert!(matches!(
        resolve(&cb, &p),
        Err(TailorError::InheritanceCycle(_))
    ));
}

#[test]
fn session_rejects_invalid_operations_without_changing_state() {
    let b = bench();
    let mut s = Session::new_from_base(
        Arc::new(b.clone()),
        Some("p_base"),
        "xccdf_test_profile_custom",
    )
    .unwrap();
    assert_eq!(s.profile().extends.as_deref(), Some("p_base"));
    assert_eq!(s.profile().title.as_deref(), Some("Base (customized)"));
    let before = s.profile().clone();

    let bad = [
        Op::SetSelected {
            idref: "zzz".into(),
            selected: true,
        },
        Op::SetSelected {
            idref: "v_num".into(),
            selected: true,
        },
        Op::SetValue {
            idref: "r1".into(),
            value: "1".into(),
        },
        Op::SetValue {
            idref: "v_num".into(),
            value: "abc".into(),
        },
        Op::SetValue {
            idref: "v_num".into(),
            value: "NaN".into(),
        },
        Op::SetValue {
            idref: "v_bool".into(),
            value: "maybe".into(),
        },
        Op::SetValue {
            idref: "v_str".into(),
            value: "a\u{1}b".into(),
        },
        Op::SetSeverity {
            idref: "r1".into(),
            severity: Some("critical".into()),
        },
        Op::SetSeverity {
            idref: "v_num".into(),
            severity: Some("low".into()),
        },
        Op::SetId("1bad id".into()),
    ];
    for op in bad {
        assert!(s.apply(op.clone()).is_err(), "should reject {op:?}");
    }
    assert_eq!(s.profile(), &before);
    assert!(!s.can_undo());
}

#[test]
fn session_applies_edits_with_undo_and_redo() {
    let b = bench();
    let mut s = Session::new_from_base(Arc::new(b.clone()), Some("p_base"), "custom").unwrap();
    s.apply(Op::SetSelected {
        idref: "r3".into(),
        selected: true,
    })
    .unwrap();
    s.apply(Op::SetValue {
        idref: "v_num".into(),
        value: "12.5".into(),
    })
    .unwrap();
    s.apply(Op::SetSeverity {
        idref: "r1".into(),
        severity: Some("low".into()),
    })
    .unwrap();
    assert_eq!(s.profile().selects, vec![("r3".to_string(), true)]);
    assert_eq!(s.profile().refine_rules.len(), 1);

    // replacing, not duplicating
    s.apply(Op::SetValue {
        idref: "v_num".into(),
        value: "13".into(),
    })
    .unwrap();
    assert_eq!(
        s.profile().set_values,
        vec![("v_num".to_string(), "13".to_string())]
    );
    // no-op edits do not pollute history
    s.apply(Op::SetValue {
        idref: "v_num".into(),
        value: "13".into(),
    })
    .unwrap();

    s.undo().unwrap();
    assert_eq!(s.profile().set_values[0].1, "12.5");
    s.undo().unwrap();
    assert!(s.profile().refine_rules.is_empty(), "severity edit undone");
    s.redo().unwrap();
    assert!(s.can_redo());
    // a new edit clears the redo stack
    s.apply(Op::SetTitle(Some("New".into()))).unwrap();
    assert!(!s.can_redo());
    assert_eq!(s.redo(), Err(TailorError::NothingToRedo));

    // removing the only attribute of a refinement drops the refinement
    let mut s2 = Session::new_from_base(Arc::new(b.clone()), None, "c2").unwrap();
    s2.apply(Op::SetSeverity {
        idref: "r1".into(),
        severity: Some("low".into()),
    })
    .unwrap();
    s2.apply(Op::SetSeverity {
        idref: "r1".into(),
        severity: None,
    })
    .unwrap();
    assert!(s2.profile().refine_rules.is_empty());
    assert_eq!(
        Session::new_from_base(Arc::new(b.clone()), None, "c3")
            .unwrap()
            .undo(),
        Err(TailorError::NothingToUndo)
    );
}

#[test]
fn undo_restores_exact_previous_state() {
    let b = bench();
    let mut s = Session::new_from_base(Arc::new(b.clone()), Some("p_base"), "custom").unwrap();
    let start = s.profile().clone();
    s.apply(Op::SetSelected {
        idref: "r3".into(),
        selected: true,
    })
    .unwrap();
    s.apply(Op::ClearSelection { idref: "r3".into() }).unwrap();
    s.undo().unwrap();
    s.undo().unwrap();
    assert_eq!(s.profile(), &start);
}

#[test]
fn validate_reports_problems_in_external_profiles() {
    let b = bench();
    let p = TailoredProfile {
        id: "x".into(),
        extends: Some("missing".into()),
        selects: vec![("nope".into(), true), ("v_num".into(), true)],
        set_values: vec![("r1".into(), "1".into()), ("v_num".into(), "abc".into())],
        refine_rules: vec![RuleRefinement {
            idref: "r1".into(),
            severity: Some("bogus".into()),
            ..RuleRefinement::default()
        }],
        ..TailoredProfile::default()
    };
    let d = validate(&b, &p);
    let codes: Vec<_> = d.items().iter().map(|i| i.code).collect();
    for c in [
        "TAILOR-UNKNOWN-IDREF",
        "TAILOR-WRONG-KIND",
        "TAILOR-INVALID-VALUE",
        "TAILOR-INVALID-SEVERITY",
        "TAILOR-EXTENDS-MISSING",
    ] {
        assert!(codes.contains(&c), "missing {c}: {codes:?}");
    }
    assert!(d.has_errors());
    assert!(!validate(&b, &TailoredProfile::from(&b.profiles[1])).has_errors());
}

fn file(p: TailoredProfile) -> TailoringFile {
    TailoringFile {
        id: "xccdf_test_tailoring_1".into(),
        benchmark_href: Some("ds.xml".into()),
        version: "1".into(),
        version_time: "2026-12-12T00:00:00".into(),
        profile: p,
    }
}

#[test]
fn written_xml_round_trips_through_the_parser() {
    let b = bench();
    let mut s = Session::new_from_base(
        Arc::new(b.clone()),
        Some("p_base"),
        "xccdf_test_profile_custom",
    )
    .unwrap();
    s.apply(Op::SetSelected {
        idref: "r3".into(),
        selected: true,
    })
    .unwrap();
    s.apply(Op::SetSelected {
        idref: "r1".into(),
        selected: false,
    })
    .unwrap();
    s.apply(Op::SetValue {
        idref: "v_str".into(),
        value: "a<b>&\"c'd".into(),
    })
    .unwrap();
    s.apply(Op::SetSeverity {
        idref: "r2".into(),
        severity: Some("low".into()),
    })
    .unwrap();
    s.apply(Op::SetTitle(Some("Tom & Jerry <hardened>".into())))
        .unwrap();
    s.apply(Op::SetDescription(Some("line1\nline2".into())))
        .unwrap();

    let xml = to_xml(&file(s.profile().clone()));
    let parsed = parse_document(xml.as_bytes(), &Limits::default()).unwrap();
    assert!(
        !parsed.diagnostics.has_errors(),
        "{:?}",
        parsed.diagnostics.items()
    );
    let ScapDocument::Tailoring(t) = parsed.value else {
        panic!("not a tailoring")
    };
    assert_eq!(t.benchmark_href.as_deref(), Some("ds.xml"));
    assert_eq!(t.version_time.as_deref(), Some("2026-12-12T00:00:00"));
    let back = TailoredProfile::from(&t.profiles[0]);
    let mut expected = s.profile().clone();
    // The parser normalizes whitespace in text content.
    expected.description = Some("line1 line2".into());
    assert_eq!(back, expected);
    assert!(!validate(&b, &back).has_errors());
}

#[test]
fn output_is_deterministic() {
    let p = TailoredProfile::from(&bench().profiles[1]);
    assert_eq!(to_xml(&file(p.clone())), to_xml(&file(p)));
}

#[test]
fn tailors_the_sample_datastream() {
    let src = include_str!("../../../content/samples/mini-datastream.xml");
    let ScapDocument::DataStream(c) = parse_document(src.as_bytes(), &Limits::default())
        .unwrap()
        .value
    else {
        panic!()
    };
    let b = c
        .components
        .iter()
        .find_map(|x| match &x.content {
            ComponentContent::Xccdf(b) => Some(b.as_ref().clone()),
            _ => None,
        })
        .unwrap();
    let strict = b
        .profiles
        .iter()
        .find(|p| p.id.ends_with("strict"))
        .unwrap()
        .id
        .clone();
    let mut s = Session::new_from_base(
        Arc::new(b.clone()),
        Some(&strict),
        "xccdf_example_profile_mine",
    )
    .unwrap();
    s.apply(Op::SetValue {
        idref: "xccdf_example_value_timeout".into(),
        value: "300".into(),
    })
    .unwrap();
    let e = resolve(&b, s.profile()).unwrap();
    assert_eq!(e.values["xccdf_example_value_timeout"], "300");
    assert!(
        e.rules[0].selected,
        "rule selected through inherited base profile"
    );
    assert_eq!(e.rules[0].severity.as_deref(), Some("high"));
    let xml = to_xml(&file(s.profile().clone()));
    let p = parse_document(xml.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(p.diagnostics.count(Severity::Error), 0);
}
