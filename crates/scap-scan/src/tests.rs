// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

use oval_engine::{CommandRunner, LocalSystem};
use scap_parser::{ComponentContent, ScapDocument, Severity, parse_document};
use scap_tailor::{TailoredProfile, resolve};
use xml_hardened::Limits;

use super::*;

struct NoCommands;
impl CommandRunner for NoCommands {
    fn run(&self, program: &str, _args: &[&str]) -> Result<(String, bool), String> {
        Err(format!("unexpected command {program}"))
    }
}

/// A DataStream with one benchmark and its OVAL, wired through a catalog like real content.
const DS: &str = include_str!("../../../content/samples/scan-datastream.xml");

fn root(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("scap-scan-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

struct Loaded {
    collection: scap_parser::DataStreamCollection,
}

fn load() -> Loaded {
    let parsed = parse_document(DS.as_bytes(), &Limits::default()).unwrap();
    assert!(
        !parsed.diagnostics.has_errors(),
        "{:?}",
        parsed.diagnostics.items()
    );
    let ScapDocument::DataStream(collection) = parsed.value else {
        panic!("not a datastream");
    };
    Loaded { collection }
}

fn benchmark(l: &Loaded) -> &scap_parser::Benchmark {
    l.collection
        .components
        .iter()
        .find_map(|c| match &c.content {
            ComponentContent::Xccdf(b) => Some(b.as_ref()),
            _ => None,
        })
        .unwrap()
}

fn run_scan(root: &Path) -> ScanReport {
    let l = load();
    let b = benchmark(&l);
    let profile = TailoredProfile::from(b.profiles.first().unwrap());
    let eff = resolve(b, &profile).unwrap();
    let source = DataStreamSource::new(&l.collection);
    let system = LocalSystem::with_root(root, Box::new(NoCommands));
    scan(b, "p", &eff, &source, &system, &mut |_| true)
}

fn result_of(r: &ScanReport, id: &str) -> RuleResult {
    r.outcomes.iter().find(|o| o.rule_id == id).unwrap().result
}

#[test]
fn every_kind_of_rule_gets_an_honest_result() {
    let r = root("kinds");
    write(&r, "etc/ssh/sshd_config", "PermitRootLogin no\n");
    write(&r, "etc/profile", "TMOUT=300\n");
    let report = run_scan(&r);

    assert_eq!(report.outcomes.len(), 6, "only selected rules are scanned");
    assert_eq!(result_of(&report, "r_ssh"), RuleResult::Pass);
    assert_eq!(
        result_of(&report, "r_tmout"),
        RuleResult::Pass,
        "300 <= 600 from the profile's set-value"
    );
    assert_eq!(result_of(&report, "r_manual"), RuleResult::NotChecked);
    assert_eq!(result_of(&report, "r_sce"), RuleResult::NotChecked);
    assert_eq!(result_of(&report, "r_missing"), RuleResult::Error);
    assert_eq!(result_of(&report, "r_unsup"), RuleResult::Unknown);
    assert!(report.outcomes.iter().all(|o| o.rule_id != "r_off"));

    let sce = report
        .outcomes
        .iter()
        .find(|o| o.rule_id == "r_sce")
        .unwrap();
    assert!(sce.messages[0].contains("not supported"));
    let un = report
        .outcomes
        .iter()
        .find(|o| o.rule_id == "r_unsup")
        .unwrap();
    assert!(un.messages.iter().any(|m| m.contains("partition")));
    assert_eq!(report.outcomes[0].severity.as_deref(), Some("high"));
    let _ = fs::remove_dir_all(r);
}

#[test]
fn failing_settings_fail_and_the_score_counts_only_decided_rules() {
    let r = root("fail");
    write(&r, "etc/ssh/sshd_config", "PermitRootLogin yes\n");
    write(&r, "etc/profile", "TMOUT=1200\n");
    let report = run_scan(&r);
    assert_eq!(result_of(&report, "r_ssh"), RuleResult::Fail);
    assert_eq!(
        result_of(&report, "r_tmout"),
        RuleResult::Fail,
        "1200 is over the 600 limit"
    );
    // counted: 0 pass + 2 fail + 1 error + 1 unknown = 4
    assert_eq!(report.score(), Some(0.0));
    assert!(report.has_problems());

    write(&r, "etc/ssh/sshd_config", "PermitRootLogin no\n");
    write(&r, "etc/profile", "TMOUT=600\n");
    let report = run_scan(&r);
    assert_eq!(report.count(RuleResult::Pass), 2);
    assert_eq!(report.score(), Some(50.0));
    let _ = fs::remove_dir_all(r);
}

#[test]
fn progress_is_reported_for_every_rule() {
    let r = root("progress");
    let l = load();
    let b = benchmark(&l);
    let eff = resolve(b, &TailoredProfile::from(&b.profiles[0])).unwrap();
    let source = DataStreamSource::new(&l.collection);
    let system = LocalSystem::with_root(&r, Box::new(NoCommands));
    let mut seen = Vec::new();
    let report = scan(b, "p", &eff, &source, &system, &mut |p| {
        seen.push((p.done, p.total));
        true
    });
    assert_eq!(seen.len(), report.outcomes.len());
    assert_eq!(seen.first(), Some(&(1, 6)));
    assert_eq!(seen.last(), Some(&(6, 6)));
    let _ = fs::remove_dir_all(r);
}

#[test]
fn results_xml_is_well_formed_escaped_and_reads_back() {
    let r = root("xml");
    write(&r, "etc/ssh/sshd_config", "PermitRootLogin no\n");
    write(&r, "etc/profile", "TMOUT=300\n");
    let mut report = run_scan(&r);
    report.outcomes[0]
        .messages
        .push("<script>alert(1)</script> & \"quotes\"".to_string());
    let xml = to_results_xml(&report, "ds <1>.xml", "host&name");
    assert!(!xml.contains("<script>"));
    assert!(xml.contains("&lt;script&gt;"));
    assert!(xml.contains("<result>pass</result>"));
    assert!(xml.contains("<result>notchecked</result>"));
    assert!(xml.contains("<score system=\"urn:xccdf:scoring:default\""));
    assert!(xml.contains("<target>host&amp;name</target>"));

    // our own parser accepts the document as an XCCDF benchmark without errors
    let parsed = parse_document(xml.as_bytes(), &Limits::default()).unwrap();
    assert!(
        !parsed.diagnostics.has_errors(),
        "{:?}",
        parsed.diagnostics.items()
    );
    assert!(matches!(parsed.value, ScapDocument::Xccdf(_)));
    assert_eq!(parsed.diagnostics.count(Severity::Error), 0);
    let _ = fs::remove_dir_all(r);
}

#[test]
fn score_is_none_when_nothing_was_counted() {
    let report = ScanReport {
        benchmark_id: "b".into(),
        profile_id: "p".into(),
        started: "t".into(),
        finished: "t".into(),
        complete: true,
        outcomes: vec![RuleOutcome {
            rule_id: "r".into(),
            title: None,
            severity: None,
            result: RuleResult::NotChecked,
            messages: vec![],
        }],
    };
    assert_eq!(report.score(), None);
    assert!(!report.has_problems());
}

#[test]
fn directory_source_only_reads_plain_file_names_next_to_the_benchmark() {
    let dir = root("dirsrc");
    fs::write(
        dir.join("oval.xml"),
        r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions/></oval_definitions>"#,
    )
    .unwrap();
    fs::write(
        dir.parent().unwrap().join("outside-oval.xml"),
        "<oval_definitions xmlns=\"http://oval.mitre.org/XMLSchema/oval-definitions-5\"/>",
    )
    .unwrap();
    let s = DirectorySource::new(&dir);
    assert!(s.oval_for("oval.xml").is_some());
    for bad in [
        "../outside-oval.xml",
        "/etc/passwd",
        "sub/oval.xml",
        "..",
        ".",
        ".hidden.xml",
        "",
        "a\\b.xml",
        "missing.xml",
    ] {
        assert!(s.oval_for(bad).is_none(), "{bad:?} must not resolve");
    }
    let _ = fs::remove_file(dir.parent().unwrap().join("outside-oval.xml"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_scan_can_be_cancelled_and_is_then_marked_incomplete() {
    let r = root("cancel");
    let l = load();
    let b = benchmark(&l);
    let eff = resolve(b, &TailoredProfile::from(&b.profiles[0])).unwrap();
    let source = DataStreamSource::new(&l.collection);
    let system = LocalSystem::with_root(&r, Box::new(NoCommands));
    let report = scan(b, "p", &eff, &source, &system, &mut |p| p.done < 2);
    assert_eq!(report.outcomes.len(), 2);
    assert!(!report.complete);
    // stopping on the very last rule loses nothing
    let report = scan(b, "p", &eff, &source, &system, &mut |p| p.done < p.total);
    assert!(report.complete);
    assert_eq!(report.outcomes.len(), 6);
    let _ = fs::remove_dir_all(r);
}

#[test]
fn profile_coverage_counts_what_this_version_can_evaluate() {
    let l = load();
    let b = benchmark(&l);
    let eff = resolve(b, &TailoredProfile::from(&b.profiles[0])).unwrap();
    let source = DataStreamSource::new(&l.collection);
    let c = profile_coverage(b, &eff, &source);
    assert_eq!(c.rules_selected, 6);
    // r_ssh, r_tmout, r_unsup have OVAL we can read; r_missing's file is not in the data stream;
    // r_manual and r_sce have no OVAL check
    assert_eq!(c.with_oval, 3);
    assert_eq!(c.without_oval, 3);
    assert_eq!((c.definitions, c.supported_definitions), (3, 2));
    assert_eq!(c.kinds["partition"], (1, false));
}
