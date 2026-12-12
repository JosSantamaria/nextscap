// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Compatibility checks against externally supplied, non-redistributable content.
//!
//! Set `NEXTSCAP_PRIVATE_FIXTURES` to a directory containing one XCCDF benchmark
//! (`*xccdf.xml`, not a tailoring) and one or more tailoring files (`*tailoring*.xml`),
//! for instance created with SCAP Workbench. The test is skipped when the variable
//! is not set, and the content is never committed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use scap_parser::{Benchmark, ScapDocument, parse_document};
use scap_tailor::{TailoredProfile, TailoringFile, resolve, resolve_with, to_xml, validate};
use xml_hardened::Limits;

fn files(dir: &str) -> (PathBuf, Vec<PathBuf>) {
    let mut bench = None;
    let mut tailorings = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_lowercase();
        if !name.ends_with(".xml") {
            continue;
        }
        if name.contains("tailoring") {
            tailorings.push(p);
        } else if name.ends_with("xccdf.xml") {
            bench = Some(p);
        }
    }
    (
        bench.expect("no *xccdf.xml benchmark in fixtures dir"),
        tailorings,
    )
}

#[test]
fn external_tailoring_files_are_compatible() {
    let Ok(dir) = std::env::var("NEXTSCAP_PRIVATE_FIXTURES") else {
        eprintln!("NEXTSCAP_PRIVATE_FIXTURES not set; skipping");
        return;
    };
    let (bench_path, tailorings) = files(&dir);
    assert!(!tailorings.is_empty(), "no tailoring files found");

    let bytes = std::fs::read(&bench_path).unwrap();
    let parsed = parse_document(&bytes, &Limits::default()).unwrap();
    assert!(!parsed.diagnostics.has_errors());
    let ScapDocument::Xccdf(bench) = parsed.value else {
        panic!("benchmark file is not XCCDF")
    };
    let bench: Benchmark = *bench;

    for path in tailorings {
        let bytes = std::fs::read(&path).unwrap();
        let parsed = parse_document(&bytes, &Limits::default()).unwrap();
        assert!(!parsed.diagnostics.has_errors(), "{}", path.display());
        let ScapDocument::Tailoring(t) = parsed.value else {
            panic!("{} is not a tailoring", path.display())
        };
        let profiles: Vec<TailoredProfile> = t.profiles.iter().map(TailoredProfile::from).collect();
        assert!(!profiles.is_empty());

        for p in &profiles {
            let d = validate(&bench, p);
            // A tailoring profile may extend a sibling profile of the same file.
            let errors: Vec<_> = d
                .items()
                .iter()
                .filter(|i| {
                    !(i.code == "TAILOR-EXTENDS-MISSING"
                        && p.extends
                            .as_ref()
                            .is_some_and(|e| profiles.iter().any(|q| q.id == *e)))
                })
                .collect();
            assert!(errors.is_empty(), "{}: {errors:?}", p.id);

            let before = resolve_with(&bench, &profiles, p).unwrap();
            assert!(before.selected_count() > 0, "{} selects nothing", p.id);

            // write -> parse -> same profile and same effective state
            let xml = to_xml(&TailoringFile {
                id: t.id.clone(),
                benchmark_href: t.benchmark_href.clone(),
                version: t.version.clone().unwrap_or_else(|| "1".into()),
                version_time: t
                    .version_time
                    .clone()
                    .unwrap_or_else(|| "2026-01-01T00:00:00".into()),
                profile: p.clone(),
            });
            let again = parse_document(xml.as_bytes(), &Limits::default()).unwrap();
            assert!(!again.diagnostics.has_errors());
            let ScapDocument::Tailoring(t2) = again.value else {
                panic!()
            };
            let p2 = TailoredProfile::from(&t2.profiles[0]);
            assert_eq!(&p2, p, "profile changed in round trip");
            // Only compare with the file's own profile set when the profile extends a sibling.
            let after = resolve_with(&bench, &profiles, &p2).unwrap();
            assert_eq!(before, after, "effective state changed in round trip");
            if p.extends.is_none() {
                assert_eq!(before, resolve(&bench, &p2).unwrap());
            }
        }
    }
}
