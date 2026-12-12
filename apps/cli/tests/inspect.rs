// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::io::Write;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nextscap"))
}

fn temp_file(name: &str, content: &[u8]) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("nextscap-test-{}-{name}", std::process::id()));
    std::fs::File::create(&p)
        .unwrap()
        .write_all(content)
        .unwrap();
    p
}

#[test]
fn inspect_accepts_valid_xml() {
    let p = temp_file("ok.xml", b"<root><a/><b/></root>");
    let out = bin().arg("inspect").arg(&p).output().unwrap();
    std::fs::remove_file(&p).ok();
    assert!(out.status.success());
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("root:       root"));
    assert!(s.contains("elements:   3"));
}

#[test]
fn inspect_rejects_dtd_with_exit_1() {
    let p = temp_file(
        "xxe.xml",
        b"<?xml version=\"1.0\"?><!DOCTYPE f [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><f>&x;</f>",
    );
    let out = bin().arg("inspect").arg(&p).output().unwrap();
    std::fs::remove_file(&p).ok();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stderr).unwrap().contains("DTD"));
}

#[test]
fn missing_file_exit_1_and_usage_exit_2() {
    let out = bin()
        .args(["inspect", "/nonexistent/nope.xml"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let out = bin().output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn version_flag() {
    let out = bin().arg("--version").output().unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .starts_with("nextscap ")
    );
}

#[test]
fn validate_sample_ok_and_broken_reports_error_with_position() {
    let sample = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../content/samples/mini-datastream.xml"
    );
    let out = bin().args(["validate", sample]).output().unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("0 error(s)")
    );

    let broken = std::fs::read_to_string(sample)
        .unwrap()
        .replace("#mini_comp_oval", "#nowhere");
    let p = temp_file("broken-ds.xml", broken.as_bytes());
    let out = bin().arg("validate").arg(&p).output().unwrap();
    std::fs::remove_file(&p).ok();
    assert_eq!(out.status.code(), Some(1));
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("error[DS-DANGLING-COMPONENT-REF]"));
    assert!(s.contains("1 error(s)"));
}

const SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../content/samples/mini-datastream.xml"
);
const STRICT: &str = "xccdf_example_profile_strict";
const RULE: &str = "xccdf_example_rule_ssh_root";
const VALUE: &str = "xccdf_example_value_timeout";

fn tmp_out(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("nextscap-test-{}-{name}", std::process::id()));
    std::fs::remove_file(&p).ok();
    p
}

#[test]
fn list_shows_profiles_and_effective_rule_state() {
    let out = bin().args(["list", SAMPLE, "profiles"]).output().unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("xccdf_example_profile_base"));
    assert!(s.contains(&format!(
        "{STRICT}\tStrict\textends=xccdf_example_profile_base"
    )));

    // default: rule is not selected; under the strict profile (inherits base) it is, with severity high
    let d = String::from_utf8(
        bin()
            .args(["list", SAMPLE, "rules"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(d.contains(&format!("{RULE}\t-\tmedium")));
    let e = String::from_utf8(
        bin()
            .args(["list", SAMPLE, "rules", "--profile", STRICT])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(e.contains(&format!("{RULE}\tselected\thigh")));
}

#[test]
fn tailor_writes_a_valid_file_and_refuses_to_overwrite() {
    let out = tmp_out("t1.xml");
    let o = out.to_str().unwrap();
    let r = bin()
        .args([
            "tailor",
            SAMPLE,
            "--profile",
            STRICT,
            "--out",
            o,
            "--id",
            "xccdf_t_profile_mine",
        ])
        .args([
            "--set",
            &format!("{VALUE}=300"),
            "--deselect",
            RULE,
            "--title",
            "Mine & <yours>",
        ])
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert!(
        String::from_utf8(r.stdout)
            .unwrap()
            .contains("0 of 1 rules selected")
    );

    let xml = std::fs::read_to_string(&out).unwrap();
    assert!(xml.contains("Mine &amp; &lt;yours&gt;"));
    assert!(xml.contains(&format!("<select idref=\"{RULE}\" selected=\"false\"/>")));

    // validates, also against the benchmark
    let v = bin()
        .args(["validate", o, "--benchmark", SAMPLE])
        .output()
        .unwrap();
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stdout));

    // second run must not clobber the file
    let again = bin()
        .args(["tailor", SAMPLE, "--out", o, "--id", "x"])
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(1));
    assert!(
        String::from_utf8(again.stderr)
            .unwrap()
            .contains("already exists")
    );
    assert!(
        std::fs::read_to_string(&out)
            .unwrap()
            .contains("xccdf_t_profile_mine")
    );
    std::fs::remove_file(&out).ok();
}

#[test]
fn tailor_rejects_bad_input_without_writing() {
    for args in [
        vec!["--profile", STRICT, "--select", "nope"],
        vec!["--profile", "no_such_profile"],
        vec!["--profile", STRICT, "--set", &format!("{VALUE}=abc")],
        vec![
            "--profile",
            STRICT,
            "--severity",
            &format!("{RULE}=critical"),
        ],
        vec!["--id", "1 bad"],
    ] {
        let out = tmp_out("bad.xml");
        let r = bin()
            .args(["tailor", SAMPLE, "--out", out.to_str().unwrap()])
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            r.status.code(),
            Some(1),
            "{args:?}: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        assert!(!out.exists(), "{args:?} must not create a file");
    }
    // usage errors
    assert_eq!(
        bin()
            .args(["tailor", SAMPLE])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        bin()
            .args(["tailor", SAMPLE, "--out", "x.xml"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn validate_benchmark_flags_a_tampered_tailoring() {
    let out = tmp_out("t2.xml");
    let o = out.to_str().unwrap();
    assert!(
        bin()
            .args(["tailor", SAMPLE, "--profile", STRICT, "--out", o])
            .output()
            .unwrap()
            .status
            .success()
    );
    let tampered = std::fs::read_to_string(&out).unwrap().replace(
        "</Profile>",
        "<select idref=\"ghost_rule\" selected=\"true\"/></Profile>",
    );
    std::fs::write(&out, tampered).unwrap();
    let v = bin()
        .args(["validate", o, "--benchmark", SAMPLE])
        .output()
        .unwrap();
    std::fs::remove_file(&out).ok();
    assert_eq!(v.status.code(), Some(1));
    assert!(
        String::from_utf8(v.stdout)
            .unwrap()
            .contains("TAILOR-UNKNOWN-IDREF")
    );
}

const SCAN_DS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../content/samples/scan-datastream.xml"
);

fn fixture_root(name: &str, sshd: &str, profile: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("nextscap-scan-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("etc/ssh")).unwrap();
    std::fs::write(root.join("etc/ssh/sshd_config"), sshd).unwrap();
    std::fs::write(root.join("etc/profile"), profile).unwrap();
    root
}

#[test]
fn scan_reports_pass_fail_and_what_it_could_not_check() {
    let root = fixture_root("ok", "PermitRootLogin no\n", "TMOUT=300\n");
    let out = bin()
        .args([
            "scan",
            SCAN_DS,
            "--profile",
            "p",
            "--root",
            root.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    // 2 pass, but the rule with a missing OVAL file errors and the unsupported probe is unknown
    assert_eq!(out.status.code(), Some(2), "{s}");
    assert!(s.contains("PASS\tr_ssh"));
    assert!(s.contains("PASS\tr_tmout"));
    assert!(s.contains("NOTCHECKED\tr_manual"));
    assert!(s.contains("NOTCHECKED\tr_sce"));
    assert!(s.contains("ERROR\tr_missing"));
    assert!(s.contains("UNKNOWN\tr_unsup"));
    assert!(s.contains("pass: 2"));
    assert!(s.contains("score: 50.00"));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn scan_fails_when_a_setting_is_wrong_and_writes_results_without_overwriting() {
    let root = fixture_root("bad", "PermitRootLogin yes\n", "TMOUT=300\n");
    let res = std::env::temp_dir().join(format!("nextscap-results-{}.xml", std::process::id()));
    std::fs::remove_file(&res).ok();
    let args = [
        "scan",
        SCAN_DS,
        "--profile",
        "p",
        "--quiet",
        "--root",
        root.to_str().unwrap(),
        "--results",
        res.to_str().unwrap(),
    ];
    let out = bin().args(args).output().unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(s.contains("FAIL\tr_ssh"));
    assert!(!s.contains("PASS\tr_tmout"), "--quiet hides passes");
    let xml = std::fs::read_to_string(&res).unwrap();
    assert!(xml.contains("<result>fail</result>"));
    assert!(xml.contains("<profile idref=\"p\"/>"));

    // the validator reads our own results file
    let v = bin()
        .args(["validate", res.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stdout));

    // a second run must not clobber the results
    let again = bin().args(args).output().unwrap();
    assert_eq!(again.status.code(), Some(1));
    assert!(
        String::from_utf8(again.stderr)
            .unwrap()
            .contains("already exists")
    );
    std::fs::remove_file(&res).ok();
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn scan_and_coverage_reject_bad_input() {
    assert_eq!(
        bin().args(["scan"]).output().unwrap().status.code(),
        Some(2)
    );
    assert_eq!(
        bin()
            .args(["scan", SCAN_DS, "--bogus"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    let r = bin()
        .args(["scan", SCAN_DS, "--profile", "nope"])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(1));
    assert!(
        String::from_utf8(r.stderr)
            .unwrap()
            .contains("unknown profile")
    );

    let cov = bin()
        .args(["oval-coverage", SCAN_DS, "--profile", "p"])
        .output()
        .unwrap();
    let s = String::from_utf8(cov.stdout).unwrap();
    assert!(cov.status.success());
    assert!(s.contains("rules selected: 6"));
    assert!(s.contains("partition"));
    assert!(s.contains("not implemented"));
}
