// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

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
