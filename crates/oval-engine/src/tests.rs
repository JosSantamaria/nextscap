// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;

use xml_hardened::Limits;

use super::*;

const HEAD: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
  xmlns:ind="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"
  xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
  xmlns:unix="http://oval.mitre.org/XMLSchema/oval-definitions-5#unix"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <generator><schema_version>5.11</schema_version></generator>"#;

fn doc(body: &str) -> Oval {
    let xml = format!("{HEAD}{body}</oval_definitions>");
    parse_oval_bytes(xml.as_bytes(), &Limits::default()).unwrap()
}

struct NoCommands;
impl CommandRunner for NoCommands {
    fn run(&self, program: &str, _args: &[&str]) -> Result<(String, bool), String> {
        Err(format!("unexpected command {program}"))
    }
}

/// Canned `rpm` output; records every argv so tests can check what was run.
struct FakeRpm {
    out: String,
    ok: bool,
    calls: RefCell<Vec<Vec<String>>>,
}
impl CommandRunner for Rc<FakeRpm> {
    fn run(&self, program: &str, args: &[&str]) -> Result<(String, bool), String> {
        let mut call = vec![program.to_string()];
        call.extend(args.iter().map(|a| (*a).to_string()));
        self.calls.borrow_mut().push(call);
        Ok((self.out.clone(), self.ok))
    }
}

fn root(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("oval-engine-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn write(root: &std::path::Path, rel: &str, content: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

fn run(oval: &Oval, sys: &dyn System, ext: HashMap<String, Vec<String>>, id: &str) -> Outcome {
    Evaluator::new(oval, sys, ext).evaluate_definition(id)
}

fn local(root: &std::path::Path) -> LocalSystem {
    LocalSystem::with_root(root, Box::new(NoCommands))
}

/// One definition `d` with one test over a textfilecontent54 object.
fn sshd_doc(existence: &str, state: &str) -> Oval {
    doc(&format!(
        r#"<definitions><definition id="d" class="compliance"><metadata><title>t</title></metadata>
             <criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><ind:textfilecontent54_test id="t" check="all" check_existence="{existence}" version="1">
             <ind:object object_ref="o"/>{state}</ind:textfilecontent54_test></tests>
           <objects><ind:textfilecontent54_object id="o" version="1">
             <ind:filepath>/etc/ssh/sshd_config</ind:filepath>
             <ind:pattern operation="pattern match">^[\s]*PermitRootLogin[\s]+(\S+)[\s]*$</ind:pattern>
             <ind:instance datatype="int">1</ind:instance></ind:textfilecontent54_object></objects>
           <states><ind:textfilecontent54_state id="s" version="1">
             <ind:subexpression operation="equals">no</ind:subexpression></ind:textfilecontent54_state></states>"#
    ))
}

const STATE: &str = r#"<ind:state state_ref="s"/>"#;

#[test]
fn parses_definitions_tests_objects_states_and_defaults() {
    let o = sshd_doc("all_exist", STATE);
    assert_eq!(o.schema_version.as_deref(), Some("5.11"));
    let t = &o.tests["t"];
    assert_eq!(t.kind, "textfilecontent54");
    assert_eq!(t.check, Check::All);
    assert_eq!(t.check_existence, Existence::AllExist);
    assert_eq!(t.state_operator, Operator::And);
    assert_eq!(t.object_ref.as_deref(), Some("o"));
    assert_eq!(t.state_refs, vec!["s"]);
    let obj = &o.objects["o"];
    assert_eq!(obj.entities.len(), 3);
    assert_eq!(obj.entities[1].operation, Operation::PatternMatch);
    assert_eq!(obj.entities[2].datatype, Datatype::Int);
    assert!(obj.unsupported.is_none());
}

#[test]
fn textfilecontent54_pass_fail_and_missing_file() {
    let o = sshd_doc("all_exist", STATE);
    let r = root("tfc");
    write(
        &r,
        "etc/ssh/sshd_config",
        "Port 22\nPermitRootLogin no\nX11Forwarding no\n",
    );
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::True
    );

    write(&r, "etc/ssh/sshd_config", "Port 22\nPermitRootLogin yes\n");
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::False
    );

    // the pattern does not appear at all: no item, so "all_exist" is not satisfied
    write(&r, "etc/ssh/sshd_config", "Port 22\n");
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::False
    );

    // file missing
    fs::remove_file(r.join("etc/ssh/sshd_config")).unwrap();
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::False
    );
    let _ = fs::remove_dir_all(r);
}

#[test]
fn none_exist_means_the_bad_setting_must_be_absent() {
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><ind:textfilecontent54_test id="t" check="all" check_existence="none_exist" version="1">
             <ind:object object_ref="o"/></ind:textfilecontent54_test></tests>
           <objects><ind:textfilecontent54_object id="o" version="1">
             <ind:filepath>/etc/ssh/sshd_config</ind:filepath>
             <ind:pattern operation="pattern match">^PermitEmptyPasswords\s+yes</ind:pattern>
             <ind:instance datatype="int">1</ind:instance></ind:textfilecontent54_object></objects>"#,
    );
    let r = root("none");
    write(&r, "etc/ssh/sshd_config", "PermitEmptyPasswords no\n");
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::True
    );
    write(&r, "etc/ssh/sshd_config", "PermitEmptyPasswords yes\n");
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::False
    );
    let _ = fs::remove_dir_all(r);
}

#[cfg(unix)]
#[test]
fn file_permissions_are_checked_against_the_state() {
    use std::os::unix::fs::PermissionsExt;
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><unix:file_test id="t" check="all" check_existence="all_exist" version="1">
             <unix:object object_ref="o"/><unix:state state_ref="s"/></unix:file_test></tests>
           <objects><unix:file_object id="o" version="1"><unix:filepath>/etc/shadow</unix:filepath></unix:file_object></objects>
           <states><unix:file_state id="s" version="1">
             <unix:gread datatype="boolean">false</unix:gread><unix:oread datatype="boolean">false</unix:oread>
             <unix:uwrite datatype="boolean">true</unix:uwrite></unix:file_state></states>"#,
    );
    let r = root("perm");
    write(&r, "etc/shadow", "x");
    fs::set_permissions(r.join("etc/shadow"), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::True
    );
    fs::set_permissions(r.join("etc/shadow"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::False
    );
    fs::remove_file(r.join("etc/shadow")).unwrap();
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::False,
        "missing file"
    );
    let _ = fs::remove_dir_all(r);
}

#[test]
fn external_variables_come_from_the_caller_and_missing_ones_are_errors() {
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><ind:textfilecontent54_test id="t" check="all" check_existence="all_exist" version="1">
             <ind:object object_ref="o"/><ind:state state_ref="s"/></ind:textfilecontent54_test></tests>
           <objects><ind:textfilecontent54_object id="o" version="1">
             <ind:filepath>/etc/profile</ind:filepath>
             <ind:pattern operation="pattern match">^TMOUT=(\d+)</ind:pattern>
             <ind:instance datatype="int">1</ind:instance></ind:textfilecontent54_object></objects>
           <states><ind:textfilecontent54_state id="s" version="1">
             <ind:subexpression datatype="int" operation="less than or equal" var_ref="v"/></ind:textfilecontent54_state></states>
           <variables><external_variable id="v" datatype="int" version="1"/></variables>"#,
    );
    let r = root("ext");
    write(&r, "etc/profile", "TMOUT=600\n");
    let ext = |v: &str| HashMap::from([("v".to_string(), vec![v.to_string()])]);
    assert_eq!(
        run(&o, &local(&r), ext("900"), "d").result,
        OvalResult::True
    );
    assert_eq!(
        run(&o, &local(&r), ext("300"), "d").result,
        OvalResult::False
    );
    let missing = run(&o, &local(&r), HashMap::new(), "d");
    assert_eq!(missing.result, OvalResult::Error);
    assert!(
        missing
            .messages
            .iter()
            .any(|m| m.contains("external variable"))
    );
    let _ = fs::remove_dir_all(r);
}

#[test]
fn local_variables_use_functions_and_objects() {
    // pattern built with concat from two constants; expected value counted from another object
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><ind:textfilecontent54_test id="t" check="all" check_existence="at_least_one_exists" version="1">
             <ind:object object_ref="o"/></ind:textfilecontent54_test></tests>
           <objects><ind:textfilecontent54_object id="o" version="1">
             <ind:filepath>/etc/conf</ind:filepath>
             <ind:pattern operation="pattern match" var_ref="pat"/>
             <ind:instance datatype="int">1</ind:instance></ind:textfilecontent54_object></objects>
           <variables>
             <constant_variable id="a" datatype="string" version="1"><value>^key</value></constant_variable>
             <local_variable id="pat" datatype="string" version="1"><concat>
               <variable_component var_ref="a"/><literal_component>=\d+$</literal_component></concat></local_variable>
           </variables>"#,
    );
    let r = root("localvar");
    write(&r, "etc/conf", "key=42\n");
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::True
    );
    write(&r, "etc/conf", "key=abc\n");
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::False
    );
    let _ = fs::remove_dir_all(r);
}

#[test]
fn unsupported_things_are_unknown_and_failures_are_errors_never_true() {
    // unsupported object type
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><linux:systemdunitproperty_test id="t" check="all" check_existence="all_exist" version="1">
             <linux:object object_ref="o"/></linux:systemdunitproperty_test></tests>
           <objects><linux:systemdunitproperty_object id="o" version="1"><linux:unit>sshd.service</linux:unit></linux:systemdunitproperty_object></objects>"#,
    );
    let out = run(&o, &local(&root("unsup")), HashMap::new(), "d");
    assert_eq!(out.result, OvalResult::Unknown);
    assert!(out.messages[0].contains("systemdunitproperty"));

    // a <set> that contains an object of an unsupported kind
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><ind:textfilecontent54_test id="t" check="all" check_existence="any_exist" version="1"><ind:object object_ref="o"/></ind:textfilecontent54_test></tests>
           <objects>
             <linux:partition_object id="p" version="1"><linux:mount_point>/tmp</linux:mount_point></linux:partition_object>
             <ind:textfilecontent54_object id="o" version="1"><set><object_reference>p</object_reference></set></ind:textfilecontent54_object>
           </objects>"#,
    );
    let out = run(&o, &local(&root("set")), HashMap::new(), "d");
    assert_eq!(out.result, OvalResult::Unknown);
    assert!(out.messages[0].contains("partition"));

    // PCRE-only pattern
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><ind:textfilecontent54_test id="t" check="all" check_existence="any_exist" version="1"><ind:object object_ref="o"/></ind:textfilecontent54_test></tests>
           <objects><ind:textfilecontent54_object id="o" version="1"><ind:filepath>/f</ind:filepath>
             <ind:pattern operation="pattern match">(?=a)a</ind:pattern><ind:instance datatype="int">1</ind:instance></ind:textfilecontent54_object></objects>"#,
    );
    let r = root("pcre");
    write(&r, "f", "a");
    let out = run(&o, &local(&r), HashMap::new(), "d");
    assert_eq!(out.result, OvalResult::Error);
    assert!(out.messages[0].contains("unsupported pattern"));
    let _ = fs::remove_dir_all(r);

    // missing references
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="nope"/></criteria></definition></definitions>"#,
    );
    assert_eq!(
        run(&o, &local(&root("ref")), HashMap::new(), "d").result,
        OvalResult::Error
    );
    assert_eq!(
        run(&o, &local(&root("ref2")), HashMap::new(), "missing").result,
        OvalResult::Error
    );
}

#[test]
fn criteria_operators_negation_and_extend_definition() {
    let o = doc(&r#"<definitions>
            <definition id="yes" class="compliance"><criteria><criterion test_ref="fam"/></criteria></definition>
            <definition id="no" class="compliance"><criteria><criterion test_ref="fam" negate="true"/></criteria></definition>
            <definition id="and" class="compliance"><criteria operator="AND"><extend_definition definition_ref="yes"/><extend_definition definition_ref="no"/></criteria></definition>
            <definition id="or" class="compliance"><criteria operator="OR"><extend_definition definition_ref="yes"/><extend_definition definition_ref="no"/></criteria></definition>
            <definition id="neg" class="compliance"><criteria operator="AND" negate="true"><extend_definition definition_ref="and"/></criteria></definition>
            <definition id="loop" class="compliance"><criteria><extend_definition definition_ref="loop"/></criteria></definition>
           </definitions>
           <tests><ind:family_test id="fam" check="all" check_existence="at_least_one_exists" version="1">
             <ind:object object_ref="of"/><ind:state state_ref="sf"/></ind:family_test></tests>
           <objects><ind:family_object id="of" version="1"/></objects>
           <states><ind:family_state id="sf" version="1"><ind:family>__FAMILY__</ind:family></ind:family_state></states>"#
            .replace("__FAMILY__", match std::env::consts::OS {
                "linux" => "linux",
                "macos" => "macos",
                "windows" => "windows",
                _ => "unix",
            }),
    );
    let sys = local(&root("crit"));
    let r = |id: &str| run(&o, &sys, HashMap::new(), id).result;
    assert_eq!(
        r("yes"),
        OvalResult::True,
        "the family probe reports this machine"
    );
    assert_eq!(r("no"), OvalResult::False);
    assert_eq!(r("and"), OvalResult::False);
    assert_eq!(r("or"), OvalResult::True);
    assert_eq!(r("neg"), OvalResult::True);
    assert_eq!(
        r("loop"),
        OvalResult::Error,
        "a definition that extends itself is an error, not a hang"
    );
}

#[test]
fn sysctl_reads_proc_sys_and_rejects_bad_names() {
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><linux:sysctl_test id="t" check="all" check_existence="all_exist" version="1">
             <linux:object object_ref="o"/><linux:state state_ref="s"/></linux:sysctl_test></tests>
           <objects><linux:sysctl_object id="o" version="1"><linux:name>net.ipv4.ip_forward</linux:name></linux:sysctl_object></objects>
           <states><linux:sysctl_state id="s" version="1"><linux:value datatype="int">0</linux:value></linux:sysctl_state></states>"#,
    );
    let r = root("sysctl");
    write(&r, "proc/sys/net/ipv4/ip_forward", "0\n");
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::True
    );
    write(&r, "proc/sys/net/ipv4/ip_forward", "1\n");
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::False
    );
    fs::remove_file(r.join("proc/sys/net/ipv4/ip_forward")).unwrap();
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::False,
        "unknown key"
    );

    let evil = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><linux:sysctl_test id="t" check="all" check_existence="any_exist" version="1"><linux:object object_ref="o"/></linux:sysctl_test></tests>
           <objects><linux:sysctl_object id="o" version="1"><linux:name>net..ipv4/../../../etc/passwd</linux:name></linux:sysctl_object></objects>"#,
    );
    assert_eq!(
        run(&evil, &local(&r), HashMap::new(), "d").result,
        OvalResult::Error
    );
    let _ = fs::remove_dir_all(r);
}

fn rpm_doc(existence: &str, state: &str) -> Oval {
    doc(&format!(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><linux:rpminfo_test id="t" check="all" check_existence="{existence}" version="1">
             <linux:object object_ref="o"/>{state}</linux:rpminfo_test></tests>
           <objects><linux:rpminfo_object id="o" version="1"><linux:name>openssh</linux:name></linux:rpminfo_object></objects>
           <states><linux:rpminfo_state id="s" version="1">
             <linux:evr datatype="evr_string" operation="greater than or equal">0:8.4p1-5</linux:evr></linux:rpminfo_state></states>"#
    ))
}

#[test]
fn rpminfo_runs_only_a_fixed_rpm_command_and_compares_evr() {
    let o = rpm_doc("all_exist", r#"<linux:state state_ref="s"/>"#);
    let rpm = Rc::new(FakeRpm {
        out: "openssh\t(none)\t8.4p1\t6.1\tx86_64\tRSA/SHA256, Mon Jan 1 2024, Key ID 70af9e8139db7c82\n".into(),
        ok: true,
        calls: RefCell::default(),
    });
    let r = root("rpm");
    let sys = LocalSystem::with_root(&r, Box::new(Rc::clone(&rpm)));
    assert_eq!(run(&o, &sys, HashMap::new(), "d").result, OvalResult::True);
    let calls = rpm.calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0][0], "rpm");
    assert_eq!(calls[0][1], "-q");
    assert!(
        calls[0].contains(&"--".to_string()),
        "name is passed after `--`"
    );
    assert_eq!(calls[0].last().unwrap(), "openssh");

    // older than required
    let old = Rc::new(FakeRpm {
        out: "openssh\t(none)\t8.4p1\t4\tx86_64\t(none)\n".into(),
        ok: true,
        calls: RefCell::default(),
    });
    let sys = LocalSystem::with_root(&r, Box::new(Rc::clone(&old)));
    assert_eq!(run(&o, &sys, HashMap::new(), "d").result, OvalResult::False);

    // not installed, and "none_exist" (a package that must be absent)
    let absent = Rc::new(FakeRpm {
        out: "package openssh is not installed\n".into(),
        ok: false,
        calls: RefCell::default(),
    });
    let sys = LocalSystem::with_root(&r, Box::new(Rc::clone(&absent)));
    assert_eq!(
        run(&rpm_doc("none_exist", ""), &sys, HashMap::new(), "d").result,
        OvalResult::True
    );
    assert_eq!(
        run(
            &rpm_doc("at_least_one_exists", ""),
            &sys,
            HashMap::new(),
            "d"
        )
        .result,
        OvalResult::False
    );
    let _ = fs::remove_dir_all(r);
}

#[test]
fn rpminfo_refuses_option_like_or_odd_package_names() {
    for bad in ["--eval=%(id)", "a b", "a;rm -rf /", "$(x)", ""] {
        let o = doc(&format!(
            r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
               <tests><linux:rpminfo_test id="t" check="all" check_existence="any_exist" version="1"><linux:object object_ref="o"/></linux:rpminfo_test></tests>
               <objects><linux:rpminfo_object id="o" version="1"><linux:name>{bad}</linux:name></linux:rpminfo_object></objects>"#
        ));
        let rpm = Rc::new(FakeRpm {
            out: String::new(),
            ok: true,
            calls: RefCell::default(),
        });
        let sys = LocalSystem::with_root(root("badrpm"), Box::new(Rc::clone(&rpm)));
        let out = run(&o, &sys, HashMap::new(), "d");
        assert_eq!(out.result, OvalResult::Error, "{bad:?}");
        assert!(
            rpm.calls.borrow().is_empty(),
            "nothing is executed for {bad:?}"
        );
    }
}

#[test]
fn rpm_is_unsupported_on_a_real_non_linux_host() {
    if cfg!(target_os = "linux") {
        return;
    }
    let o = rpm_doc("any_exist", "");
    let out = run(&o, &LocalSystem::new(), HashMap::new(), "d");
    assert_eq!(out.result, OvalResult::Unknown);
}

#[test]
fn coverage_counts_supported_and_blocked_definitions() {
    let o = doc(r#"<definitions>
            <definition id="ok" class="compliance"><criteria><criterion test_ref="t1"/></criteria></definition>
            <definition id="blocked" class="compliance"><criteria operator="AND"><criterion test_ref="t1"/><criterion test_ref="t2"/></criteria></definition>
            <definition id="set" class="compliance"><criteria><criterion test_ref="t3"/></criteria></definition>
           </definitions>
           <tests>
             <ind:textfilecontent54_test id="t1" check="all" check_existence="any_exist" version="1"><ind:object object_ref="o1"/></ind:textfilecontent54_test>
             <linux:partition_test id="t2" check="all" check_existence="any_exist" version="1"><linux:object object_ref="o2"/></linux:partition_test>
             <ind:textfilecontent54_test id="t3" check="all" check_existence="any_exist" version="1"><ind:object object_ref="o3"/></ind:textfilecontent54_test>
           </tests>
           <objects>
             <ind:textfilecontent54_object id="o1" version="1"><ind:filepath>/f</ind:filepath></ind:textfilecontent54_object>
             <linux:partition_object id="o2" version="1"><linux:mount_point>/tmp</linux:mount_point></linux:partition_object>
             <ind:textfilecontent54_object id="o3" version="1"><set><object_reference>o1</object_reference></set></ind:textfilecontent54_object>
           </objects>"#);
    let c = coverage(&o, None);
    // a set of supported objects is supported; only the partition test blocks
    assert_eq!((c.definitions, c.supported_definitions), (3, 2));
    assert!((c.ratio() - 2.0 / 3.0).abs() < 1e-9);
    assert_eq!(c.kinds["partition"], (1, false));
    assert_eq!(c.kinds["textfilecontent54"], (3, true));
    assert_eq!(c.blockers["object type 'partition'"], 1);
    let only = coverage(&o, Some(&["ok".to_string(), "nope".to_string()]));
    assert_eq!((only.definitions, only.supported_definitions), (1, 1));
}

#[test]
fn hostile_xml_is_rejected_before_parsing_oval() {
    let evil = r#"<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">&e;</oval_definitions>"#;
    assert!(parse_oval_bytes(evil.as_bytes(), &Limits::default()).is_err());
}

/// Two files, each with a different setting; objects select files by name.
#[cfg(unix)]
fn set_doc(set_xml: &str, extra_objects: &str) -> Oval {
    doc(&format!(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><unix:file_test id="t" check="all" check_existence="any_exist" version="1">
             <unix:object object_ref="result"/></unix:file_test></tests>
           <objects>
             <unix:file_object id="a" version="1"><unix:path>/d</unix:path><unix:filename operation="pattern match">^(a|b)\.conf$</unix:filename></unix:file_object>
             <unix:file_object id="b" version="1"><unix:path>/d</unix:path><unix:filename operation="pattern match">^(b|c)\.conf$</unix:filename></unix:file_object>
             {extra_objects}
             <unix:file_object id="result" version="1">{set_xml}</unix:file_object>
           </objects>"#
    ))
}

/// Names of the items an object collects, through the test's own machinery.
#[cfg(unix)]
fn collected(oval: &Oval, r: &std::path::Path) -> Vec<String> {
    // For each candidate name, ask the engine whether some collected item has that name.
    let sys = local(r);
    let mut names = Vec::new();
    for n in ["a.conf", "b.conf", "c.conf"] {
        let xml = oval_state_for(n);
        let o2 = merge_state(oval, &xml, n);
        let out = Evaluator::new(&o2, &sys, HashMap::new()).evaluate_definition("d_n");
        if out.result == OvalResult::True {
            names.push(n.to_string());
        }
    }
    names
}

#[cfg(unix)]
fn oval_state_for(n: &str) -> String {
    format!(
        r#"<states><unix:file_state id="s_n" version="1"><unix:filename>{n}</unix:filename></unix:file_state></states>"#
    )
}

/// Adds a definition `d_n` that is true when some collected item is named like the state.
#[cfg(unix)]
fn merge_state(base: &Oval, states_xml: &str, _n: &str) -> Oval {
    let extra = doc(&format!(
        r#"<definitions><definition id="d_n" class="compliance"><criteria><criterion test_ref="t_n"/></criteria></definition></definitions>
           <tests><unix:file_test id="t_n" check="all" check_existence="at_least_one_exists" state_operator="AND" version="1">
             <unix:object object_ref="result"/><unix:state state_ref="s_n"/></unix:file_test></tests>{states_xml}"#
    ));
    // `check="at least one"` semantics: one item named n must exist; reuse the same objects.
    let mut merged = base.clone();
    merged.definitions.extend(extra.definitions);
    let mut t = extra.tests.into_values().next().unwrap();
    t.check = Check::AtLeastOne;
    merged.tests.insert(t.id.clone(), t);
    merged.states.extend(extra.states);
    merged
}

#[cfg(unix)]
#[test]
fn sets_combine_the_items_of_other_objects() {
    let r = root("sets");
    for f in ["a.conf", "b.conf", "c.conf"] {
        write(&r, &format!("d/{f}"), "x");
    }
    let member = |id: &str| format!("<object_reference>{id}</object_reference>");
    let union = set_doc(
        &format!(
            r#"<set set_operator="UNION">{}{}</set>"#,
            member("a"),
            member("b")
        ),
        "",
    );
    assert_eq!(collected(&union, &r), ["a.conf", "b.conf", "c.conf"]);
    let inter = set_doc(
        &format!(
            r#"<set set_operator="INTERSECTION">{}{}</set>"#,
            member("a"),
            member("b")
        ),
        "",
    );
    assert_eq!(collected(&inter, &r), ["b.conf"]);
    let comp = set_doc(
        &format!(
            r#"<set set_operator="COMPLEMENT">{}{}</set>"#,
            member("a"),
            member("b")
        ),
        "",
    );
    assert_eq!(collected(&comp, &r), ["a.conf"]);
    let nested = set_doc(
        &format!(
            r#"<set set_operator="COMPLEMENT"><set set_operator="UNION">{}{}</set>{}</set>"#,
            member("a"),
            member("b"),
            member("a")
        ),
        "",
    );
    // (a|b|c) minus (a|b) leaves only c
    assert_eq!(collected(&nested, &r), ["c.conf"]);
    let _ = fs::remove_dir_all(r);
}

#[cfg(unix)]
#[test]
fn filters_include_or_exclude_items_by_state() {
    let r = root("filters");
    for f in ["a.conf", "b.conf", "c.conf"] {
        write(&r, &format!("d/{f}"), "x");
    }
    let make = |action: &str| {
        let o = doc(&format!(
            r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
               <tests><unix:file_test id="t" check="all" check_existence="any_exist" version="1"><unix:object object_ref="result"/></unix:file_test></tests>
               <objects><unix:file_object id="result" version="1"><unix:path>/d</unix:path>
                 <unix:filename operation="pattern match">\.conf$</unix:filename>
                 <filter action="{action}">s_b</filter></unix:file_object></objects>
               <states><unix:file_state id="s_b" version="1"><unix:filename>b.conf</unix:filename></unix:file_state></states>"#
        ));
        collected(&o, &r)
    };
    assert_eq!(make("include"), ["b.conf"]);
    assert_eq!(make("exclude"), ["a.conf", "c.conf"]);
    let _ = fs::remove_dir_all(r);
}

#[test]
fn sets_that_refer_to_themselves_are_errors_not_hangs() {
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><unix:file_test id="t" check="all" check_existence="any_exist" version="1"><unix:object object_ref="x"/></unix:file_test></tests>
           <objects>
             <unix:file_object id="x" version="1"><set><object_reference>y</object_reference></set></unix:file_object>
             <unix:file_object id="y" version="1"><set><object_reference>x</object_reference></set></unix:file_object>
           </objects>"#,
    );
    let out = run(&o, &local(&root("setloop")), HashMap::new(), "d");
    assert_eq!(out.result, OvalResult::Error);
    assert!(out.messages[0].contains("itself") || out.messages[0].contains("nested"));
    assert_eq!(coverage(&o, None).supported_definitions, 0);
}

#[test]
fn split_breaks_values_apart() {
    let o = doc(
        r#"<definitions><definition id="d" class="compliance"><criteria><criterion test_ref="t"/></criteria></definition></definitions>
           <tests><ind:textfilecontent54_test id="t" check="all" check_existence="at_least_one_exists" version="1">
             <ind:object object_ref="o"/></ind:textfilecontent54_test></tests>
           <objects><ind:textfilecontent54_object id="o" version="1"><ind:filepath>/f</ind:filepath>
             <ind:pattern operation="pattern match" var_ref="pat"/><ind:instance datatype="int">1</ind:instance></ind:textfilecontent54_object></objects>
           <variables><local_variable id="pat" datatype="string" version="1">
             <split delimiter=","><literal_component>^nodev,nosuid$</literal_component></split></local_variable></variables>"#,
    );
    let r = root("split");
    write(&r, "f", "nosuid\n");
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::True,
        "any of the split values matches"
    );
    write(&r, "f", "noexec\n");
    assert_eq!(
        run(&o, &local(&r), HashMap::new(), "d").result,
        OvalResult::False
    );
    let _ = fs::remove_dir_all(r);
}
