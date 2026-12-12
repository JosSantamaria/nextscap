// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! `list` and `tailor` commands plus shared loading helpers.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use scap_parser::{Benchmark, ComponentContent, Parsed, ScapDocument, parse_document};
use scap_scan::{DataStreamSource, DirectorySource, OvalSource, RuleResult};
use scap_tailor::{Op, Session, TailoredProfile, TailoringFile, resolve, resolve_with, to_xml};
use xml_hardened::Limits;

/// Reads at most `max_bytes + 1` so oversized input is detected without
/// loading an unbounded file into memory.
pub fn read_bounded(path: &str, limits: &Limits) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
    let cap = u64::try_from(limits.max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut data = Vec::new();
    file.take(cap)
        .read_to_end(&mut data)
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    Ok(data)
}

pub fn load(path: &str) -> Result<Parsed<ScapDocument>, String> {
    let limits = Limits::default();
    let data = read_bounded(path, &limits)?;
    parse_document(&data, &limits).map_err(|e| format!("{path}: rejected: {e}"))
}

/// The benchmark of a DataStream (first XCCDF component) or standalone XCCDF file.
pub fn benchmark_of(doc: &ScapDocument) -> Result<&Benchmark, String> {
    match doc {
        ScapDocument::Xccdf(b) => Ok(b),
        ScapDocument::DataStream(c) => c
            .components
            .iter()
            .find_map(|x| match &x.content {
                ComponentContent::Xccdf(b) => Some(b.as_ref()),
                _ => None,
            })
            .ok_or_else(|| "the data stream contains no XCCDF benchmark".to_string()),
        _ => Err("the file does not contain an XCCDF benchmark".to_string()),
    }
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("error: {msg}");
    ExitCode::from(1)
}

fn usage_error(msg: &str) -> ExitCode {
    eprintln!("error: {msg}");
    ExitCode::from(2)
}

// ── list ────────────────────────────────────────────────────────────────────

pub fn list(args: &[&str]) -> ExitCode {
    let (path, what, rest) = match args {
        [path, what @ ("profiles" | "rules" | "values"), rest @ ..] => (*path, *what, rest),
        _ => {
            return usage_error(
                "usage: nextscap list <file> profiles|rules|values [--profile ID] [--tailoring FILE]",
            );
        }
    };
    let mut profile_id = None;
    let mut tailoring_path = None;
    let mut it = rest.iter().copied();
    while let Some(flag) = it.next() {
        match (flag, it.next()) {
            ("--profile", Some(v)) => profile_id = Some(v),
            ("--tailoring", Some(v)) => tailoring_path = Some(v),
            _ => return usage_error("unexpected arguments after list target"),
        }
    }
    if tailoring_path.is_some() && what != "rules" {
        return usage_error("--tailoring only applies to 'list rules'");
    }
    let tailored: Vec<TailoredProfile> = match tailoring_path {
        None => Vec::new(),
        Some(tp) => match load(tp).map(|p| p.value) {
            Ok(ScapDocument::Tailoring(t)) => {
                t.profiles.iter().map(TailoredProfile::from).collect()
            }
            Ok(_) => return fail(&format!("{tp} is not a Tailoring file")),
            Err(e) => return fail(&e),
        },
    };
    let parsed = match load(path) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let b = match benchmark_of(&parsed.value) {
        Ok(b) => b,
        Err(e) => return fail(&e),
    };
    let mut out = String::new();
    match what {
        "profiles" => {
            for p in &b.profiles {
                let _ = writeln!(
                    out,
                    "{}\t{}\textends={}\tselects={}",
                    p.id,
                    p.title.as_deref().unwrap_or(""),
                    p.extends.as_deref().unwrap_or("-"),
                    p.selects.len()
                );
            }
        }
        "values" => {
            for v in &b.values {
                let _ = writeln!(
                    out,
                    "{}\t{}\tdefault={}\t{}",
                    v.id,
                    v.value_type,
                    v.default.as_deref().unwrap_or("-"),
                    v.title.as_deref().unwrap_or("")
                );
            }
        }
        _ => {
            // With a tailoring file and no --profile, use its only profile.
            let profile_id = profile_id.or(match tailored.as_slice() {
                [only] => Some(only.id.as_str()),
                _ => None,
            });
            let effective = match profile_id {
                Some(id) => {
                    let profile = tailored.iter().find(|p| p.id == id).cloned().or_else(|| {
                        b.profiles
                            .iter()
                            .find(|p| p.id == id)
                            .map(TailoredProfile::from)
                    });
                    let Some(profile) = profile else {
                        return fail(&format!("unknown profile '{id}'"));
                    };
                    match resolve_with(b, &tailored, &profile) {
                        Ok(e) => Some(e),
                        Err(e) => return fail(&e.to_string()),
                    }
                }
                None => None,
            };
            for (i, r) in b.rules.iter().enumerate() {
                let (selected, severity) = match &effective {
                    Some(e) => (e.rules[i].selected, e.rules[i].severity.as_deref()),
                    None => (r.selected, r.severity.as_deref()),
                };
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}",
                    r.id,
                    if selected { "selected" } else { "-" },
                    severity.unwrap_or("-"),
                    r.title.as_deref().unwrap_or("")
                );
            }
        }
    }
    // A closed pipe (e.g. `| head`) is not an error worth a panic.
    let _ = std::io::stdout().write_all(out.as_bytes());
    ExitCode::SUCCESS
}

// ── tailor ──────────────────────────────────────────────────────────────────

#[derive(Default)]
struct TailorArgs<'a> {
    input: &'a str,
    profile: Option<&'a str>,
    out: Option<&'a str>,
    id: Option<&'a str>,
    title: Option<&'a str>,
    description: Option<&'a str>,
    ops: Vec<Op>,
    force: bool,
}

fn parse_tailor_args<'a>(args: &[&'a str]) -> Result<TailorArgs<'a>, String> {
    let mut t = TailorArgs::default();
    let mut it = args.iter().copied();
    t.input = it.next().ok_or("missing input file")?;
    while let Some(flag) = it.next() {
        if flag == "--force" {
            t.force = true;
            continue;
        }
        let val = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let split = |v: &'a str| -> Result<(String, String), String> {
            v.split_once('=')
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .ok_or_else(|| format!("{flag} expects NAME=VALUE, got '{v}'"))
        };
        match flag {
            "--profile" => t.profile = Some(val),
            "--out" => t.out = Some(val),
            "--id" => t.id = Some(val),
            "--title" => t.title = Some(val),
            "--description" => t.description = Some(val),
            "--select" => t.ops.push(Op::SetSelected {
                idref: val.to_string(),
                selected: true,
            }),
            "--deselect" => t.ops.push(Op::SetSelected {
                idref: val.to_string(),
                selected: false,
            }),
            "--set" => {
                let (idref, value) = split(val)?;
                t.ops.push(Op::SetValue { idref, value });
            }
            "--severity" => {
                let (idref, sev) = split(val)?;
                t.ops.push(Op::SetSeverity {
                    idref,
                    severity: Some(sev),
                });
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    Ok(t)
}

pub fn tailor(args: &[&str]) -> ExitCode {
    let t = match parse_tailor_args(args) {
        Ok(t) => t,
        Err(e) => {
            return usage_error(&format!(
                "{e}\nusage: nextscap tailor <file> --out FILE [--profile ID] [--id ID] [--title T] [--select R] [--deselect R] [--set VAL=X] [--severity R=LEVEL] [--force]"
            ));
        }
    };
    let Some(out) = t.out else {
        return usage_error("--out is required");
    };
    let new_id = match (t.id, t.profile) {
        (Some(id), _) => id.to_string(),
        (None, Some(base)) => format!("{base}_customized"),
        (None, None) => return usage_error("--id is required when no --profile is given"),
    };

    let parsed = match load(t.input) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let b = match benchmark_of(&parsed.value) {
        Ok(b) => b,
        Err(e) => return fail(&e),
    };
    let mut session = match Session::new_from_base(Arc::new(b.clone()), t.profile, &new_id) {
        Ok(s) => s,
        Err(e) => return fail(&e.to_string()),
    };
    let mut ops = Vec::new();
    if let Some(title) = t.title {
        ops.push(Op::SetTitle(Some(title.to_string())));
    }
    if let Some(d) = t.description {
        ops.push(Op::SetDescription(Some(d.to_string())));
    }
    ops.extend(t.ops);
    for op in ops {
        if let Err(e) = session.apply(op) {
            return fail(&e.to_string());
        }
    }

    let effective = match resolve(b, session.profile()) {
        Ok(e) => e,
        Err(e) => return fail(&e.to_string()),
    };
    let file = TailoringFile {
        id: format!("xccdf_nextscap_tailoring_{new_id}"),
        benchmark_href: Path::new(t.input)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string),
        version: "1".to_string(),
        version_time: scap_tailor::utc_now_iso(),
        profile: session.profile().clone(),
    };
    let xml = to_xml(&file);

    let mut opts = OpenOptions::new();
    opts.write(true);
    if t.force {
        opts.create(true).truncate(true);
    } else {
        // Refuses to overwrite an existing file.
        opts.create_new(true);
    }
    match opts.open(out).and_then(|mut f| f.write_all(xml.as_bytes())) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return fail(&format!("{out} already exists (use --force to overwrite)"));
        }
        Err(e) => return fail(&format!("cannot write {out}: {e}")),
    }
    println!("wrote {out}");
    println!(
        "profile {} (extends {}): {} of {} rules selected",
        new_id,
        t.profile.unwrap_or("nothing"),
        effective.selected_count(),
        effective.rules.len()
    );
    ExitCode::SUCCESS
}

// ── scan ────────────────────────────────────────────────────────────────────

const SCAN_USAGE: &str = "usage: nextscap scan <file> [--profile ID] [--tailoring FILE] [--root DIR] [--results FILE] [--quiet] [--force]";

/// Content to scan: the benchmark and where its OVAL comes from.
struct Content<'a> {
    benchmark: &'a Benchmark,
    source: Box<dyn OvalSource + 'a>,
}

fn content_of<'a>(doc: &'a ScapDocument, path: &str) -> Result<Content<'a>, String> {
    let benchmark = benchmark_of(doc)?;
    let source: Box<dyn OvalSource> = match doc {
        ScapDocument::DataStream(c) => Box::new(DataStreamSource::new(c)),
        _ => Box::new(DirectorySource::new(
            Path::new(path)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )),
    };
    Ok(Content { benchmark, source })
}

/// The profile to scan with, looked up in the tailoring file first, then in the benchmark.
/// Returns the profile and the tailoring profiles (needed to resolve inheritance).
fn pick_profile(
    benchmark: &Benchmark,
    profile_id: Option<&str>,
    tailoring: Option<&str>,
) -> Result<(TailoredProfile, Vec<TailoredProfile>), String> {
    let tailored: Vec<TailoredProfile> = match tailoring {
        None => Vec::new(),
        Some(tp) => match load(tp)?.value {
            ScapDocument::Tailoring(t) => t.profiles.iter().map(TailoredProfile::from).collect(),
            _ => return Err(format!("{tp} is not a Tailoring file")),
        },
    };
    let id = match (profile_id, tailored.as_slice()) {
        (Some(id), _) => id,
        (None, [only]) => only.id.as_str(),
        _ => {
            return Ok((
                TailoredProfile {
                    id: "(default)".to_string(),
                    ..TailoredProfile::default()
                },
                tailored,
            ));
        }
    };
    let profile = tailored
        .iter()
        .find(|p| p.id == id)
        .cloned()
        .or_else(|| {
            benchmark
                .profiles
                .iter()
                .find(|p| p.id == id)
                .map(TailoredProfile::from)
        })
        .ok_or_else(|| format!("unknown profile '{id}'"))?;
    Ok((profile, tailored))
}

pub fn scan(args: &[&str]) -> ExitCode {
    let mut it = args.iter().copied();
    let Some(path) = it.next() else {
        return usage_error(SCAN_USAGE);
    };
    let (mut profile_id, mut tailoring, mut root, mut results) = (None, None, None, None);
    let (mut quiet, mut force) = (false, false);
    while let Some(flag) = it.next() {
        match flag {
            "--quiet" => quiet = true,
            "--force" => force = true,
            "--profile" | "--tailoring" | "--root" | "--results" => {
                let Some(v) = it.next() else {
                    return usage_error(&format!("{flag} needs a value\n{SCAN_USAGE}"));
                };
                match flag {
                    "--profile" => profile_id = Some(v),
                    "--tailoring" => tailoring = Some(v),
                    "--root" => root = Some(v),
                    _ => results = Some(v),
                }
            }
            other => return usage_error(&format!("unknown option '{other}'\n{SCAN_USAGE}")),
        }
    }
    let parsed = match load(path) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let content = match content_of(&parsed.value, path) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    let (profile, tailored) = match pick_profile(content.benchmark, profile_id, tailoring) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let effective = match resolve_with(content.benchmark, &tailored, &profile) {
        Ok(e) => e,
        Err(e) => return fail(&e.to_string()),
    };
    let system = match root {
        Some(dir) => oval_engine::LocalSystem::with_root(dir, Box::new(oval_engine::ProcessRunner)),
        None => oval_engine::LocalSystem::new(),
    };
    eprintln!(
        "scanning {} rule(s) of profile {} ...",
        effective.selected_count(),
        profile.id
    );
    let report = scap_scan::scan(
        content.benchmark,
        &profile.id,
        &effective,
        content.source.as_ref(),
        &system,
        &mut |_| {},
    );

    let mut out = String::new();
    for o in &report.outcomes {
        if quiet
            && matches!(
                o.result,
                RuleResult::Pass | RuleResult::NotChecked | RuleResult::NotApplicable
            )
        {
            continue;
        }
        let _ = writeln!(
            out,
            "{}\t{}\t{}",
            o.result.as_str().to_uppercase(),
            o.rule_id,
            o.title.as_deref().unwrap_or("")
        );
        if !matches!(o.result, RuleResult::Pass) {
            for m in o.messages.iter().take(2) {
                let _ = writeln!(out, "\t  {m}");
            }
        }
    }
    let _ = writeln!(out, "---");
    for r in [
        RuleResult::Pass,
        RuleResult::Fail,
        RuleResult::Error,
        RuleResult::Unknown,
        RuleResult::NotApplicable,
        RuleResult::NotChecked,
    ] {
        let _ = writeln!(out, "{:>14}: {}", r.as_str(), report.count(r));
    }
    match report.score() {
        Some(s) => {
            let _ = writeln!(out, "{:>14}: {s:.2}", "score");
        }
        None => {
            let _ = writeln!(out, "{:>14}: n/a", "score");
        }
    }
    let _ = std::io::stdout().write_all(out.as_bytes());

    if let Some(file) = results {
        let xml = scap_scan::to_results_xml(
            &report,
            Path::new(path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("content.xml"),
            &std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                .unwrap_or_else(|_| "localhost".into()),
        );
        let mut opts = OpenOptions::new();
        opts.write(true);
        if force {
            opts.create(true).truncate(true);
        } else {
            opts.create_new(true);
        }
        match opts
            .open(file)
            .and_then(|mut f| f.write_all(xml.as_bytes()))
        {
            Ok(()) => println!("results written to {file}"),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return fail(&format!("{file} already exists (use --force to overwrite)"));
            }
            Err(e) => return fail(&format!("cannot write {file}: {e}")),
        }
    }
    // Same idea as oscap: 2 when something failed or could not be determined.
    if report.has_problems() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

// ── oval-coverage ───────────────────────────────────────────────────────────

pub fn oval_coverage(args: &[&str]) -> ExitCode {
    let usage = "usage: nextscap oval-coverage <file> [--profile ID] [--tailoring FILE]";
    let mut it = args.iter().copied();
    let Some(path) = it.next() else {
        return usage_error(usage);
    };
    let (mut profile_id, mut tailoring) = (None, None);
    while let Some(flag) = it.next() {
        match (flag, it.next()) {
            ("--profile", Some(v)) => profile_id = Some(v),
            ("--tailoring", Some(v)) => tailoring = Some(v),
            _ => return usage_error(usage),
        }
    }
    let parsed = match load(path) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let content = match content_of(&parsed.value, path) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    let (profile, tailored) = match pick_profile(content.benchmark, profile_id, tailoring) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let effective = match resolve_with(content.benchmark, &tailored, &profile) {
        Ok(e) => e,
        Err(e) => return fail(&e.to_string()),
    };
    let selected: std::collections::HashSet<&str> = effective
        .rules
        .iter()
        .filter(|r| r.selected)
        .map(|r| r.id.as_str())
        .collect();

    // Group the OVAL definitions the selected rules point at by document.
    let mut groups: Vec<(std::sync::Arc<oval_engine::Oval>, Vec<String>)> = Vec::new();
    let (mut with_oval, mut without) = (0usize, 0usize);
    for rule in content
        .benchmark
        .rules
        .iter()
        .filter(|r| selected.contains(r.id.as_str()))
    {
        let check = rule.checks.iter().find(|c| {
            c.system.as_deref() == Some("http://oval.mitre.org/XMLSchema/oval-definitions-5")
        });
        let Some((href, name)) = check.and_then(|c| Some((c.href.as_deref()?, c.name.as_deref()?)))
        else {
            without += 1;
            continue;
        };
        let Some(oval) = content.source.oval_for(href) else {
            without += 1;
            continue;
        };
        with_oval += 1;
        match groups
            .iter_mut()
            .find(|(o, _)| std::sync::Arc::ptr_eq(o, &oval))
        {
            Some((_, ids)) => ids.push(name.to_string()),
            None => groups.push((oval, vec![name.to_string()])),
        }
    }
    let mut total = oval_engine::Coverage::default();
    for (oval, ids) in &groups {
        let c = oval_engine::coverage(oval, Some(ids));
        total.definitions += c.definitions;
        total.supported_definitions += c.supported_definitions;
        for (k, (n, ok)) in c.kinds {
            let e = total.kinds.entry(k).or_insert((0, ok));
            e.0 += n;
        }
        for (k, n) in c.blockers {
            *total.blockers.entry(k).or_default() += n;
        }
    }
    let mut out = String::new();
    let _ = writeln!(out, "profile: {}", profile.id);
    let _ = writeln!(out, "rules selected: {}", selected.len());
    let _ = writeln!(out, "  with an OVAL check we can read: {with_oval}");
    let _ = writeln!(
        out,
        "  without one (manual, SCE, OCIL, missing content): {without}"
    );
    let _ = writeln!(
        out,
        "OVAL definitions evaluable by this version: {} of {} ({:.1}%)",
        total.supported_definitions,
        total.definitions,
        total.ratio() * 100.0
    );
    let _ = writeln!(out, "test types reached:");
    let mut kinds: Vec<_> = total.kinds.iter().collect();
    kinds.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.cmp(b.0)));
    for (k, (n, ok)) in kinds {
        let _ = writeln!(
            out,
            "  {:<28} {:>5}  {}",
            k,
            n,
            if *ok {
                "implemented"
            } else {
                "not implemented"
            }
        );
    }
    if !total.blockers.is_empty() {
        let _ = writeln!(out, "other blockers:");
        for (k, n) in &total.blockers {
            let _ = writeln!(out, "  {k}: {n}");
        }
    }
    let _ = std::io::stdout().write_all(out.as_bytes());
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tailor_flags() {
        let a = parse_tailor_args(&[
            "ds.xml",
            "--profile",
            "p",
            "--out",
            "o.xml",
            "--set",
            "v=1",
            "--deselect",
            "r",
            "--force",
        ])
        .unwrap_or_default();
        assert_eq!(a.input, "ds.xml");
        assert_eq!(a.profile, Some("p"));
        assert!(a.force);
        assert_eq!(a.ops.len(), 2);
        assert!(parse_tailor_args(&["ds.xml", "--set", "novalue"]).is_err());
        assert!(parse_tailor_args(&["ds.xml", "--bogus", "x"]).is_err());
        assert!(parse_tailor_args(&["ds.xml", "--out"]).is_err());
    }
}
