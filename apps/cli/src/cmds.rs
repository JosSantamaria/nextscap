// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! `list` and `tailor` commands plus shared loading helpers.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use scap_parser::{Benchmark, ComponentContent, Parsed, ScapDocument, parse_document};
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

fn utc_now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil-from-days (Howard Hinnant's algorithm), days since 1970-01-01.
    let z = i64::try_from(days).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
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
    let mut session = match Session::new_from_base(b, t.profile, &new_id) {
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
        version_time: utc_now_iso(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_time_has_expected_shape() {
        let s = utc_now_iso();
        assert_eq!(s.len(), 19);
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[10..11], "T");
    }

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
