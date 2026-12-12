// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! `nextscap` command line interface.

mod cmds;

use std::fs::File;
use std::io::Read;
use std::process::ExitCode;

use scap_parser::{
    ComponentContent, Diagnostics, ScapDocument, Severity, line_col, parse_document,
};
use xml_hardened::{Limits, inspect};

const USAGE: &str = "\
nextscap - next-generation SCAP toolkit (pre-alpha)

USAGE:
    nextscap inspect <file.xml>   Safely parse an XML/SCAP file and print its structure
    nextscap validate <file.xml> [--benchmark <file>]
                                  Parse and validate SCAP content (DataStream, XCCDF, Tailoring,
                                  OVAL, CPE). With --benchmark, also checks a Tailoring file
                                  against that benchmark
    nextscap list <file> profiles|rules|values [--profile ID] [--tailoring FILE]
                                  List benchmark items (rules show the effective state under a profile)
    nextscap scan <file> [--profile ID] [--tailoring FILE] [--root DIR] [--results FILE] [--quiet] [--force]
                                  Evaluate the selected rules on this machine (or a directory tree
                                  given with --root). Exit 2 when a rule fails or is undetermined
    nextscap oval-coverage <file> [--profile ID] [--tailoring FILE]
                                  Report how much of the profile's OVAL this version can evaluate
    nextscap tailor <file> --out <tailoring.xml> [--profile ID] [--id ID] [--title T]
                    [--select RULE] [--deselect RULE] [--set VALUE=X] [--severity RULE=LEVEL] [--force]
                                  Create an XCCDF Tailoring file customizing a profile
    nextscap --version            Print version
    nextscap --help               Print this help

Exit codes: 0 ok, 1 content rejected or unreadable, 2 usage error.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--version"] | ["-V"] => {
            println!("nextscap {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["--help"] | ["-h"] => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        ["inspect", path] => run_inspect(path),
        ["validate", path] => run_validate(path, None),
        ["validate", path, "--benchmark", bench] => run_validate(path, Some(bench)),
        ["list", rest @ ..] => cmds::list(rest),
        ["scan", rest @ ..] => cmds::scan(rest),
        ["oval-coverage", rest @ ..] => cmds::oval_coverage(rest),
        ["tailor", rest @ ..] => cmds::tailor(rest),
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn print_diagnostics(source: &str, d: &Diagnostics) {
    for item in d.items() {
        let tag = match item.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        match &item.range {
            Some(r) => {
                let (line, col) = line_col(source, r.start);
                println!("{tag}[{}] {line}:{col}: {}", item.code, item.message);
            }
            None => println!("{tag}[{}]: {}", item.code, item.message),
        }
    }
    if d.truncated() {
        println!("warning: diagnostics truncated");
    }
}

fn run_validate(path: &str, benchmark: Option<&str>) -> ExitCode {
    let limits = Limits::default();
    let data = match cmds::read_bounded(path, &limits) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let parsed = match parse_document(&data, &limits) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rejected: {e}");
            return ExitCode::from(1);
        }
    };
    println!("file: {path}");
    match &parsed.value {
        ScapDocument::DataStream(c) => {
            println!("type: SCAP DataStream collection");
            println!("data streams: {}", c.data_streams.len());
            for ds in &c.data_streams {
                println!(
                    "  - {} (scap {})",
                    ds.id,
                    ds.scap_version.as_deref().unwrap_or("?")
                );
            }
            for comp in &c.components {
                match &comp.content {
                    ComponentContent::Xccdf(b) => println!(
                        "component {}: XCCDF benchmark, {} profiles, {} groups, {} rules, {} values",
                        comp.id,
                        b.profiles.len(),
                        b.groups.len(),
                        b.rules.len(),
                        b.values.len()
                    ),
                    ComponentContent::Oval(o) => println!(
                        "component {}: OVAL {}, {} definitions, {} tests, {} objects, {} states, {} variables",
                        comp.id,
                        o.schema_version.as_deref().unwrap_or("?"),
                        o.definitions,
                        o.tests,
                        o.objects,
                        o.states,
                        o.variables
                    ),
                    ComponentContent::Cpe(cpe) => {
                        println!("component {}: CPE dictionary, {} items", comp.id, cpe.items);
                    }
                    ComponentContent::Other { root } => {
                        println!("component {}: {root} (not interpreted)", comp.id);
                    }
                }
            }
        }
        ScapDocument::Xccdf(b) => println!(
            "type: XCCDF benchmark '{}', {} profiles, {} groups, {} rules, {} values",
            b.id,
            b.profiles.len(),
            b.groups.len(),
            b.rules.len(),
            b.values.len()
        ),
        ScapDocument::Tailoring(t) => println!(
            "type: XCCDF Tailoring '{}', {} profile(s), benchmark href: {}",
            t.id,
            t.profiles.len(),
            t.benchmark_href.as_deref().unwrap_or("(none)")
        ),
        ScapDocument::Oval(o) => println!(
            "type: OVAL definitions, {} definitions, {} tests",
            o.definitions, o.tests
        ),
        ScapDocument::Cpe(c) => println!("type: CPE dictionary, {} items", c.items),
    }
    // Offsets are byte offsets into the exact bytes that were parsed (valid UTF-8).
    let source = String::from_utf8_lossy(&data);
    print_diagnostics(&source, &parsed.diagnostics);
    let mut cross_errors = 0usize;
    if let (Some(bench_path), ScapDocument::Tailoring(t)) = (benchmark, &parsed.value) {
        match cmds::load(bench_path).and_then(|b| cmds::benchmark_of(&b.value).cloned()) {
            Ok(b) => {
                for p in &t.profiles {
                    let tp = scap_tailor::TailoredProfile::from(p);
                    let d = scap_tailor::validate(&b, &tp);
                    for item in d.items() {
                        println!("error[{}] profile '{}': {}", item.code, p.id, item.message);
                    }
                    cross_errors += d.count(Severity::Error);
                    if let Err(e) = scap_tailor::resolve(&b, &tp) {
                        println!("error[TAILOR-RESOLVE] profile '{}': {e}", p.id);
                        cross_errors += 1;
                    }
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        }
    } else if benchmark.is_some() {
        eprintln!("error: --benchmark only applies to Tailoring files");
        return ExitCode::from(2);
    }
    let d = &parsed.diagnostics;
    println!(
        "result: {} error(s), {} warning(s), {} info",
        d.count(Severity::Error) + cross_errors,
        d.count(Severity::Warning),
        d.count(Severity::Info)
    );
    if d.has_errors() || cross_errors > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_inspect(path: &str) -> ExitCode {
    let limits = Limits::default();
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: cannot open {path}: {e}");
            return ExitCode::from(1);
        }
    };
    // Read at most max_bytes + 1 so oversized input is detected without
    // loading an unbounded file into memory.
    let cap = u64::try_from(limits.max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut data = Vec::new();
    if let Err(e) = file.take(cap).read_to_end(&mut data) {
        eprintln!("error: cannot read {path}: {e}");
        return ExitCode::from(1);
    }
    match inspect(&data, &limits) {
        Ok(i) => {
            println!("file:       {path}");
            println!("root:       {}", i.root_name);
            println!(
                "namespace:  {}",
                i.root_namespace.as_deref().unwrap_or("(none)")
            );
            println!("elements:   {}", i.elements);
            println!("attributes: {}", i.attributes);
            println!("nodes:      {}", i.nodes);
            println!("max depth:  {}", i.max_depth);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rejected: {e}");
            ExitCode::from(1)
        }
    }
}
