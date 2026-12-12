// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

//! `nextscap` command line interface.

use std::fs::File;
use std::io::Read;
use std::process::ExitCode;

use xml_hardened::{Limits, inspect};

const USAGE: &str = "\
nextscap - next-generation SCAP toolkit (pre-alpha)

USAGE:
    nextscap inspect <file.xml>   Safely parse an XML/SCAP file and print its structure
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
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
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
