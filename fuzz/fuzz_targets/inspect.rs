// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

#![no_main]

use libfuzzer_sys::fuzz_target;
use xml_hardened::{Limits, inspect};

fuzz_target!(|data: &[u8]| {
    // Small limits keep each iteration fast; the property is "never panics, never hangs".
    let limits = Limits {
        max_bytes: 1 << 20,
        max_depth: 64,
        max_nodes: 100_000,
    };
    let _ = inspect(data, &limits);
});
