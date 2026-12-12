// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

//! NextSCAP Workbench entry point.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    nextscap_workbench_lib::run();
}
