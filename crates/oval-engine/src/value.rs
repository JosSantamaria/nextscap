// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Typed comparison of an item value with an expected value.

use std::cmp::Ordering;
use std::collections::HashMap;

use regex::{Regex, RegexBuilder};

use crate::model::{Datatype, Operation};

/// Largest compiled regex we accept.
const REGEX_SIZE_LIMIT: usize = 8 * 1024 * 1024;
/// Longest pattern we accept.
const MAX_PATTERN_LEN: usize = 16 * 1024;

/// Compiled-pattern cache. Patterns repeat a lot across a benchmark.
#[derive(Default)]
pub struct RegexCache {
    map: HashMap<(String, bool, bool, bool), Result<Regex, String>>,
}

impl RegexCache {
    /// Compiles (or reuses) a pattern. The `regex` crate runs in linear time, so a hostile
    /// pattern cannot cause catastrophic backtracking; PCRE-only constructs (lookaround,
    /// backreferences) are reported as errors instead of being guessed.
    ///
    /// # Errors
    /// Returns a message when the pattern is too long, too large or uses unsupported syntax.
    pub fn get(
        &mut self,
        pattern: &str,
        ignore_case: bool,
        multiline: bool,
        dot_all: bool,
    ) -> Result<&Regex, String> {
        let key = (pattern.to_string(), ignore_case, multiline, dot_all);
        self.map
            .entry(key)
            .or_insert_with(|| {
                if pattern.len() > MAX_PATTERN_LEN {
                    return Err("pattern too long".to_string());
                }
                RegexBuilder::new(pattern)
                    .case_insensitive(ignore_case)
                    .multi_line(multiline)
                    .dot_matches_new_line(dot_all)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|e| format!("unsupported pattern: {e}"))
            })
            .as_ref()
            .map_err(Clone::clone)
    }
}

fn ord_test(op: Operation, o: Ordering) -> Option<bool> {
    Some(match op {
        Operation::Equals => o == Ordering::Equal,
        Operation::NotEqual => o != Ordering::Equal,
        Operation::GreaterThan => o == Ordering::Greater,
        Operation::LessThan => o == Ordering::Less,
        Operation::GreaterThanOrEqual => o != Ordering::Less,
        Operation::LessThanOrEqual => o != Ordering::Greater,
        _ => return None,
    })
}

/// Splits a version into tokens on any non-alphanumeric character.
fn version_tokens(v: &str) -> Vec<&str> {
    v.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect()
}

fn version_cmp(a: &str, b: &str) -> Ordering {
    let (ta, tb) = (version_tokens(a), version_tokens(b));
    for i in 0..ta.len().max(tb.len()) {
        let (x, y) = (
            ta.get(i).copied().unwrap_or("0"),
            tb.get(i).copied().unwrap_or("0"),
        );
        let o = match (x.parse::<u128>(), y.parse::<u128>()) {
            (Ok(n), Ok(m)) => n.cmp(&m),
            _ => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// RPM's `rpmvercmp` for a single version or release string.
fn rpmvercmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    loop {
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' && a[i] != b'^' {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' && b[j] != b'^' {
            j += 1;
        }
        // tilde sorts before everything, even the end of the string
        match (a.get(i) == Some(&b'~'), b.get(j) == Some(&b'~')) {
            (true, true) => {
                i += 1;
                j += 1;
                continue;
            }
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        // caret sorts after the end of a string but before anything else
        match (a.get(i) == Some(&b'^'), b.get(j) == Some(&b'^')) {
            (true, true) => {
                i += 1;
                j += 1;
                continue;
            }
            (true, false) => {
                return if j >= b.len() {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (false, true) => {
                return if i >= a.len() {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            _ => {}
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        let numeric = a[i].is_ascii_digit();
        let (si, sj) = (i, j);
        if numeric {
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
        } else {
            while i < a.len() && a[i].is_ascii_alphabetic() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_alphabetic() {
                j += 1;
            }
        }
        let (sa, sb) = (&a[si..i], &b[sj..j]);
        if sb.is_empty() {
            // segments of different kinds: numeric is newer than alpha
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let o = if numeric {
            let (sa, sb) = (trim_zeros(sa), trim_zeros(sb));
            sa.len().cmp(&sb.len()).then_with(|| sa.cmp(sb))
        } else {
            sa.cmp(sb)
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    match (i >= a.len(), j >= b.len()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        _ => Ordering::Greater,
    }
}

fn trim_zeros(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&c| c == b'0').count();
    &s[n..]
}

/// Compares `epoch:version-release` strings (a missing epoch is 0).
fn evr_cmp(a: &str, b: &str) -> Ordering {
    fn split(s: &str) -> (u64, &str, &str) {
        let (epoch, rest) = match s.split_once(':') {
            Some((e, r)) => (e.parse().unwrap_or(0), r),
            None => (0, s),
        };
        match rest.rsplit_once('-') {
            Some((v, r)) => (epoch, v, r),
            None => (epoch, rest, ""),
        }
    }
    let ((ea, va, ra), (eb, vb, rb)) = (split(a), split(b));
    ea.cmp(&eb)
        .then_with(|| rpmvercmp(va, vb))
        .then_with(|| rpmvercmp(ra, rb))
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// Does `item` satisfy `op` against `expected`?
///
/// # Errors
/// Returns a message when the values cannot be interpreted with the datatype, or the operation
/// does not apply to it. Callers turn that into an OVAL `error` result, never into `true`.
pub fn compare(
    cache: &mut RegexCache,
    item: &str,
    op: Operation,
    datatype: &Datatype,
    expected: &str,
) -> Result<bool, String> {
    if op == Operation::PatternMatch {
        return Ok(cache.get(expected, false, false, false)?.is_match(item));
    }
    match datatype {
        Datatype::String | Datatype::Other(_) => match op {
            Operation::CaseInsensitiveEquals => Ok(item.to_lowercase() == expected.to_lowercase()),
            Operation::CaseInsensitiveNotEqual => {
                Ok(item.to_lowercase() != expected.to_lowercase())
            }
            Operation::Equals | Operation::NotEqual => {
                Ok(ord_test(op, item.cmp(expected)).unwrap_or(false))
            }
            _ => Err(format!("operation {op:?} does not apply to strings")),
        },
        Datatype::Int => {
            let a: i128 = item
                .trim()
                .parse()
                .map_err(|_| format!("'{item}' is not an integer"))?;
            let b: i128 = expected
                .trim()
                .parse()
                .map_err(|_| format!("'{expected}' is not an integer"))?;
            match op {
                Operation::BitwiseAnd => Ok(a & b == b),
                Operation::BitwiseOr => Err("bitwise or is not supported".to_string()),
                _ => ord_test(op, a.cmp(&b))
                    .ok_or_else(|| format!("operation {op:?} does not apply to integers")),
            }
        }
        Datatype::Float => {
            let a: f64 = item
                .trim()
                .parse()
                .map_err(|_| format!("'{item}' is not a number"))?;
            let b: f64 = expected
                .trim()
                .parse()
                .map_err(|_| format!("'{expected}' is not a number"))?;
            let o = a.partial_cmp(&b).ok_or("NaN cannot be compared")?;
            ord_test(op, o).ok_or_else(|| format!("operation {op:?} does not apply to numbers"))
        }
        Datatype::Boolean => {
            let a = parse_bool(item).ok_or_else(|| format!("'{item}' is not a boolean"))?;
            let b = parse_bool(expected).ok_or_else(|| format!("'{expected}' is not a boolean"))?;
            match op {
                Operation::Equals => Ok(a == b),
                Operation::NotEqual => Ok(a != b),
                _ => Err(format!("operation {op:?} does not apply to booleans")),
            }
        }
        Datatype::Version => ord_test(op, version_cmp(item, expected))
            .ok_or_else(|| format!("operation {op:?} does not apply to versions")),
        Datatype::EvrString => ord_test(op, evr_cmp(item, expected))
            .ok_or_else(|| format!("operation {op:?} does not apply to EVR strings")),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn c(item: &str, op: Operation, dt: Datatype, exp: &str) -> Result<bool, String> {
        compare(&mut RegexCache::default(), item, op, &dt, exp)
    }

    #[test]
    fn strings_and_patterns() {
        assert_eq!(
            c("abc", Operation::Equals, Datatype::String, "abc"),
            Ok(true)
        );
        assert_eq!(
            c("abc", Operation::NotEqual, Datatype::String, "abd"),
            Ok(true)
        );
        assert_eq!(
            c(
                "ABC",
                Operation::CaseInsensitiveEquals,
                Datatype::String,
                "abc"
            ),
            Ok(true)
        );
        assert_eq!(
            c(
                "PermitRootLogin no",
                Operation::PatternMatch,
                Datatype::String,
                r"^PermitRootLogin\s+no$"
            ),
            Ok(true)
        );
        assert!(
            c("x", Operation::PatternMatch, Datatype::String, "[")
                .unwrap_err()
                .starts_with("unsupported pattern")
        );
        assert!(c("a", Operation::GreaterThan, Datatype::String, "b").is_err());
        // PCRE-only syntax is reported, not guessed
        assert!(c("a", Operation::PatternMatch, Datatype::String, "(?=a)a").is_err());
    }

    #[test]
    fn integers_booleans_floats() {
        assert_eq!(
            c("10", Operation::GreaterThanOrEqual, Datatype::Int, "10"),
            Ok(true)
        );
        assert_eq!(
            c("9", Operation::GreaterThan, Datatype::Int, "10"),
            Ok(false)
        );
        assert_eq!(c(" 7 ", Operation::Equals, Datatype::Int, "7"), Ok(true));
        assert!(c("x", Operation::Equals, Datatype::Int, "7").is_err());
        assert!(c("0o755", Operation::Equals, Datatype::Int, "1").is_err());
        assert_eq!(c("7", Operation::BitwiseAnd, Datatype::Int, "5"), Ok(true));
        assert_eq!(c("6", Operation::BitwiseAnd, Datatype::Int, "1"), Ok(false));
        assert_eq!(
            c("1", Operation::Equals, Datatype::Boolean, "true"),
            Ok(true)
        );
        assert_eq!(
            c("false", Operation::NotEqual, Datatype::Boolean, "true"),
            Ok(true)
        );
        assert!(c("maybe", Operation::Equals, Datatype::Boolean, "true").is_err());
        assert_eq!(
            c("1.5", Operation::LessThan, Datatype::Float, "2"),
            Ok(true)
        );
        assert!(c("NaN", Operation::LessThan, Datatype::Float, "2").is_err());
    }

    #[test]
    fn versions_and_rpm_evr() {
        assert_eq!(
            c("1.10", Operation::GreaterThan, Datatype::Version, "1.9"),
            Ok(true)
        );
        assert_eq!(
            c("1.0", Operation::Equals, Datatype::Version, "1.0.0"),
            Ok(true)
        );
        assert_eq!(
            c(
                "2:1.0-1",
                Operation::GreaterThan,
                Datatype::EvrString,
                "1:9.9-9"
            ),
            Ok(true)
        );
        assert_eq!(
            c("1.0-1", Operation::Equals, Datatype::EvrString, "0:1.0-1"),
            Ok(true)
        );
        assert_eq!(
            c(
                "1.0-2.1",
                Operation::GreaterThan,
                Datatype::EvrString,
                "1.0-2"
            ),
            Ok(true)
        );
        assert_eq!(
            c(
                "1.0~rc1-1",
                Operation::LessThan,
                Datatype::EvrString,
                "1.0-1"
            ),
            Ok(true)
        );
        assert_eq!(
            c("1.0a-1", Operation::LessThan, Datatype::EvrString, "1.0-1"),
            Ok(false)
        );
        assert_eq!(
            c(
                "1.2.10-1",
                Operation::GreaterThan,
                Datatype::EvrString,
                "1.2.9-1"
            ),
            Ok(true)
        );
    }

    #[test]
    fn rpmvercmp_matches_known_results() {
        // Cases from rpm's own test-suite.
        for (a, b, want) in [
            ("1.0", "1.0", Ordering::Equal),
            ("1.0", "2.0", Ordering::Less),
            ("2.0.1", "2.0", Ordering::Greater),
            ("5.5p1", "5.5p2", Ordering::Less),
            ("5.5p10", "5.5p1", Ordering::Greater),
            ("10xyz", "10.1xyz", Ordering::Less),
            ("xyz10", "xyz10.1", Ordering::Less),
            ("xyz.4", "8", Ordering::Less),
            ("5.0", "5", Ordering::Greater),
            ("1.0~rc1", "1.0", Ordering::Less),
            ("1.0^", "1.0", Ordering::Greater),
            ("1.0^git1", "1.0.1", Ordering::Less),
            ("0.0.01", "0.0.1", Ordering::Equal),
        ] {
            assert_eq!(rpmvercmp(a, b), want, "{a} vs {b}");
            assert_eq!(rpmvercmp(b, a), want.reverse(), "{b} vs {a}");
        }
    }
}
