// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Deterministic XCCDF 1.2 `Tailoring` writer. Output is always well-formed XML:
//! all text and attributes are escaped and characters that are illegal in XML 1.0
//! are dropped.

use crate::profile::TailoringFile;

const NS: &str = "http://checklists.nist.gov/xccdf/1.2";

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().filter(|c| is_xml_char(*c)) {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Serializes a tailoring file.
#[must_use]
pub fn to_xml(t: &TailoringFile) -> String {
    let p = &t.profile;
    let mut x = String::new();
    x.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    x.push_str(&format!(
        "<Tailoring xmlns=\"{NS}\" id=\"{}\">\n",
        escape(&t.id)
    ));
    if let Some(h) = &t.benchmark_href {
        x.push_str(&format!("  <benchmark href=\"{}\"/>\n", escape(h)));
    }
    x.push_str(&format!(
        "  <version time=\"{}\">{}</version>\n",
        escape(&t.version_time),
        escape(&t.version)
    ));
    x.push_str(&format!("  <Profile id=\"{}\"", escape(&p.id)));
    if let Some(e) = &p.extends {
        x.push_str(&format!(" extends=\"{}\"", escape(e)));
    }
    x.push_str(">\n");
    if let Some(title) = &p.title {
        x.push_str(&format!(
            "    <title override=\"true\">{}</title>\n",
            escape(title)
        ));
    }
    if let Some(d) = &p.description {
        x.push_str(&format!(
            "    <description override=\"true\">{}</description>\n",
            escape(d)
        ));
    }
    for (id, sel) in &p.selects {
        x.push_str(&format!(
            "    <select idref=\"{}\" selected=\"{sel}\"/>\n",
            escape(id)
        ));
    }
    for (id, v) in &p.set_values {
        x.push_str(&format!(
            "    <set-value idref=\"{}\">{}</set-value>\n",
            escape(id),
            escape(v)
        ));
    }
    for (id, sel) in &p.refine_values {
        x.push_str(&format!(
            "    <refine-value idref=\"{}\" selector=\"{}\"/>\n",
            escape(id),
            escape(sel)
        ));
    }
    for r in &p.refine_rules {
        x.push_str(&format!("    <refine-rule idref=\"{}\"", escape(&r.idref)));
        if let Some(v) = &r.severity {
            x.push_str(&format!(" severity=\"{}\"", escape(v)));
        }
        if let Some(v) = &r.weight {
            x.push_str(&format!(" weight=\"{}\"", escape(v)));
        }
        if let Some(v) = &r.selector {
            x.push_str(&format!(" selector=\"{}\"", escape(v)));
        }
        x.push_str("/>\n");
    }
    x.push_str("  </Profile>\n</Tailoring>\n");
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup_and_drops_illegal_characters() {
        assert_eq!(escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&apos;");
        assert_eq!(escape("ok\u{0}\u{1}\u{b}end"), "okend");
        assert_eq!(escape("tab\tnl\n"), "tab\tnl\n");
    }
}
