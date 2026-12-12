// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Where the OVAL documents referenced by `check-content-ref` come from.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use oval_engine::Oval;
use scap_parser::{ComponentContent, DataStreamCollection};
use xml_hardened::Limits;

/// Resolves the `href` of a `check-content-ref` to an OVAL document.
pub trait OvalSource {
    /// The document for `href`, or `None` when it cannot be found.
    fn oval_for(&self, href: &str) -> Option<Arc<Oval>>;
}

/// OVAL components of a Source DataStream, found through its catalog entries.
pub struct DataStreamSource {
    by_name: HashMap<String, Arc<Oval>>,
}

impl DataStreamSource {
    /// Indexes every catalog entry that points at an OVAL component.
    #[must_use]
    pub fn new(c: &DataStreamCollection) -> Self {
        let mut by_name = HashMap::new();
        for ds in &c.data_streams {
            // catalog name -> component-ref id -> component id -> content
            let refs: HashMap<&str, &str> = ds
                .dictionaries
                .iter()
                .chain(&ds.checklists)
                .chain(&ds.checks)
                .map(|r| (r.id.as_str(), r.href.trim_start_matches('#')))
                .collect();
            for r in ds
                .dictionaries
                .iter()
                .chain(&ds.checklists)
                .chain(&ds.checks)
            {
                for (name, uri) in &r.catalog {
                    let ref_id = uri.trim_start_matches('#');
                    let Some(component_id) = refs.get(ref_id) else {
                        continue;
                    };
                    if let Some(ComponentContent::Oval(o)) =
                        c.component(component_id).map(|x| &x.content)
                    {
                        by_name.insert(name.clone(), Arc::clone(&o.model));
                    }
                }
            }
        }
        Self { by_name }
    }
}

impl OvalSource for DataStreamSource {
    fn oval_for(&self, href: &str) -> Option<Arc<Oval>> {
        self.by_name.get(href).cloned()
    }
}

/// OVAL files next to a standalone XCCDF file. Only plain file names are accepted, so content
/// cannot make the scanner read files elsewhere on the disk.
pub struct DirectorySource {
    dir: PathBuf,
    limits: Limits,
    cache: std::cell::RefCell<HashMap<String, Option<Arc<Oval>>>>,
}

impl DirectorySource {
    /// Looks for OVAL files in `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            limits: Limits::default(),
            cache: std::cell::RefCell::default(),
        }
    }
}

impl OvalSource for DirectorySource {
    fn oval_for(&self, href: &str) -> Option<Arc<Oval>> {
        let plain = !href.is_empty()
            && !href.contains(['/', '\\'])
            && href != ".."
            && href != "."
            && !href.starts_with('.');
        if !plain {
            return None;
        }
        if let Some(hit) = self.cache.borrow().get(href) {
            return hit.clone();
        }
        let loaded = fs::read(self.dir.join(href))
            .ok()
            .and_then(|bytes| oval_engine::parse_oval_bytes(&bytes, &self.limits).ok())
            .map(Arc::new);
        self.cache
            .borrow_mut()
            .insert(href.to_string(), loaded.clone());
        loaded
    }
}
