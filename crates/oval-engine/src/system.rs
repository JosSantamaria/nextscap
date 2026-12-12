// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! What the evaluator needs from the machine, and the probes for the local one.
//!
//! Probes are typed and read-only: they open files, read `/proc/sys`, or run a fixed program
//! (`rpm -q`) with arguments that were validated. There is no generic "run this shell
//! command" probe. A probe that cannot run here (wrong OS, feature not implemented) says so
//! with [`ProbeError::Unsupported`], which becomes an OVAL `unknown`, never a `true`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::model::{Datatype, Operation};
use crate::value::{RegexCache, compare};

/// Largest file a text probe will read.
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Most directory entries a pattern probe will list.
const MAX_DIR_ENTRIES: usize = 20_000;
/// Most matches one `textfilecontent54` object may produce.
const MAX_MATCHES: usize = 10_000;

/// One value of an object entity after variables were substituted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEntity {
    /// The value (`None` for `xsi:nil`).
    pub value: Option<String>,
    /// How to interpret the value when matching.
    pub operation: Operation,
    /// Declared type.
    pub datatype: Datatype,
}

/// An object ready to be collected.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolvedObject {
    /// Object kind, e.g. `file`.
    pub kind: String,
    /// Entities by name.
    pub entities: BTreeMap<String, ResolvedEntity>,
    /// Behavior attributes.
    pub behaviors: BTreeMap<String, String>,
}

impl ResolvedObject {
    fn value(&self, name: &str) -> Option<&str> {
        self.entities.get(name).and_then(|e| e.value.as_deref())
    }
    fn operation(&self, name: &str) -> Operation {
        self.entities
            .get(name)
            .map_or(Operation::Equals, |e| e.operation)
    }
}

/// An item found on the system.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Item {
    /// False when the object was looked up but is not there (status "does not exist").
    pub exists: bool,
    /// Entity values (several for multi-valued entities).
    pub fields: BTreeMap<String, Vec<String>>,
}

impl Item {
    fn present() -> Self {
        Self {
            exists: true,
            fields: BTreeMap::new(),
        }
    }
    fn absent() -> Self {
        Self::default()
    }
    fn set(mut self, name: &str, value: impl Into<String>) -> Self {
        self.fields.insert(name.to_string(), vec![value.into()]);
        self
    }
}

/// Why a probe could not produce items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// This kind of object (or this form of it) is not implemented, or not possible here.
    Unsupported(String),
    /// The probe tried and failed.
    Failed(String),
}

/// The machine being evaluated.
pub trait System {
    /// Collects the items matching `object`.
    ///
    /// # Errors
    /// [`ProbeError::Unsupported`] or [`ProbeError::Failed`].
    fn collect(&self, object: &ResolvedObject) -> Result<Vec<Item>, ProbeError>;
}

/// Runs a fixed program with fixed arguments and returns stdout and the exit success flag.
/// Exists so tests can supply canned output.
pub trait CommandRunner {
    /// Runs `program args...`.
    ///
    /// # Errors
    /// A message when the program could not be started.
    fn run(&self, program: &str, args: &[&str]) -> Result<(String, bool), String>;
}

/// Real process execution (no shell; arguments are passed as an argv vector).
pub struct ProcessRunner;

impl CommandRunner for ProcessRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<(String, bool), String> {
        let out = std::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {program}: {e}"))?;
        Ok((
            String::from_utf8_lossy(&out.stdout).into_owned(),
            out.status.success(),
        ))
    }
}

/// The machine this process runs on (or a directory tree standing in for it).
pub struct LocalSystem {
    root: PathBuf,
    /// Probes that need Linux specifics run when this is true.
    linux_like: bool,
    runner: Box<dyn CommandRunner>,
    regexes: RefCell<RegexCache>,
}

impl Default for LocalSystem {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalSystem {
    /// The real machine.
    #[must_use]
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
            linux_like: cfg!(target_os = "linux"),
            runner: Box::new(ProcessRunner),
            regexes: RefCell::default(),
        }
    }

    /// A directory tree standing in for the machine root (an unpacked image, or a test fixture).
    /// Linux-style probes (sysctl, rpm) are enabled because the tree is the source of truth.
    #[must_use]
    pub fn with_root(root: impl Into<PathBuf>, runner: Box<dyn CommandRunner>) -> Self {
        Self {
            root: root.into(),
            linux_like: true,
            runner,
            regexes: RefCell::default(),
        }
    }

    fn real(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn family(&self) -> &'static str {
        match std::env::consts::OS {
            "linux" => "linux",
            "macos" => "macos",
            "windows" => "windows",
            _ => "unix",
        }
    }

    /// Lists the file names of `dir` matching an entity (equals, or pattern match).
    fn names(
        &self,
        dir: &Path,
        obj: &ResolvedObject,
        entity: &str,
    ) -> Result<Vec<String>, ProbeError> {
        let Some(want) = obj.value(entity) else {
            return Ok(Vec::new());
        };
        match obj.operation(entity) {
            Operation::Equals => Ok(vec![want.to_string()]),
            Operation::PatternMatch => {
                let mut cache = self.regexes.borrow_mut();
                let re = cache
                    .get(want, false, false, false)
                    .map_err(ProbeError::Failed)?;
                let Ok(rd) = fs::read_dir(dir) else {
                    return Ok(Vec::new());
                };
                let mut out: Vec<String> = rd
                    .flatten()
                    .take(MAX_DIR_ENTRIES)
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| re.is_match(n))
                    .collect();
                out.sort();
                Ok(out)
            }
            op => Err(ProbeError::Unsupported(format!(
                "{entity} with operation {op:?}"
            ))),
        }
    }

    /// Resolves `path` + `filename` (or `filepath`) into concrete (dir, name) pairs.
    fn files(&self, obj: &ResolvedObject) -> Result<Vec<(String, Option<String>)>, ProbeError> {
        if let Some(fp) = obj.value("filepath") {
            if obj.operation("filepath") != Operation::Equals {
                return Err(ProbeError::Unsupported(
                    "filepath with a pattern".to_string(),
                ));
            }
            let (dir, name) = match fp.rsplit_once('/') {
                Some((d, n)) => (if d.is_empty() { "/" } else { d }, n),
                None => ("/", fp),
            };
            return Ok(vec![(dir.to_string(), Some(name.to_string()))]);
        }
        let Some(path) = obj.value("path") else {
            return Err(ProbeError::Unsupported("object without a path".to_string()));
        };
        if obj.operation("path") != Operation::Equals {
            return Err(ProbeError::Unsupported(
                "path with a pattern or comparison".to_string(),
            ));
        }
        if obj.behaviors.get("recurse").is_some_and(|r| r != "none") {
            return Err(ProbeError::Unsupported(
                "recursive file behavior".to_string(),
            ));
        }
        if obj.entities.contains_key("filename") && obj.value("filename").is_none() {
            // `xsi:nil` filename: the directory itself.
            return Ok(vec![(path.to_string(), None)]);
        }
        if !obj.entities.contains_key("filename") {
            return Ok(vec![(path.to_string(), None)]);
        }
        let names = self.names(&self.real(path), obj, "filename")?;
        Ok(names
            .into_iter()
            .map(|n| (path.to_string(), Some(n)))
            .collect())
    }

    fn textfilecontent54(&self, obj: &ResolvedObject) -> Result<Vec<Item>, ProbeError> {
        let Some(pattern) = obj.value("pattern") else {
            return Err(ProbeError::Unsupported(
                "textfilecontent54 without a pattern".to_string(),
            ));
        };
        let flag = |name: &str, default: bool| {
            obj.behaviors
                .get(name)
                .map_or(default, |v| v == "true" || v == "1")
        };
        let (ignore_case, multiline, dot_all) = (
            flag("ignore_case", false),
            flag("multiline", true),
            flag("singleline", false),
        );
        let instance_op = obj.operation("instance");
        let instance_val = obj.value("instance").unwrap_or("1").to_string();

        let mut items = Vec::new();
        for (dir, name) in self.files(obj)? {
            let Some(name) = name else {
                return Err(ProbeError::Unsupported(
                    "textfilecontent54 on a directory".to_string(),
                ));
            };
            let file_path = self.real(&dir).join(&name);
            let filepath = format!("{}/{name}", dir.trim_end_matches('/'));
            let base = |i: Item| {
                i.set("path", dir.clone())
                    .set("filename", name.clone())
                    .set("filepath", filepath.clone())
            };
            let mut text = String::new();
            match fs::File::open(&file_path) {
                Ok(f) => {
                    let mut bytes = Vec::new();
                    f.take(MAX_FILE_BYTES + 1)
                        .read_to_end(&mut bytes)
                        .map_err(|e| ProbeError::Failed(format!("cannot read {filepath}: {e}")))?;
                    if bytes.len() as u64 > MAX_FILE_BYTES {
                        return Err(ProbeError::Failed(format!(
                            "{filepath} is larger than the allowed size"
                        )));
                    }
                    text.push_str(&String::from_utf8_lossy(&bytes));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    items.push(base(Item::absent()));
                    continue;
                }
                Err(e) => return Err(ProbeError::Failed(format!("cannot open {filepath}: {e}"))),
            }
            let mut cache = self.regexes.borrow_mut();
            let re = cache
                .get(pattern, ignore_case, multiline, dot_all)
                .map_err(ProbeError::Failed)?;
            for (idx, caps) in re.captures_iter(&text).enumerate().take(MAX_MATCHES) {
                let n = (idx + 1).to_string();
                let mut cmp = RegexCache::default();
                if !compare(&mut cmp, &n, instance_op, &Datatype::Int, &instance_val)
                    .map_err(ProbeError::Failed)?
                {
                    continue;
                }
                let mut item = base(Item::present())
                    .set("pattern", pattern)
                    .set("instance", n);
                item = item.set("text", caps.get(0).map_or("", |m| m.as_str()));
                let groups: Vec<String> = (1..caps.len())
                    .map(|g| {
                        caps.get(g)
                            .map_or(String::new(), |m| m.as_str().to_string())
                    })
                    .collect();
                item.fields.insert("subexpression".to_string(), groups);
                items.push(item);
            }
        }
        Ok(items)
    }

    #[cfg(unix)]
    fn file(&self, obj: &ResolvedObject) -> Result<Vec<Item>, ProbeError> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let mut items = Vec::new();
        for (dir, name) in self.files(obj)? {
            let rel = match &name {
                Some(n) => format!("{}/{n}", dir.trim_end_matches('/')),
                None => dir.clone(),
            };
            let mut item = Item::present().set("path", dir.clone());
            if let Some(n) = &name {
                item = item.set("filename", n.clone());
            }
            item = item.set("filepath", rel.clone());
            let meta = match fs::symlink_metadata(self.real(&rel)) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut gone = Item::absent().set("path", dir.clone());
                    if let Some(n) = &name {
                        gone = gone.set("filename", n.clone());
                    }
                    items.push(gone);
                    continue;
                }
                Err(e) => return Err(ProbeError::Failed(format!("cannot stat {rel}: {e}"))),
            };
            let ft = meta.file_type();
            let kind = if ft.is_symlink() {
                "symbolic link"
            } else if ft.is_dir() {
                "directory"
            } else if ft.is_file() {
                "regular"
            } else if ft.is_fifo() {
                "fifo"
            } else if ft.is_socket() {
                "socket"
            } else if ft.is_block_device() {
                "block"
            } else {
                "character"
            };
            let mode = meta.mode();
            let bit = |m: u32| if mode & m != 0 { "true" } else { "false" };
            item = item
                .set("type", kind)
                .set("size", meta.size().to_string())
                .set("user_id", meta.uid().to_string())
                .set("group_id", meta.gid().to_string())
                .set("suid", bit(0o4000))
                .set("sgid", bit(0o2000))
                .set("sticky", bit(0o1000))
                .set("uread", bit(0o400))
                .set("uwrite", bit(0o200))
                .set("uexec", bit(0o100))
                .set("gread", bit(0o040))
                .set("gwrite", bit(0o020))
                .set("gexec", bit(0o010))
                .set("oread", bit(0o004))
                .set("owrite", bit(0o002))
                .set("oexec", bit(0o001));
            items.push(item);
        }
        Ok(items)
    }

    #[cfg(not(unix))]
    fn file(&self, _obj: &ResolvedObject) -> Result<Vec<Item>, ProbeError> {
        Err(ProbeError::Unsupported(
            "the file probe needs a Unix system".to_string(),
        ))
    }

    fn sysctl(&self, obj: &ResolvedObject) -> Result<Vec<Item>, ProbeError> {
        if !self.linux_like {
            return Err(ProbeError::Unsupported("sysctl needs Linux".to_string()));
        }
        let Some(name) = obj.value("name") else {
            return Err(ProbeError::Unsupported("sysctl without a name".to_string()));
        };
        if obj.operation("name") != Operation::Equals {
            return Err(ProbeError::Unsupported(
                "sysctl name with a pattern".to_string(),
            ));
        }
        let valid = !name.is_empty()
            && name.split('.').all(|p| {
                !p.is_empty()
                    && p != ".."
                    && p.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            });
        if !valid {
            return Err(ProbeError::Failed(format!("invalid sysctl name '{name}'")));
        }
        let path = self.root.join("proc/sys").join(name.replace('.', "/"));
        match fs::read_to_string(&path) {
            Ok(v) => Ok(vec![
                Item::present().set("name", name).set("value", v.trim()),
            ]),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(vec![Item::absent().set("name", name)])
            }
            Err(e) => Err(ProbeError::Failed(format!("cannot read {name}: {e}"))),
        }
    }

    fn rpminfo(&self, obj: &ResolvedObject) -> Result<Vec<Item>, ProbeError> {
        if !self.linux_like {
            return Err(ProbeError::Unsupported(
                "rpminfo needs an RPM-based Linux system".to_string(),
            ));
        }
        let Some(name) = obj.value("name") else {
            return Err(ProbeError::Unsupported(
                "rpminfo without a name".to_string(),
            ));
        };
        const FORMAT: &str =
            "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SIGPGP:pgpsig}\n";
        let (out, ok) = match obj.operation("name") {
            Operation::Equals => {
                let valid = !name.is_empty()
                    && !name.starts_with('-')
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'));
                if !valid {
                    return Err(ProbeError::Failed(format!("invalid package name '{name}'")));
                }
                self.runner
                    .run("rpm", &["-q", "--queryformat", FORMAT, "--", name])
            }
            Operation::PatternMatch => self.runner.run("rpm", &["-qa", "--queryformat", FORMAT]),
            op => return Err(ProbeError::Unsupported(format!("rpminfo name with {op:?}"))),
        }
        .map_err(ProbeError::Failed)?;

        let mut items = Vec::new();
        for line in out.lines().take(MAX_DIR_ENTRIES) {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 6 {
                continue;
            }
            let epoch = if f[1] == "(none)" { "0" } else { f[1] };
            if obj.operation("name") == Operation::PatternMatch {
                let mut cache = self.regexes.borrow_mut();
                if !cache
                    .get(name, false, false, false)
                    .map_err(ProbeError::Failed)?
                    .is_match(f[0])
                {
                    continue;
                }
            }
            let key = f[5].rsplit("Key ID ").next().unwrap_or("").trim();
            let key = if f[5].contains("Key ID") { key } else { "" };
            items.push(
                Item::present()
                    .set("name", f[0])
                    .set("epoch", epoch)
                    .set("version", f[2])
                    .set("release", f[3])
                    .set("arch", f[4])
                    .set("evr", format!("{epoch}:{}-{}", f[2], f[3]))
                    .set("signature_keyid", key),
            );
        }
        if items.is_empty() && obj.operation("name") == Operation::Equals {
            // `rpm -q` exits non-zero and prints "package X is not installed".
            if ok || out.contains("is not installed") {
                return Ok(vec![Item::absent().set("name", name)]);
            }
            return Err(ProbeError::Failed(format!("rpm failed for {name}")));
        }
        Ok(items)
    }
}

impl System for LocalSystem {
    fn collect(&self, obj: &ResolvedObject) -> Result<Vec<Item>, ProbeError> {
        match obj.kind.as_str() {
            "family" => Ok(vec![Item::present().set("family", self.family())]),
            "textfilecontent54" => self.textfilecontent54(obj),
            "file" => self.file(obj),
            "sysctl" => self.sysctl(obj),
            "rpminfo" => self.rpminfo(obj),
            other => Err(ProbeError::Unsupported(format!("object type '{other}'"))),
        }
    }
}

/// Object kinds [`LocalSystem`] implements (plus `variable`, handled by the evaluator).
pub const SUPPORTED_KINDS: &[&str] = &[
    "family",
    "textfilecontent54",
    "file",
    "sysctl",
    "rpminfo",
    "variable",
];
