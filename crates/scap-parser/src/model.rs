// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Typed, read-only view of SCAP content.
//!
//! Every item keeps the byte `range` of its element in the source text so an
//! editor can jump to it and apply text-preserving edits.

use std::ops::Range;

/// A reference from a Profile/Rule to another benchmark item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdRef {
    /// Referenced item id.
    pub idref: String,
    /// Source range of the referencing element.
    pub range: Range<usize>,
}

/// `<select>` in a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Select {
    /// Target and location.
    pub target: IdRef,
    /// Whether the item is selected.
    pub selected: bool,
}

/// `<set-value>` in a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetValue {
    /// Target and location.
    pub target: IdRef,
    /// Value text.
    pub value: String,
}

/// `<refine-value>` in a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefineValue {
    /// Target and location.
    pub target: IdRef,
    /// Chosen selector.
    pub selector: Option<String>,
}

/// `<refine-rule>` in a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefineRule {
    /// Target and location.
    pub target: IdRef,
    /// Overridden severity.
    pub severity: Option<String>,
    /// Overridden weight.
    pub weight: Option<String>,
    /// Chosen selector.
    pub selector: Option<String>,
}

/// XCCDF Profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Profile id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Description text.
    pub description: Option<String>,
    /// Id of the extended profile.
    pub extends: Option<String>,
    /// Abstract profiles cannot be selected directly.
    pub is_abstract: bool,
    /// Rule/group selections.
    pub selects: Vec<Select>,
    /// Value assignments.
    pub set_values: Vec<SetValue>,
    /// Value refinements.
    pub refine_values: Vec<RefineValue>,
    /// Rule refinements.
    pub refine_rules: Vec<RefineRule>,
    /// Source range.
    pub range: Range<usize>,
}

/// Reference to check content (e.g. an OVAL definition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRef {
    /// Check system URI.
    pub system: Option<String>,
    /// `check-content-ref` href.
    pub href: Option<String>,
    /// `check-content-ref` name (e.g. OVAL definition id).
    pub name: Option<String>,
    /// True when the check embeds its content inline.
    pub inline: bool,
    /// `check-export` entries: (XCCDF value id, exported variable name).
    pub exports: Vec<(String, String)>,
}

/// XCCDF Rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Rule id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Severity attribute.
    pub severity: Option<String>,
    /// Default selection state.
    pub selected: bool,
    /// Parent group id.
    pub parent: Option<String>,
    /// Checks.
    pub checks: Vec<CheckRef>,
    /// Source range.
    pub range: Range<usize>,
}

/// XCCDF Group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Group id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Parent group id.
    pub parent: Option<String>,
    /// Default selection state (a deselected group deselects everything inside).
    pub selected: bool,
    /// Source range.
    pub range: Range<usize>,
}

/// XCCDF Value (tailorable variable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    /// Value id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Declared type (`string`, `number`, `boolean`).
    pub value_type: String,
    /// Default value text, if present.
    pub default: Option<String>,
    /// Selectors and their values.
    pub options: Vec<(Option<String>, String)>,
    /// Source range.
    pub range: Range<usize>,
}

/// XCCDF Benchmark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Benchmark {
    /// Benchmark id.
    pub id: String,
    /// Title.
    pub title: Option<String>,
    /// Version text.
    pub version: Option<String>,
    /// Profiles.
    pub profiles: Vec<Profile>,
    /// Groups, flattened.
    pub groups: Vec<Group>,
    /// Rules, flattened.
    pub rules: Vec<Rule>,
    /// Values.
    pub values: Vec<Value>,
    /// Source range.
    pub range: Range<usize>,
}

/// Kind of a DataStream component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComponentContent {
    /// XCCDF benchmark.
    Xccdf(Box<Benchmark>),
    /// OVAL definitions (summary only until the OVAL engine exists).
    Oval(OvalSummary),
    /// CPE dictionary.
    Cpe(CpeSummary),
    /// Any other root element.
    Other {
        /// Local name of the root element.
        root: String,
    },
}

/// Counts of OVAL elements, plus the parsed model for evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OvalSummary {
    /// The parsed definitions, tests, objects, states and variables.
    pub model: std::sync::Arc<oval_engine::Oval>,
    /// `schema_version` from the generator.
    pub schema_version: Option<String>,
    /// Definition count.
    pub definitions: usize,
    /// Test count.
    pub tests: usize,
    /// Object count.
    pub objects: usize,
    /// State count.
    pub states: usize,
    /// Variable count.
    pub variables: usize,
}

/// CPE dictionary summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpeSummary {
    /// Number of `cpe-item` entries.
    pub items: usize,
}

/// `ds:component`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Component id.
    pub id: String,
    /// Content.
    pub content: ComponentContent,
    /// Source range.
    pub range: Range<usize>,
}

/// `ds:component-ref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentRef {
    /// Reference id.
    pub id: String,
    /// `xlink:href` (normally `#component-id`).
    pub href: String,
    /// Catalog `uri` entries: (name, uri).
    pub catalog: Vec<(String, String)>,
    /// Source range.
    pub range: Range<usize>,
}

/// `ds:data-stream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataStream {
    /// Data stream id.
    pub id: String,
    /// SCAP version attribute.
    pub scap_version: Option<String>,
    /// Use case attribute.
    pub use_case: Option<String>,
    /// Dictionaries (CPE).
    pub dictionaries: Vec<ComponentRef>,
    /// Checklists (XCCDF).
    pub checklists: Vec<ComponentRef>,
    /// Checks (OVAL, OCIL, SCE).
    pub checks: Vec<ComponentRef>,
    /// Source range.
    pub range: Range<usize>,
}

/// `ds:data-stream-collection`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataStreamCollection {
    /// Collection id.
    pub id: Option<String>,
    /// Data streams.
    pub data_streams: Vec<DataStream>,
    /// Components.
    pub components: Vec<Component>,
}

impl DataStreamCollection {
    /// Finds a component by id.
    #[must_use]
    pub fn component(&self, id: &str) -> Option<&Component> {
        self.components.iter().find(|c| c.id == id)
    }
}

/// XCCDF `Tailoring` document: profiles that customize a benchmark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tailoring {
    /// Tailoring id.
    pub id: String,
    /// `benchmark/@href` (reference to the benchmark file).
    pub benchmark_href: Option<String>,
    /// Version text.
    pub version: Option<String>,
    /// Version `time` attribute.
    pub version_time: Option<String>,
    /// Tailoring profiles.
    pub profiles: Vec<Profile>,
    /// Source range.
    pub range: Range<usize>,
}
