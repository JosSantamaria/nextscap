// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! Typed model of an OVAL definitions document (the parts the evaluator uses).

use std::collections::HashMap;

/// Logical operator of a criteria group or a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    /// All must hold.
    And,
    /// At least one must hold.
    Or,
    /// Exactly one must hold.
    One,
    /// An odd number must hold.
    Xor,
}

/// How many of a set of values must satisfy a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// All.
    All,
    /// At least one.
    AtLeastOne,
    /// None.
    NoneSatisfy,
    /// Exactly one.
    OnlyOne,
}

/// Existence requirement of a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existence {
    /// Every matching item exists.
    AllExist,
    /// Always satisfied.
    AnyExist,
    /// One or more exist.
    AtLeastOneExists,
    /// None exist.
    NoneExist,
    /// Exactly one exists.
    OnlyOneExists,
}

/// Data type of an entity value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Datatype {
    /// Text.
    String,
    /// Integer.
    Int,
    /// Floating point.
    Float,
    /// Boolean.
    Boolean,
    /// Dotted version.
    Version,
    /// RPM epoch:version-release.
    EvrString,
    /// Anything else (compared as text).
    Other(String),
}

/// Comparison operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Equal.
    Equals,
    /// Not equal.
    NotEqual,
    /// Equal ignoring case.
    CaseInsensitiveEquals,
    /// Not equal ignoring case.
    CaseInsensitiveNotEqual,
    /// Greater.
    GreaterThan,
    /// Less.
    LessThan,
    /// Greater or equal.
    GreaterThanOrEqual,
    /// Less or equal.
    LessThanOrEqual,
    /// All bits of the state are set in the item.
    BitwiseAnd,
    /// Any bit of the state is set in the item.
    BitwiseOr,
    /// Regular expression search.
    PatternMatch,
}

/// An entity of an object or a state (`<path>`, `<pattern>`, `<text>`...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityDef {
    /// Local element name.
    pub name: String,
    /// Literal value (absent when `var_ref` is used or the entity is nil).
    pub value: Option<String>,
    /// Declared type.
    pub datatype: Datatype,
    /// Comparison operation.
    pub operation: Operation,
    /// Variable providing the value(s).
    pub var_ref: Option<String>,
    /// How the values of `var_ref` combine.
    pub var_check: Check,
    /// How the values of the item entity combine.
    pub entity_check: Check,
    /// `xsi:nil`.
    pub nil: bool,
}

/// A `<filter>`: keeps or drops collected items according to a state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// True for `include`, false for `exclude` (the default).
    pub include: bool,
    /// State the items are matched against.
    pub state_ref: String,
}

/// Operator of a `<set>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOperator {
    /// Items found in every member.
    Intersection,
    /// Items of the first member that are not in the second.
    Complement,
    /// Items found in any member.
    Union,
}

/// A member of a `<set>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetMember {
    /// Another object.
    Object(String),
    /// A nested set.
    Set(Box<SetExpr>),
}

/// A `<set>` combining the items of other objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetExpr {
    /// How the members combine.
    pub operator: SetOperator,
    /// Members.
    pub members: Vec<SetMember>,
    /// Filters applied to the members' items before combining.
    pub filters: Vec<Filter>,
}

/// A parsed object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// Object id.
    pub id: String,
    /// Kind without the `_object` suffix, e.g. `textfilecontent54`.
    pub kind: String,
    /// Entities in document order.
    pub entities: Vec<EntityDef>,
    /// `<behaviors>` attributes.
    pub behaviors: Vec<(String, String)>,
    /// Set when the object uses a feature the engine does not support.
    pub unsupported: Option<String>,
    /// Filters applied to the collected items.
    pub filters: Vec<Filter>,
    /// Set when the object is defined as a `<set>` of other objects.
    pub set: Option<SetExpr>,
}

/// A parsed state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// State id.
    pub id: String,
    /// Kind without the `_state` suffix.
    pub kind: String,
    /// How the entities combine.
    pub operator: Operator,
    /// Entities.
    pub entities: Vec<EntityDef>,
}

/// A parsed test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Test {
    /// Test id.
    pub id: String,
    /// Kind without the `_test` suffix.
    pub kind: String,
    /// How items satisfy the state(s).
    pub check: Check,
    /// Existence requirement.
    pub check_existence: Existence,
    /// How several states combine.
    pub state_operator: Operator,
    /// Object reference.
    pub object_ref: Option<String>,
    /// State references.
    pub state_refs: Vec<String>,
}

/// Criteria tree of a definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Criteria {
    /// A group.
    Group {
        /// Operator.
        operator: Operator,
        /// Negation.
        negate: bool,
        /// Members.
        children: Vec<Criteria>,
    },
    /// A test reference.
    Criterion {
        /// Test id.
        test_ref: String,
        /// Negation.
        negate: bool,
    },
    /// Another definition.
    Extend {
        /// Definition id.
        definition_ref: String,
        /// Negation.
        negate: bool,
    },
}

/// A parsed definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    /// Definition id.
    pub id: String,
    /// `compliance`, `inventory`, `patch`, `vulnerability`...
    pub class: String,
    /// Title from the metadata.
    pub title: Option<String>,
    /// Criteria (absent for empty definitions).
    pub criteria: Option<Criteria>,
}

/// Function or source of a local variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Component {
    /// A literal value.
    Literal(String),
    /// Another variable.
    Variable(String),
    /// A field of the items of an object.
    ObjectComponent {
        /// Object id.
        object_ref: String,
        /// Item entity name.
        item_field: String,
    },
    /// A function over components.
    Function {
        /// Function name (`concat`, `count`...).
        name: String,
        /// Attributes of the function element.
        attrs: Vec<(String, String)>,
        /// Arguments.
        args: Vec<Component>,
    },
}

/// A variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Variable {
    /// Fixed values.
    Constant {
        /// Values.
        values: Vec<String>,
    },
    /// Value supplied by the caller (XCCDF `check-export`).
    External,
    /// Computed from a component.
    Local {
        /// The component.
        component: Component,
    },
}

/// A parsed OVAL document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Oval {
    /// `schema_version` from the generator.
    pub schema_version: Option<String>,
    /// Definitions by id.
    pub definitions: HashMap<String, Definition>,
    /// Tests by id.
    pub tests: HashMap<String, Test>,
    /// Objects by id.
    pub objects: HashMap<String, Object>,
    /// States by id.
    pub states: HashMap<String, State>,
    /// Variables by id.
    pub variables: HashMap<String, Variable>,
}
