// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! OVAL XML to model. Works on a node of an already hardened parse; never reads files or the
//! network. Unknown elements are ignored; features the evaluator cannot run are recorded so
//! the evaluation can report them instead of guessing.

use xml_hardened::roxmltree::Node;

use crate::model::{
    Check, Component, Criteria, Datatype, Definition, EntityDef, Existence, Filter, Object,
    Operation, Operator, Oval, SetExpr, SetMember, SetOperator, State, Test, Variable,
};

const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
/// Deepest nesting of functions inside a local variable.
const MAX_COMPONENT_DEPTH: usize = 32;
/// Deepest nesting of criteria groups.
const MAX_CRITERIA_DEPTH: usize = 64;

fn name<'a>(n: Node<'a, '_>) -> &'a str {
    n.tag_name().name()
}

fn elements<'a, 'i>(n: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    n.children().filter(Node::is_element)
}

fn attr(n: Node<'_, '_>, a: &str) -> Option<String> {
    n.attribute(a).map(str::to_string)
}

fn truthy(v: Option<&str>) -> bool {
    matches!(v, Some("true" | "1"))
}

fn operator(v: Option<&str>) -> Operator {
    match v {
        Some("OR") => Operator::Or,
        Some("ONE") => Operator::One,
        Some("XOR") => Operator::Xor,
        _ => Operator::And,
    }
}

fn check(v: Option<&str>) -> Check {
    match v {
        Some("at least one" | "at least one satisfies") => Check::AtLeastOne,
        Some("none satisfy") => Check::NoneSatisfy,
        Some("only one") => Check::OnlyOne,
        _ => Check::All,
    }
}

fn existence(v: Option<&str>) -> Existence {
    match v {
        Some("all_exist") => Existence::AllExist,
        Some("any_exist") => Existence::AnyExist,
        Some("none_exist") => Existence::NoneExist,
        Some("only_one_exists") => Existence::OnlyOneExists,
        _ => Existence::AtLeastOneExists,
    }
}

fn datatype(v: Option<&str>) -> Datatype {
    match v {
        None | Some("string") => Datatype::String,
        Some("int") => Datatype::Int,
        Some("float") => Datatype::Float,
        Some("boolean") => Datatype::Boolean,
        Some("version") => Datatype::Version,
        Some("evr_string") => Datatype::EvrString,
        Some(other) => Datatype::Other(other.to_string()),
    }
}

fn operation(v: Option<&str>) -> Operation {
    match v {
        Some("not equal") => Operation::NotEqual,
        Some("case insensitive equals") => Operation::CaseInsensitiveEquals,
        Some("case insensitive not equal") => Operation::CaseInsensitiveNotEqual,
        Some("greater than") => Operation::GreaterThan,
        Some("less than") => Operation::LessThan,
        Some("greater than or equal") => Operation::GreaterThanOrEqual,
        Some("less than or equal") => Operation::LessThanOrEqual,
        Some("bitwise and") => Operation::BitwiseAnd,
        Some("bitwise or") => Operation::BitwiseOr,
        Some("pattern match") => Operation::PatternMatch,
        _ => Operation::Equals,
    }
}

fn entity(n: Node<'_, '_>) -> EntityDef {
    EntityDef {
        name: name(n).to_string(),
        value: n.text().map(str::to_string),
        datatype: datatype(n.attribute("datatype")),
        operation: operation(n.attribute("operation")),
        var_ref: attr(n, "var_ref"),
        var_check: check(n.attribute("var_check")),
        entity_check: check(n.attribute("entity_check")),
        nil: truthy(n.attribute((XSI, "nil"))),
    }
}

fn strip<'a>(s: &'a str, suffix: &str) -> &'a str {
    s.strip_suffix(suffix).unwrap_or(s)
}

/// Deepest nesting of `<set>`s.
const MAX_SET_DEPTH: usize = 16;

fn parse_filter(n: Node<'_, '_>) -> Option<Filter> {
    Some(Filter {
        include: n.attribute("action") == Some("include"),
        state_ref: n.text()?.trim().to_string(),
    })
}

fn parse_set(n: Node<'_, '_>, depth: usize) -> Option<SetExpr> {
    if depth > MAX_SET_DEPTH {
        return None;
    }
    let mut set = SetExpr {
        operator: match n.attribute("set_operator") {
            Some("INTERSECTION") => SetOperator::Intersection,
            Some("COMPLEMENT") => SetOperator::Complement,
            _ => SetOperator::Union,
        },
        members: Vec::new(),
        filters: Vec::new(),
    };
    for c in elements(n) {
        match name(c) {
            "object_reference" => set
                .members
                .push(SetMember::Object(c.text()?.trim().to_string())),
            "set" => set
                .members
                .push(SetMember::Set(Box::new(parse_set(c, depth + 1)?))),
            "filter" => set.filters.extend(parse_filter(c)),
            _ => {}
        }
    }
    Some(set)
}

fn parse_object(n: Node<'_, '_>) -> Option<Object> {
    let id = attr(n, "id")?;
    let mut o = Object {
        id,
        kind: strip(name(n), "_object").to_string(),
        entities: Vec::new(),
        behaviors: Vec::new(),
        unsupported: None,
        filters: Vec::new(),
        set: None,
    };
    for c in elements(n) {
        match name(c) {
            "behaviors" => {
                o.behaviors = c
                    .attributes()
                    .map(|a| (a.name().to_string(), a.value().to_string()))
                    .collect();
            }
            "set" => match parse_set(c, 0) {
                Some(set) => o.set = Some(set),
                None => {
                    o.unsupported =
                        Some("object has a malformed or too deeply nested <set>".to_string())
                }
            },
            "filter" => o.filters.extend(parse_filter(c)),
            "notes" | "comment" => {}
            _ => o.entities.push(entity(c)),
        }
    }
    Some(o)
}

fn parse_state(n: Node<'_, '_>) -> Option<State> {
    Some(State {
        id: attr(n, "id")?,
        kind: strip(name(n), "_state").to_string(),
        operator: operator(n.attribute("operator")),
        entities: elements(n)
            .filter(|c| !matches!(name(*c), "notes" | "comment"))
            .map(entity)
            .collect(),
    })
}

fn parse_test(n: Node<'_, '_>) -> Option<Test> {
    let mut t = Test {
        id: attr(n, "id")?,
        kind: strip(name(n), "_test").to_string(),
        check: check(n.attribute("check")),
        check_existence: existence(n.attribute("check_existence")),
        state_operator: operator(n.attribute("state_operator")),
        object_ref: None,
        state_refs: Vec::new(),
    };
    for c in elements(n) {
        match name(c) {
            "object" => t.object_ref = attr(c, "object_ref"),
            "state" => t.state_refs.extend(attr(c, "state_ref")),
            _ => {}
        }
    }
    Some(t)
}

fn parse_criteria(n: Node<'_, '_>, depth: usize) -> Option<Criteria> {
    if depth > MAX_CRITERIA_DEPTH {
        return None;
    }
    let negate = truthy(n.attribute("negate"));
    match name(n) {
        "criteria" => Some(Criteria::Group {
            operator: operator(n.attribute("operator")),
            negate,
            children: elements(n)
                .filter_map(|c| parse_criteria(c, depth + 1))
                .collect(),
        }),
        "criterion" => Some(Criteria::Criterion {
            test_ref: attr(n, "test_ref")?,
            negate,
        }),
        "extend_definition" => Some(Criteria::Extend {
            definition_ref: attr(n, "definition_ref")?,
            negate,
        }),
        _ => None,
    }
}

fn parse_definition(n: Node<'_, '_>) -> Option<Definition> {
    let title = elements(n)
        .find(|c| name(*c) == "metadata")
        .and_then(|m| elements(m).find(|c| name(*c) == "title"))
        .and_then(|t| t.text())
        .map(|t| t.trim().to_string());
    Some(Definition {
        id: attr(n, "id")?,
        class: attr(n, "class").unwrap_or_default(),
        title,
        criteria: elements(n)
            .find(|c| name(*c) == "criteria")
            .and_then(|c| parse_criteria(c, 0)),
    })
}

fn parse_component(n: Node<'_, '_>, depth: usize) -> Option<Component> {
    if depth > MAX_COMPONENT_DEPTH {
        return None;
    }
    Some(match name(n) {
        "literal_component" => Component::Literal(n.text().unwrap_or_default().to_string()),
        "variable_component" => Component::Variable(attr(n, "var_ref")?),
        "object_component" => Component::ObjectComponent {
            object_ref: attr(n, "object_ref")?,
            item_field: attr(n, "item_field")?,
        },
        other => Component::Function {
            name: other.to_string(),
            attrs: n
                .attributes()
                .map(|a| (a.name().to_string(), a.value().to_string()))
                .collect(),
            args: elements(n)
                .filter_map(|c| parse_component(c, depth + 1))
                .collect(),
        },
    })
}

fn parse_variable(n: Node<'_, '_>) -> Option<(String, Variable)> {
    let id = attr(n, "id")?;
    let v = match name(n) {
        "constant_variable" => Variable::Constant {
            values: elements(n)
                .filter(|c| name(*c) == "value")
                .map(|c| c.text().unwrap_or_default().to_string())
                .collect(),
        },
        "external_variable" => Variable::External,
        "local_variable" => Variable::Local {
            component: elements(n).find_map(|c| parse_component(c, 0))?,
        },
        _ => return None,
    };
    Some((id, v))
}

/// Parses an `oval_definitions` root element.
#[must_use]
pub fn parse_oval(root: Node<'_, '_>) -> Oval {
    let mut oval = Oval {
        schema_version: elements(root)
            .find(|c| name(*c) == "generator")
            .and_then(|g| elements(g).find(|c| name(*c) == "schema_version"))
            .and_then(|v| v.text())
            .map(|v| v.trim().to_string()),
        ..Oval::default()
    };
    for section in elements(root) {
        match name(section) {
            "definitions" => {
                for d in elements(section).filter_map(parse_definition) {
                    oval.definitions.insert(d.id.clone(), d);
                }
            }
            "tests" => {
                for t in elements(section).filter_map(parse_test) {
                    oval.tests.insert(t.id.clone(), t);
                }
            }
            "objects" => {
                for o in elements(section).filter_map(parse_object) {
                    oval.objects.insert(o.id.clone(), o);
                }
            }
            "states" => {
                for s in elements(section).filter_map(parse_state) {
                    oval.states.insert(s.id.clone(), s);
                }
            }
            "variables" => {
                for (id, v) in elements(section).filter_map(parse_variable) {
                    oval.variables.insert(id, v);
                }
            }
            _ => {}
        }
    }
    oval
}

/// Parses OVAL from raw bytes (a standalone OVAL file), with the hardened XML limits.
///
/// # Errors
/// Returns the XML layer's error if the input is rejected.
pub fn parse_oval_bytes(
    bytes: &[u8],
    limits: &xml_hardened::Limits,
) -> Result<Oval, xml_hardened::XmlError> {
    let parsed = xml_hardened::parse(bytes, limits)?;
    Ok(parse_oval(parsed.doc.root_element()))
}
