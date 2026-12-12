// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

//! OVAL evaluation: criteria, tests, states and variables.
//!
//! Rules that keep results honest (ADR 0003): a probe that cannot run gives `Unknown`, a
//! probe that fails or a value that cannot be interpreted gives `Error`, and an unsupported
//! feature is reported in the messages. Nothing is ever turned into `True` by default.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::model::{
    Check, Component, Criteria, EntityDef, Existence, Filter, Object, Operator, Oval, SetExpr,
    SetMember, SetOperator, State, Test, Variable,
};
use crate::system::{Item, ProbeError, ResolvedEntity, ResolvedObject, System};
use crate::value::{RegexCache, compare};

/// Most object variants a variable expansion may create.
const MAX_COMBINATIONS: usize = 1_000;
/// Deepest chain of definitions/variables referring to each other.
const MAX_DEPTH: usize = 64;

/// OVAL result values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OvalResult {
    /// The definition holds.
    True,
    /// The definition does not hold.
    False,
    /// Evaluation failed.
    Error,
    /// The state could not be determined (including unsupported features).
    Unknown,
    /// Not evaluated.
    NotEvaluated,
    /// Does not apply to this system.
    NotApplicable,
}

/// A result plus the reasons behind anything that was not a plain true/false.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The result.
    pub result: OvalResult,
    /// Explanations (unsupported object types, errors, missing variables...).
    pub messages: Vec<String>,
}

fn negate(r: OvalResult) -> OvalResult {
    match r {
        OvalResult::True => OvalResult::False,
        OvalResult::False => OvalResult::True,
        other => other,
    }
}

/// Combines results with an OVAL operator (`NotApplicable` members are ignored).
#[must_use]
pub fn combine(op: Operator, results: &[OvalResult]) -> OvalResult {
    use OvalResult::{Error, False, NotApplicable, NotEvaluated, True, Unknown};
    let live: Vec<OvalResult> = results
        .iter()
        .copied()
        .filter(|r| *r != NotApplicable)
        .collect();
    if live.is_empty() {
        return if results.is_empty() {
            NotEvaluated
        } else {
            NotApplicable
        };
    }
    let count = |x: OvalResult| live.iter().filter(|r| **r == x).count();
    let (t, f, e, u) = (count(True), count(False), count(Error), count(Unknown));
    let undecided = || {
        if e > 0 {
            Error
        } else if u > 0 {
            Unknown
        } else {
            NotEvaluated
        }
    };
    match op {
        Operator::And => {
            if f > 0 {
                False
            } else if t == live.len() {
                True
            } else {
                undecided()
            }
        }
        Operator::Or => {
            if t > 0 {
                True
            } else if f == live.len() {
                False
            } else {
                undecided()
            }
        }
        Operator::One => {
            if t > 1 {
                False
            } else if t + f == live.len() {
                if t == 1 { True } else { False }
            } else {
                undecided()
            }
        }
        Operator::Xor => {
            if t + f == live.len() {
                if t % 2 == 1 { True } else { False }
            } else {
                undecided()
            }
        }
    }
}

/// Applies a `check` (all / at least one / none / only one) to per-item results.
fn apply_check(check: Check, results: &[OvalResult]) -> OvalResult {
    use OvalResult::{Error, False, True};
    let t = results.iter().filter(|r| **r == True).count();
    let e = results.iter().filter(|r| **r == Error).count();
    let f = results.iter().filter(|r| **r == False).count();
    match check {
        Check::All => {
            if f > 0 {
                False
            } else if e > 0 {
                Error
            } else {
                True
            }
        }
        Check::AtLeastOne => {
            if t > 0 {
                True
            } else if e > 0 {
                Error
            } else {
                False
            }
        }
        Check::NoneSatisfy => {
            if t > 0 {
                False
            } else if e > 0 {
                Error
            } else {
                True
            }
        }
        Check::OnlyOne => {
            if t > 1 {
                False
            } else if t == 1 {
                if e > 0 { Error } else { True }
            } else if e > 0 {
                Error
            } else {
                False
            }
        }
    }
}

type Msgs = Vec<String>;

/// Evaluates definitions of one OVAL document against a [`System`].
pub struct Evaluator<'a> {
    oval: &'a Oval,
    system: &'a dyn System,
    externals: HashMap<String, Vec<String>>,
    regexes: RefCell<RegexCache>,
    definitions: RefCell<HashMap<String, Outcome>>,
    tests: RefCell<HashMap<String, Outcome>>,
    variables: RefCell<HashMap<String, Result<Vec<String>, String>>>,
    active: RefCell<HashSet<String>>,
}

impl<'a> Evaluator<'a> {
    /// Creates an evaluator. `externals` supplies the values of `external_variable`s
    /// (from XCCDF `check-export`).
    #[must_use]
    pub fn new(
        oval: &'a Oval,
        system: &'a dyn System,
        externals: HashMap<String, Vec<String>>,
    ) -> Self {
        Self {
            oval,
            system,
            externals,
            regexes: RefCell::default(),
            definitions: RefCell::default(),
            tests: RefCell::default(),
            variables: RefCell::default(),
            active: RefCell::default(),
        }
    }

    /// Evaluates the definition `id`.
    pub fn evaluate_definition(&self, id: &str) -> Outcome {
        self.definition(id, 0)
    }

    fn definition(&self, id: &str, depth: usize) -> Outcome {
        if let Some(o) = self.definitions.borrow().get(id) {
            return o.clone();
        }
        let key = format!("def:{id}");
        if depth > MAX_DEPTH || !self.active.borrow_mut().insert(key.clone()) {
            return Outcome {
                result: OvalResult::Error,
                messages: vec![format!(
                    "definition {id} refers to itself or is nested too deeply"
                )],
            };
        }
        let mut msgs = Msgs::new();
        let result = match self.oval.definitions.get(id) {
            None => {
                msgs.push(format!("definition {id} is not in the OVAL document"));
                OvalResult::Error
            }
            Some(def) => match &def.criteria {
                None => {
                    msgs.push(format!("definition {id} has no criteria"));
                    OvalResult::NotEvaluated
                }
                Some(c) => self.criteria(c, depth, &mut msgs),
            },
        };
        self.active.borrow_mut().remove(&key);
        msgs.dedup();
        let out = Outcome {
            result,
            messages: msgs,
        };
        self.definitions
            .borrow_mut()
            .insert(id.to_string(), out.clone());
        out
    }

    fn criteria(&self, c: &Criteria, depth: usize, msgs: &mut Msgs) -> OvalResult {
        match c {
            Criteria::Group {
                operator,
                negate: neg,
                children,
            } => {
                let rs: Vec<OvalResult> = children
                    .iter()
                    .map(|ch| self.criteria(ch, depth + 1, msgs))
                    .collect();
                let r = combine(*operator, &rs);
                if *neg { negate(r) } else { r }
            }
            Criteria::Criterion {
                test_ref,
                negate: neg,
            } => {
                let o = self.test(test_ref);
                msgs.extend(o.messages);
                if *neg { negate(o.result) } else { o.result }
            }
            Criteria::Extend {
                definition_ref,
                negate: neg,
            } => {
                let o = self.definition(definition_ref, depth + 1);
                msgs.extend(o.messages);
                if *neg { negate(o.result) } else { o.result }
            }
        }
    }

    // ── variables ──────────────────────────────────────────────────────────

    fn variable(&self, id: &str, depth: usize) -> Result<Vec<String>, String> {
        if let Some(v) = self.variables.borrow().get(id) {
            return v.clone();
        }
        let key = format!("var:{id}");
        if depth > MAX_DEPTH || !self.active.borrow_mut().insert(key.clone()) {
            return Err(format!(
                "variable {id} refers to itself or is nested too deeply"
            ));
        }
        let r = match self.oval.variables.get(id) {
            None => Err(format!("variable {id} is not defined")),
            Some(Variable::Constant { values }) => Ok(values.clone()),
            Some(Variable::External) => self
                .externals
                .get(id)
                .cloned()
                .ok_or_else(|| format!("no value was supplied for external variable {id}")),
            Some(Variable::Local { component }) => self.component(component, depth + 1),
        };
        self.active.borrow_mut().remove(&key);
        self.variables
            .borrow_mut()
            .insert(id.to_string(), r.clone());
        r
    }

    fn component(&self, c: &Component, depth: usize) -> Result<Vec<String>, String> {
        if depth > MAX_DEPTH {
            return Err("variable components are nested too deeply".to_string());
        }
        match c {
            Component::Literal(v) => Ok(vec![v.clone()]),
            Component::Variable(id) => self.variable(id, depth + 1),
            Component::ObjectComponent {
                object_ref,
                item_field,
            } => {
                let items = self.collect(object_ref, depth + 1).map_err(|e| e.message)?;
                Ok(items
                    .iter()
                    .filter(|i| i.exists)
                    .flat_map(|i| i.fields.get(item_field).cloned().unwrap_or_default())
                    .collect())
            }
            Component::Function { name, attrs, args } => {
                let vals: Vec<Vec<String>> = args
                    .iter()
                    .map(|a| self.component(a, depth + 1))
                    .collect::<Result<_, _>>()?;
                let attr = |k: &str| attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
                match name.as_str() {
                    "concat" => Ok(vals.iter().fold(vec![String::new()], |acc, set| {
                        acc.iter()
                            .flat_map(|a| set.iter().map(move |s| format!("{a}{s}")))
                            .collect()
                    })),
                    "count" => Ok(vec![vals.iter().map(Vec::len).sum::<usize>().to_string()]),
                    "unique" => {
                        let mut seen = HashSet::new();
                        Ok(vals
                            .into_iter()
                            .flatten()
                            .filter(|v| seen.insert(v.clone()))
                            .collect())
                    }
                    "split" => {
                        let delim = attr("delimiter")
                            .filter(|d| !d.is_empty())
                            .ok_or("split needs a delimiter")?;
                        Ok(vals
                            .into_iter()
                            .flatten()
                            .flat_map(|v| v.split(delim).map(str::to_string).collect::<Vec<_>>())
                            .collect())
                    }
                    "escape_regex" => Ok(vals
                        .into_iter()
                        .flatten()
                        .map(|v| regex::escape(&v))
                        .collect()),
                    "substring" => {
                        let start: i64 = attr("substring_start")
                            .unwrap_or("1")
                            .parse()
                            .map_err(|_| "bad substring_start")?;
                        let len: i64 = attr("substring_length")
                            .unwrap_or("-1")
                            .parse()
                            .map_err(|_| "bad substring_length")?;
                        Ok(vals
                            .into_iter()
                            .flatten()
                            .map(|v| {
                                let skip = usize::try_from((start - 1).max(0)).unwrap_or(0);
                                let rest = v.chars().skip(skip);
                                match usize::try_from(len) {
                                    Ok(n) => rest.take(n).collect(),
                                    Err(_) => rest.collect(),
                                }
                            })
                            .collect())
                    }
                    "regex_capture" => {
                        let pattern = attr("pattern").ok_or("regex_capture without a pattern")?;
                        let mut cache = self.regexes.borrow_mut();
                        let re = cache.get(pattern, false, false, false)?;
                        Ok(vals
                            .into_iter()
                            .flatten()
                            .map(|v| {
                                re.captures(&v)
                                    .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
                                    .unwrap_or_default()
                            })
                            .collect())
                    }
                    "arithmetic" => {
                        let op = attr("arithmetic_operation")
                            .ok_or("arithmetic without an operation")?;
                        let sets: Vec<Vec<f64>> = vals
                            .iter()
                            .map(|s| {
                                s.iter()
                                    .map(|v| {
                                        v.trim()
                                            .parse::<f64>()
                                            .map_err(|_| format!("'{v}' is not a number"))
                                    })
                                    .collect()
                            })
                            .collect::<Result<_, String>>()?;
                        let mut acc: Vec<f64> = vec![if op == "add" { 0.0 } else { 1.0 }];
                        for set in &sets {
                            acc = acc
                                .iter()
                                .flat_map(|a| {
                                    set.iter()
                                        .map(move |b| if op == "add" { a + b } else { a * b })
                                })
                                .collect();
                        }
                        if op != "add" && op != "multiply" {
                            return Err(format!("arithmetic operation '{op}' is not supported"));
                        }
                        Ok(acc
                            .into_iter()
                            .map(|n| {
                                if n.fract() == 0.0 {
                                    format!("{n:.0}")
                                } else {
                                    n.to_string()
                                }
                            })
                            .collect())
                    }
                    other => Err(format!("variable function '{other}' is not supported")),
                }
            }
        }
    }

    // ── objects ────────────────────────────────────────────────────────────

    /// Collects the items of an object (all variable combinations, sets and filters applied).
    fn collect(&self, object_ref: &str, depth: usize) -> Result<Vec<Item>, ProbeFail> {
        if depth > MAX_DEPTH {
            return Err(ProbeFail::error(format!(
                "object {object_ref} refers to itself or is nested too deeply"
            )));
        }
        let obj = self.oval.objects.get(object_ref).ok_or_else(|| {
            ProbeFail::error(format!("object {object_ref} is not in the OVAL document"))
        })?;
        if let Some(why) = &obj.unsupported {
            return Err(ProbeFail::unknown(format!("object {object_ref}: {why}")));
        }
        let items = if let Some(set) = &obj.set {
            self.eval_set(set, depth)?
        } else if obj.kind == "variable" {
            self.variable_object(obj, depth)?
        } else {
            let mut items = Vec::new();
            for resolved in self.expand(obj, depth)? {
                match self.system.collect(&resolved) {
                    Ok(found) => items.extend(found),
                    Err(ProbeError::Unsupported(w)) => {
                        return Err(ProbeFail::unknown(format!(
                            "object {object_ref} ({}): {w}",
                            obj.kind
                        )));
                    }
                    Err(ProbeError::Failed(w)) => {
                        return Err(ProbeFail::error(format!(
                            "object {object_ref} ({}): {w}",
                            obj.kind
                        )));
                    }
                }
            }
            items
        };
        self.apply_filters(items, &obj.filters)
    }

    /// Keeps (`include`) or drops (`exclude`) the items that match each filter's state.
    fn apply_filters(&self, items: Vec<Item>, filters: &[Filter]) -> Result<Vec<Item>, ProbeFail> {
        let mut items = items;
        for f in filters {
            let state = self.oval.states.get(&f.state_ref).ok_or_else(|| {
                ProbeFail::error(format!(
                    "filter state {} is not in the OVAL document",
                    f.state_ref
                ))
            })?;
            let mut sink = Msgs::new();
            items.retain(|i| {
                let matches =
                    i.exists && self.item_matches_state(i, state, &mut sink) == OvalResult::True;
                matches == f.include
            });
        }
        Ok(items)
    }

    /// `<set>`: union, intersection or complement of the items of other objects.
    fn eval_set(&self, set: &SetExpr, depth: usize) -> Result<Vec<Item>, ProbeFail> {
        let mut lists: Vec<Vec<Item>> = Vec::new();
        for m in &set.members {
            let items = match m {
                SetMember::Object(id) => self.collect(id, depth + 1)?,
                SetMember::Set(s) => self.eval_set(s, depth + 1)?,
            };
            let items = self.apply_filters(items, &set.filters)?;
            lists.push(items.into_iter().filter(|i| i.exists).collect());
        }
        let key = |i: &Item| format!("{:?}", i.fields);
        let in_list = |l: &[Item], i: &Item| {
            let k = key(i);
            l.iter().any(|x| key(x) == k)
        };
        let mut out: Vec<Item> = Vec::new();
        match set.operator {
            SetOperator::Union => {
                let mut seen = HashSet::new();
                for i in lists.into_iter().flatten() {
                    if seen.insert(key(&i)) {
                        out.push(i);
                    }
                }
            }
            SetOperator::Intersection => {
                if let Some((first, rest)) = lists.split_first() {
                    out = first
                        .iter()
                        .filter(|i| rest.iter().all(|l| in_list(l, i)))
                        .cloned()
                        .collect();
                }
            }
            SetOperator::Complement => {
                if let Some((first, rest)) = lists.split_first() {
                    out = first
                        .iter()
                        .filter(|i| !rest.iter().any(|l| in_list(l, i)))
                        .cloned()
                        .collect();
                }
            }
        }
        Ok(out)
    }

    /// `variable_object`: one item holding the variable's values.
    fn variable_object(&self, obj: &Object, depth: usize) -> Result<Vec<Item>, ProbeFail> {
        let var = obj
            .entities
            .iter()
            .find(|e| e.name == "var_ref")
            .and_then(|e| e.value.clone())
            .ok_or_else(|| ProbeFail::error(format!("object {} has no var_ref", obj.id)))?;
        let values = self.variable(&var, depth + 1).map_err(ProbeFail::error)?;
        let mut item = Item {
            exists: !values.is_empty(),
            fields: BTreeMap::new(),
        };
        item.fields.insert("var_ref".to_string(), vec![var]);
        item.fields.insert("value".to_string(), values);
        Ok(vec![item])
    }

    /// Replaces `var_ref`s with values; several values give several objects.
    fn expand(&self, obj: &Object, depth: usize) -> Result<Vec<ResolvedObject>, ProbeFail> {
        let mut variants: Vec<BTreeMap<String, ResolvedEntity>> = vec![BTreeMap::new()];
        for e in &obj.entities {
            let values: Vec<Option<String>> = match (&e.var_ref, e.nil) {
                (Some(v), _) => self
                    .variable(v, depth + 1)
                    .map_err(ProbeFail::error)?
                    .into_iter()
                    .map(Some)
                    .collect(),
                (None, true) => vec![None],
                (None, false) => vec![Some(e.value.clone().unwrap_or_default())],
            };
            if values.is_empty() {
                // A variable with no values: the object matches nothing.
                return Ok(Vec::new());
            }
            if variants.len().saturating_mul(values.len()) > MAX_COMBINATIONS {
                return Err(ProbeFail::error(format!(
                    "object {} expands to too many variants",
                    obj.id
                )));
            }
            variants = variants
                .iter()
                .flat_map(|base| {
                    values.iter().map(move |v| {
                        let mut m = base.clone();
                        m.insert(
                            e.name.clone(),
                            ResolvedEntity {
                                value: v.clone(),
                                operation: e.operation,
                                datatype: e.datatype.clone(),
                            },
                        );
                        m
                    })
                })
                .collect();
        }
        Ok(variants
            .into_iter()
            .map(|entities| ResolvedObject {
                kind: obj.kind.clone(),
                entities,
                behaviors: obj.behaviors.iter().cloned().collect(),
            })
            .collect())
    }

    // ── tests ──────────────────────────────────────────────────────────────

    fn test(&self, id: &str) -> Outcome {
        if let Some(o) = self.tests.borrow().get(id) {
            return o.clone();
        }
        let out = match self.oval.tests.get(id) {
            None => Outcome {
                result: OvalResult::Error,
                messages: vec![format!("test {id} is not in the OVAL document")],
            },
            Some(t) => self.run_test(t),
        };
        self.tests.borrow_mut().insert(id.to_string(), out.clone());
        out
    }

    fn run_test(&self, t: &Test) -> Outcome {
        let fail = |r: OvalResult, m: String| Outcome {
            result: r,
            messages: vec![m],
        };
        let Some(object_ref) = &t.object_ref else {
            return fail(OvalResult::Error, format!("test {} has no object", t.id));
        };
        let items = match self.collect(object_ref, 0) {
            Ok(i) => i,
            Err(f) => return fail(f.result, f.message),
        };
        let existing: Vec<&Item> = items.iter().filter(|i| i.exists).collect();
        let (exists, missing) = (existing.len(), items.len() - existing.len());
        let existence = match t.check_existence {
            Existence::AllExist => exists > 0 && missing == 0,
            Existence::AnyExist => true,
            Existence::AtLeastOneExists => exists >= 1,
            Existence::NoneExist => exists == 0,
            Existence::OnlyOneExists => exists == 1,
        };
        let existence = if existence {
            OvalResult::True
        } else {
            OvalResult::False
        };
        if t.state_refs.is_empty() {
            return Outcome {
                result: existence,
                messages: Vec::new(),
            };
        }
        let mut msgs = Msgs::new();
        let per_item: Vec<OvalResult> = existing
            .iter()
            .map(|item| {
                let states: Vec<OvalResult> = t
                    .state_refs
                    .iter()
                    .map(|s| match self.oval.states.get(s) {
                        Some(state) => self.item_matches_state(item, state, &mut msgs),
                        None => {
                            msgs.push(format!("state {s} is not in the OVAL document"));
                            OvalResult::Error
                        }
                    })
                    .collect();
                combine(t.state_operator, &states)
            })
            .collect();
        let check = if per_item.is_empty() {
            // No item to check: "all" and "none" hold vacuously, the others do not.
            match t.check {
                Check::All | Check::NoneSatisfy => OvalResult::True,
                Check::AtLeastOne | Check::OnlyOne => OvalResult::False,
            }
        } else {
            apply_check(t.check, &per_item)
        };
        msgs.dedup();
        Outcome {
            result: combine(Operator::And, &[existence, check]),
            messages: msgs,
        }
    }

    fn item_matches_state(&self, item: &Item, state: &State, msgs: &mut Msgs) -> OvalResult {
        let rs: Vec<OvalResult> = state
            .entities
            .iter()
            .map(|e| self.entity_matches(item, e, msgs))
            .collect();
        combine(state.operator, &rs)
    }

    fn entity_matches(&self, item: &Item, e: &EntityDef, msgs: &mut Msgs) -> OvalResult {
        let Some(actual) = item.fields.get(&e.name) else {
            msgs.push(format!("the item has no '{}' value to compare", e.name));
            return OvalResult::False;
        };
        let expected: Vec<String> = match (&e.var_ref, e.nil) {
            (Some(v), _) => match self.variable(v, 0) {
                Ok(vals) => vals,
                Err(m) => {
                    msgs.push(m);
                    return OvalResult::Error;
                }
            },
            (None, true) => {
                return if actual.is_empty() {
                    OvalResult::True
                } else {
                    OvalResult::False
                };
            }
            (None, false) => vec![e.value.clone().unwrap_or_default()],
        };
        if expected.is_empty() {
            msgs.push(format!("the variable for '{}' has no values", e.name));
            return OvalResult::Error;
        }
        let per_actual: Vec<OvalResult> = actual
            .iter()
            .map(|a| {
                let rs: Vec<OvalResult> = expected
                    .iter()
                    .map(|x| {
                        match compare(
                            &mut self.regexes.borrow_mut(),
                            a,
                            e.operation,
                            &e.datatype,
                            x,
                        ) {
                            Ok(true) => OvalResult::True,
                            Ok(false) => OvalResult::False,
                            Err(m) => {
                                msgs.push(format!("{}: {m}", e.name));
                                OvalResult::Error
                            }
                        }
                    })
                    .collect();
                apply_check(e.var_check, &rs)
            })
            .collect();
        if per_actual.is_empty() {
            return OvalResult::False;
        }
        apply_check(e.entity_check, &per_actual)
    }
}

/// Why an object could not be collected.
struct ProbeFail {
    result: OvalResult,
    message: String,
}

impl ProbeFail {
    fn error(message: String) -> Self {
        Self {
            result: OvalResult::Error,
            message,
        }
    }
    fn unknown(message: String) -> Self {
        Self {
            result: OvalResult::Unknown,
            message,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combine_follows_the_oval_tables() {
        use OvalResult::{Error, False, NotApplicable, NotEvaluated, True, Unknown};
        assert_eq!(combine(Operator::And, &[True, True]), True);
        assert_eq!(combine(Operator::And, &[True, False, Error]), False);
        assert_eq!(combine(Operator::And, &[True, Error, Unknown]), Error);
        assert_eq!(combine(Operator::And, &[True, Unknown]), Unknown);
        assert_eq!(combine(Operator::And, &[True, NotEvaluated]), NotEvaluated);
        assert_eq!(combine(Operator::And, &[True, NotApplicable]), True);
        assert_eq!(
            combine(Operator::And, &[NotApplicable, NotApplicable]),
            NotApplicable
        );
        assert_eq!(combine(Operator::Or, &[False, True, Error]), True);
        assert_eq!(combine(Operator::Or, &[False, False]), False);
        assert_eq!(combine(Operator::Or, &[False, Error]), Error);
        assert_eq!(combine(Operator::One, &[True, False, False]), True);
        assert_eq!(combine(Operator::One, &[True, True]), False);
        assert_eq!(combine(Operator::One, &[False, False]), False);
        assert_eq!(combine(Operator::One, &[True, Unknown]), Unknown);
        assert_eq!(combine(Operator::Xor, &[True, False]), True);
        assert_eq!(combine(Operator::Xor, &[True, True]), False);
        assert_eq!(combine(Operator::And, &[]), NotEvaluated);
    }

    #[test]
    fn checks_over_items() {
        use OvalResult::{Error, False, True};
        assert_eq!(apply_check(Check::All, &[True, True]), True);
        assert_eq!(apply_check(Check::All, &[True, False]), False);
        assert_eq!(apply_check(Check::All, &[True, Error]), Error);
        assert_eq!(apply_check(Check::AtLeastOne, &[False, True]), True);
        assert_eq!(apply_check(Check::AtLeastOne, &[False, Error]), Error);
        assert_eq!(apply_check(Check::NoneSatisfy, &[False, False]), True);
        assert_eq!(apply_check(Check::NoneSatisfy, &[False, True]), False);
        assert_eq!(apply_check(Check::OnlyOne, &[True, False]), True);
        assert_eq!(apply_check(Check::OnlyOne, &[True, True]), False);
        assert_eq!(apply_check(Check::OnlyOne, &[False]), False);
    }
}
