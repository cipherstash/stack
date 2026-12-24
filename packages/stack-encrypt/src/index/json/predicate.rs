//! `match`'s predicate: the SQL/JSON path predicates the JSON index can
//! answer, compiled onto the inputs of the other JSON operators.
//!
//! The text is PostgreSQL's SQL/JSON path language, as `jsonb_path_match`
//! takes it ([SQL/JSON path language](https://www.postgresql.org/docs/current/functions-json.html#FUNCTIONS-SQLJSON-PATH)),
//! restricted to predicates the terms can answer:
//!
//! ```text
//! $.age >= $min                                   a comparison with a variable
//! $.name == "ann" || $."first name" != null       literals and a quoted key
//! !($.age < 18) && exists($.email)                negation and presence
//! $.tags[*] == $tag                               any element equals
//! $.orders[*].total > 100                         any element's field orders
//! exists($.contacts[*] ? (@.relationship == $r && @.calls > 5))
//!                                                 one element satisfies both
//! ```
//!
//! The dynamic interface's `match` operator, a field reference's
//! `predicate` and the `predicate!` macro all compile through it. The
//! grammar and the compilation are documented with the operator, in the
//! dynamic interface's JSON operators (`stack_encrypt::dynamic`, with the
//! `dynamic` feature). The grammar itself is `stack-encrypt-jsonpath`'s
//! ([`predicate::parse`]), which `predicate!` reads the text with when a
//! program compiles, so the two read one grammar: it refuses what it does
//! not read at the byte where it stops. This module holds the compiler
//! ([`compile`]), which binds the values and maps each comparison onto the
//! inputs `eq_at`, `selector`, the orderings and `element_match` take, so
//! that every leaf is derived by that operator's own code
//! ([`derive`](fn@super::inputs::derive)).
//!
//! A refusal names a construct in the grammar's words and an offset, never
//! a slice of the text: a key name or a value in it can be customer data.
//! The text itself is the caller's buffer, wiped when it drops; the tree
//! holds offsets into it, the key names in [`JsonPath`]s, which wipe them,
//! and the values in [`Parsed`], which wipes them.

use serde_json::Value;
use stack_encrypt_jsonpath::predicate::{
    self, check_filter, construct, single_equality, Comparison, Expression, Operator, PathAt,
    PredicateError, PredicateErrorKind, ValueAt,
};

use super::inputs::{
    derive as derive_input, json_reason, leaf, member_of, ordered_path_of, Bounds, Compare,
    Derived, Input, LeafAt, Parsed, Predicate, ScalarAt, Under,
};
use super::{parse_text, IndexPath, JsonOptions, JsonPath, JsonPredicateQuery};
use crate::error::refusal::{Error, Reason};
use crate::{KeysetCipher, Pending};

/// A grammar refusal as the crate's refusal: the same construct and
/// offset, under the [`Reason`] the dynamic interface reports for it.
impl From<PredicateError> for Error {
    fn from(refusal: PredicateError) -> Self {
        let reason = match refusal.kind {
            PredicateErrorKind::Syntax => Reason::JsonPredicateSyntax,
            PredicateErrorKind::TooDeep => Reason::JsonPredicateTooDeep,
            PredicateErrorKind::Position => Reason::JsonPathPosition,
            PredicateErrorKind::NotEqualAtWildcard => Reason::JsonPredicateNotEqualAtWildcard,
            PredicateErrorKind::FilterWithoutWildcard => Reason::JsonPathNoWildcard,
            PredicateErrorKind::MemberWildcard => Reason::JsonPathWildcard,
            // `Unsupported`, and any kind the grammar adds: a construct
            // the index cannot answer.
            _ => Reason::JsonPredicateUnsupported,
        };
        refusal_at(reason, refusal.construct, refusal.at)
    }
}

/// A refusal of the construct `construct` at the byte `at`, for `reason`.
fn refusal_at(reason: Reason, construct: &'static str, at: usize) -> Error {
    Error::Predicate {
        field: None,
        reason,
        construct,
        at,
    }
}

/// How an element-scoped condition compares; `None` for `!=`, which a
/// filter does not take.
fn compare_of(operator: Operator) -> Option<Compare> {
    match operator {
        Operator::Equal => Some(Compare::Eq),
        Operator::Less => Some(Compare::Lt),
        Operator::LessOrEqual => Some(Compare::Lte),
        Operator::Greater => Some(Compare::Gt),
        Operator::GreaterOrEqual => Some(Compare::Gte),
        Operator::NotEqual => None,
    }
}

/// A predicate compiled: a tree of the inputs of the operators whose
/// operands are its leaves.
#[derive(PartialEq)]
pub(crate) enum Node {
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    /// One leaf: the input of the operator that derives it, checked.
    Leaf(Input),
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Node::And(children) => f.debug_tuple("And").field(children).finish(),
            Node::Or(children) => f.debug_tuple("Or").field(children).finish(),
            Node::Not(child) => f.debug_tuple("Not").field(child).finish(),
            // The input holds the predicate's values: the operator alone.
            Node::Leaf(input) => write!(f, "Leaf({})", input.variant()),
        }
    }
}

/// What a compilation reads besides the tree: the text the tree's
/// offsets are into, the variables, the field's options and the bound an
/// element leaf is read to.
struct Compiler<'c> {
    text: &'c str,
    vars: &'c serde_json::Map<String, Value>,
    options: &'c JsonOptions,
    bound: u32,
}

/// Compile a predicate's text under `vars`, a JSON object, for a field
/// under `options`, its element leaves read to `bound`.
///
/// # Errors
///
/// [`Error::Predicate`] for text the grammar does not read or a construct
/// it reads and the index cannot answer, at its offset; and the refusals
/// the leaves' own operators make of their inputs, such as
/// [`TermError::JsonPathNotOrdered`](crate::index::TermError::JsonPathNotOrdered) for an ordering at a path the field
/// does not order.
pub(crate) fn compile(
    text: &str,
    vars: &Value,
    options: &JsonOptions,
    bound: u32,
) -> Result<Node, Error> {
    let empty = serde_json::Map::new();
    let compiler = Compiler {
        text,
        vars: vars.as_object().unwrap_or(&empty),
        options,
        bound,
    };
    let expression = predicate::parse(text)?;
    Ok(simplify(compiler.node(expression, false)?))
}

impl Compiler<'_> {
    /// The node for `ast`, which sits under an odd number of `!` when
    /// `negated`. `and` and `or` are monotone in each child, so only a `!`
    /// turns a child's NULL into a different row set than its false; see
    /// [`Compiler::comparison`].
    fn node(&self, expression: Expression, negated: bool) -> Result<Node, Error> {
        Ok(match expression {
            Expression::And(terms) => Node::And(
                terms
                    .into_iter()
                    .map(|t| self.node(t, negated))
                    .collect::<Result<_, _>>()?,
            ),
            Expression::Or(terms) => Node::Or(
                terms
                    .into_iter()
                    .map(|t| self.node(t, negated))
                    .collect::<Result<_, _>>()?,
            ),
            Expression::Not(inner) => Node::Not(Box::new(self.node(*inner, !negated)?)),
            Expression::Compare(comparison) => self.comparison(comparison, negated)?,
            Expression::Exists { path, filter: None } => Node::Leaf(Input::Selector(path.path)),
            Expression::Exists {
                path,
                filter: Some(conditions),
            } => self.filter(path, conditions)?,
        })
    }

    /// The value a literal or a variable holds.
    fn value(&self, value: &ValueAt) -> Result<Parsed, Error> {
        match value {
            ValueAt::Literal { start, end } => parse_text(&self.text.as_bytes()[*start..*end])
                .map(Parsed)
                .map_err(|error| refusal_at(json_reason(error), construct::VALUE, *start)),
            ValueAt::Variable { name, at } => self
                .vars
                .get(name.as_str())
                .map(|value| Parsed(value.clone()))
                .ok_or_else(|| {
                    refusal_at(
                        Reason::JsonPredicateUnknownVariable,
                        construct::VARIABLE,
                        *at,
                    )
                }),
        }
    }

    /// Whether `at` is a variable that holds an object or an array. Read
    /// in place, so a container is refused before [`value`](Self::value)
    /// clones it: a clone recurses once per level of the caller's value.
    fn holds_a_container(&self, at: &ValueAt) -> bool {
        matches!(
            at,
            ValueAt::Variable { name, .. }
                if matches!(self.vars.get(name.as_str()), Some(Value::Object(_) | Value::Array(_)))
        )
    }

    /// The value of `at`, a scalar: what equality takes.
    fn scalar(&self, at: &ValueAt) -> Result<Parsed, Error> {
        if self.holds_a_container(at) {
            return Err(value_type(at));
        }
        let value = self.value(at)?;
        // A variable was checked in place above; a literal, read from the
        // predicate's own text, is checked once it is parsed.
        if matches!(at, ValueAt::Literal { .. })
            && matches!(value.0, Value::Object(_) | Value::Array(_))
        {
            return Err(value_type(at));
        }
        Ok(value)
    }

    /// The value of `at`, a number or a string: what an ordering takes.
    fn ordered(&self, at: &ValueAt) -> Result<Parsed, Error> {
        if self.holds_a_container(at) {
            return Err(value_type(at));
        }
        let value = self.value(at)?;
        leaf(&value.0).map_err(|_| value_type(at))?;
        Ok(value)
    }

    /// `path op value`, under an odd number of `!` when `negated`.
    fn comparison(&self, comparison: Comparison, negated: bool) -> Result<Node, Error> {
        // `!=` over several elements is true when one differs, which
        // containment cannot say.
        comparison.refuse_not_equal_at_wildcard()?;
        let Comparison {
            path,
            operator,
            value,
            at,
        } = comparison;
        let compare = match operator {
            // `==`: containment of the value at the path, exact; at a
            // wildcard, of any element.
            Operator::Equal => {
                return Ok(Node::Leaf(Input::EqAt(ScalarAt::at(
                    path.path,
                    self.scalar(&value)?,
                )?)))
            }
            // `!=` at one node: a node there that is not the value.
            Operator::NotEqual => {
                let value = self.scalar(&value)?;
                return Ok(Node::And(vec![
                    Node::Leaf(Input::Selector(path.path.clone())),
                    Node::Not(Box::new(Node::Leaf(Input::EqAt(ScalarAt::at(
                        path.path, value,
                    )?)))),
                ]));
            }
            Operator::Less => Compare::Lt,
            Operator::LessOrEqual => Compare::Lte,
            Operator::Greater => Compare::Gt,
            Operator::GreaterOrEqual => Compare::Gte,
        };
        let value = self.ordered(&value)?;
        Ok(if let Some((base, member)) = path.element_member(at)? {
            // An ordering at a wildcard: some element's field, which is
            // `element_match` on the array through the last wildcard.
            let predicate = self.member(&base, member, compare, value)?;
            Node::Leaf(Input::Elements(self.bound, vec![predicate]))
        } else {
            // An ordering at one node: a node there whose leaf compares.
            // jsonpath answers false of an absent path, which the selector
            // gives, and false of a JSON null, where the ordering is NULL
            // (a null has no ordering term). Under an even number of `!`
            // the two pick the same rows, since `and` and `or` cannot turn
            // a child's NULL into true; under an odd number `!` turns false
            // into true and NULL into NULL, so the tree also asks that the
            // node is not null. That `null` needle tells the database which
            // rows hold null at the path, so it is sent only there.
            let path = ordered_path_of(self.options, path.path)?;
            let mut leaves = vec![Node::Leaf(Input::Selector(path.clone()))];
            if negated {
                leaves.push(Node::Not(Box::new(Node::Leaf(Input::EqAt(ScalarAt::at(
                    path.clone(),
                    Parsed::of(Value::Null),
                )?)))));
            }
            leaves.push(Node::Leaf(Input::Ordering(
                compare,
                LeafAt::at(self.options, path, value)?,
            )));
            Node::And(leaves)
        })
    }

    /// One field of an element-scoped predicate: its full path, which the
    /// field orders, and its bound.
    fn member(
        &self,
        base: &JsonPath,
        member: JsonPath,
        compare: Compare,
        value: Parsed,
    ) -> Result<Predicate, Error> {
        Ok(Predicate {
            path: member_of(self.options, base, member)?,
            bounds: Bounds::One(compare, value),
        })
    }

    /// `exists(path ? (conditions))`: some element at the path satisfies
    /// every condition. One equality is containment at the condition's
    /// path, exact; anything else is `element_match`, every condition on a
    /// field of one element.
    fn filter(&self, path: PathAt, conditions: Vec<Comparison>) -> Result<Node, Error> {
        check_filter(&path, &conditions)?;
        let base = path.path;
        if let Some(only) = single_equality(&conditions) {
            let full = only.path.path.segments().iter().fold(
                base.segments().to_vec(),
                |mut at, segment| {
                    at.push(segment.clone());
                    at
                },
            );
            return Ok(Node::Leaf(Input::EqAt(ScalarAt::at(
                JsonPath::of(full),
                self.scalar(&only.value)?,
            )?)));
        }
        let mut predicates = Vec::with_capacity(conditions.len());
        for condition in conditions {
            condition.check_filter_condition()?;
            let Some(compare) = compare_of(condition.operator) else {
                return Err(Error::Internal);
            };
            let value = self.ordered(&condition.value)?;
            predicates.push(self.member(&base, condition.path.path, compare, value)?);
        }
        Ok(Node::Leaf(Input::Elements(self.bound, predicates)))
    }
}

fn value_type(at: &ValueAt) -> Error {
    refusal_at(Reason::JsonPredicateValueType, construct::VALUE, at.at())
}

/// The tree with every `and` in an `and` and every `or` in an `or` lifted
/// into its parent, a child equal to an earlier sibling dropped, a list of
/// one replaced by its child, and `not` of `not` by its child: each
/// preserves SQL's three-valued answer.
fn simplify(node: Node) -> Node {
    fn gather(children: Vec<Node>, lift: fn(Node) -> Result<Vec<Node>, Node>) -> Vec<Node> {
        let mut out: Vec<Node> = Vec::with_capacity(children.len());
        for child in children {
            let lifted = match lift(simplify(child)) {
                Ok(grandchildren) => grandchildren,
                Err(child) => vec![child],
            };
            for child in lifted {
                if !out.contains(&child) {
                    out.push(child);
                }
            }
        }
        out
    }
    let one_or = |mut children: Vec<Node>, wrap: fn(Vec<Node>) -> Node| {
        if children.len() == 1 {
            children.remove(0)
        } else {
            wrap(children)
        }
    };
    match node {
        Node::And(children) => one_or(
            gather(children, |node| match node {
                Node::And(children) => Ok(children),
                other => Err(other),
            }),
            Node::And,
        ),
        Node::Or(children) => one_or(
            gather(children, |node| match node {
                Node::Or(children) => Ok(children),
                other => Err(other),
            }),
            Node::Or,
        ),
        Node::Not(child) => match simplify(*child) {
            Node::Not(inner) => *inner,
            child => Node::Not(Box::new(child)),
        },
        leaf => leaf,
    }
}

/// The shape of a compiled tree with its leaves taken out, in the order
/// they were: what the leaves' operands are put back into.
enum Shape {
    And(Vec<Shape>),
    Or(Vec<Shape>),
    Not(Box<Shape>),
    /// A leaf's key in the tree (`contains`, `exists`, `cmp`, `elements`)
    /// and, for `cmp`, its bound's.
    Leaf(&'static str, Option<&'static str>),
}

impl Shape {
    /// The shape of `node`, its leaves pushed to `leaves` in order.
    fn of(node: Node, leaves: &mut Vec<Input>) -> Result<Self, Error> {
        Ok(match node {
            Node::And(children) => Shape::And(
                children
                    .into_iter()
                    .map(|c| Self::of(c, leaves))
                    .collect::<Result<_, _>>()?,
            ),
            Node::Or(children) => Shape::Or(
                children
                    .into_iter()
                    .map(|c| Self::of(c, leaves))
                    .collect::<Result<_, _>>()?,
            ),
            Node::Not(child) => Shape::Not(Box::new(Self::of(*child, leaves)?)),
            Node::Leaf(input) => {
                let shape = match &input {
                    Input::EqAt(..) => Shape::Leaf("contains", None),
                    Input::Selector(_) => Shape::Leaf("exists", None),
                    Input::Ordering(Compare::Lt, ..) => Shape::Leaf("cmp", Some("lt")),
                    Input::Ordering(Compare::Lte, ..) => Shape::Leaf("cmp", Some("lte")),
                    Input::Ordering(Compare::Gt, ..) => Shape::Leaf("cmp", Some("gt")),
                    Input::Ordering(Compare::Gte, ..) => Shape::Leaf("cmp", Some("gte")),
                    Input::Elements(..) => Shape::Leaf("elements", None),
                    _ => return Err(Error::Internal),
                };
                leaves.push(input);
                shape
            }
        })
    }

    /// The tree, each leaf's operand taken from `operands` in order: the
    /// `eql_v4.query_json_predicate` operand.
    fn fill(self, operands: &mut std::vec::IntoIter<Value>) -> Result<Value, crate::Error> {
        let missing = || crate::Error::Other("a compiled predicate lost a leaf".into());
        let list = |shapes: Vec<Shape>, operands: &mut std::vec::IntoIter<Value>| {
            shapes
                .into_iter()
                .map(|shape| shape.fill(operands))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(match self {
            Shape::And(children) => serde_json::json!({ "and": list(children, operands)? }),
            Shape::Or(children) => serde_json::json!({ "or": list(children, operands)? }),
            Shape::Not(child) => serde_json::json!({ "not": child.fill(operands)? }),
            Shape::Leaf(key, None) => {
                serde_json::json!({ key: operands.next().ok_or_else(missing)? })
            }
            Shape::Leaf(key, Some(bound)) => {
                serde_json::json!({ key: { bound: operands.next().ok_or_else(missing)? } })
            }
        })
    }
}

/// A leaf's operand as JSON: the EQL value's, or a selector's text.
fn operand_value(operand: Derived) -> Result<Value, crate::Error> {
    let json = |value: Result<Value, serde_json::Error>| {
        value.map_err(|error| crate::Error::Other(Box::new(error)))
    };
    match operand {
        Derived::Query(query) => json(serde_json::to_value(&query)),
        Derived::Leaf(leaf) => json(serde_json::to_value(&leaf)),
        Derived::Elements(elements) => json(serde_json::to_value(&elements)),
        Derived::Selector(selector) => Ok(Value::String(selector.to_string())),
        _ => Err(crate::Error::Other(
            "a predicate leaf derives one operand".into(),
        )),
    }
}

/// Derive a compiled predicate's operand: each leaf by its own operator's
/// derivation ([`derive_input`]), all in one pending, put back into the
/// tree.
pub(crate) fn derive<'a, K: 'static>(
    keyset: &'a KeysetCipher<'_, K>,
    under: &Under<'_>,
    options: &JsonOptions,
    node: Node,
) -> Result<Pending<'a, JsonPredicateQuery, K>, Error> {
    let mut leaves = Vec::new();
    let shape = Shape::of(node, &mut leaves)?;
    let operands = leaves
        .into_iter()
        .map(|input| derive_input(keyset, under, options, input).map(|p| p.try_map(operand_value)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Pending::all(keyset, operands).try_map(move |operands| {
        shape
            .fill(&mut operands.into_iter())
            .map(JsonPredicateQuery)
    }))
}

#[cfg(test)]
mod tests;
