//! Queries named by operator, for a binding.
//!
//! A Rust caller queries a field through its field reference,
//! `EncryptedUser::NAME.matches("ali")`, and the compiler finds the index
//! that answers the operator. A
//! binding has no type to name: its plan arrives as data and its operator
//! as a string. This module is the runtime form of that query, written once
//! here rather than once per language binding:
//!
//! - [`Op`] names an operator, as [`IndexSpec`] names an index, and
//!   [`Op::answered_by`] is the table of which declared index answers the
//!   operator for a field of a kind, if any does.
//! - [`query_term`] derives the query term for a plan field, an operator and
//!   its input: the field's own index term for the input, or, for a field
//!   that names an EQL type, that type's query value. It refuses an operator
//!   the field does not answer as it refuses a value of the wrong type, with
//!   [`Error::Source`] naming the field.
//! - [`field_operators`] lists the operators a plan field answers, each with
//!   the index that answers it ([`OperatorEntry`] is one's wire form): what a
//!   generator asks before the program runs, so it writes one query method
//!   per operator the engine answers and holds no copy of the table.
//! - [`verify`] and [`target_limit`] are a probabilistic term's two
//!   questions, [`Probabilistic::verify`] and
//!   [`Probabilistic::target_limit`], over a page of decrypted values and
//!   over [`Stats`]. They run the same code the typed `MatchQuery` runs, with
//!   the match index's options read from the plan, and need no key.
//!
//! An exact term has neither question: [`verify`] and [`target_limit`]
//! refuse an exact operator ([`Reason::ExactOperator`]) rather than answer
//! `true` for every row, as the typed path does not compile the call.
//!
//! # Which operators a field answers
//!
//! A field with indexes answers what [`Op::answered_by`] says for its
//! declared kind: `eq` through an equality index, `matches` through a match
//! index over text, and the orderings (`lt`, `lte`, `gt`, `gte`,
//! `between`) through an ORE index over an integer of 16 bits or wider, a
//! float, text, a date, a timestamp or a decimal, else a block ORE index,
//! else an OPE index. The typed
//! path's field names its order term by type (`OreTerm`, `OreBlockTerm` or
//! `OpeTerm`); here a field that
//! declares only one of them is answered through it. Every order term is
//! derived over the value's order key: a float's ties `-0.0` with
//! `0.0` and sorts every NaN last, and text's is its fold. An ordering over
//! bytes is not answered, as `Orderable` does not cover them. Nor is one
//! over an 8-bit integer, which has no order term. A timestamp orders by the
//! microsecond and a decimal by value, so `1.5` ties `1.50`.
//!
//! A field that names an EQL type answers what its
//! [`TargetDescriptor::operators`] lists: the operators of a single value
//! whose index the type carries, for a type the engine produces and that
//! has a query twin. The term is the twin, which carries every term of the
//! type. It binds as the twin's one query domain
//! ([`TargetDescriptor::query_sql_domain`]), whichever operator it answers:
//! EQL v4 has one query domain per type family and term, not per operator.
//! `matches` is answered through a type whose descriptor carries its match
//! options ([`TargetDescriptor::with_match_options`]), since [`verify`]
//! must cut the query's tokens as the stored filter was cut: `TextMatch`
//! answers it through `TextMatchQuery`, whose `bf` is the filter, and
//! [`verify`] and [`target_limit`] run under the type's options. A type
//! with a match index and no options answers no probabilistic operator.
//!
//! # Wire format
//!
//! An operator is its [`name`](Op::name). A query term is the object
//! [`QueryTerm`] serializes to, the statistics the frame object
//! [`Stats::from_frame`] reads, and a limit [`Limit::rows`]: an unsigned
//! 64-bit integer, or null for no finite fetch. Each answer is written to a
//! frame by serde (`recipher_frame::serde`) and documented on its
//! type.
//!
//! [`Probabilistic::verify`]: crate::op::Probabilistic::verify
//! [`Probabilistic::target_limit`]: crate::op::Probabilistic::target_limit

use serde::{Serialize, Serializer};

use super::WireBytes;
use std::fmt;
use vitaminc_protected::OpaqueDebug;

use super::record::{FieldPlan, Plan};
use super::term::derive;
use super::term::OneScalar;
use super::ValueKind;
use super::{
    admits, read, Error, Reason, TargetDescriptor, TargetError, TargetOptions, TargetResolver,
};
use crate::index::{match_limit, MatchOptions, QueryTokens, Side, TermError};
use crate::op::{Limit, Stats};
use crate::target::IndexSpec;
use crate::{KeysetCipher, Pending};
use recipher_aead::frame::{Frame, OwnedFrame};
use recipher_aead::plaintext::{Logical, Physical};
use recipher_aead::Encrypt;

pub use crate::op::Op;

impl Op {
    /// Whether the JSON index answers this operator: the document
    /// operators, whose input is an object of named JSON inputs
    /// ([`Op::input`]).
    pub fn is_json(self) -> bool {
        super::json_query::binds(self).is_some()
    }

    /// The shape of the operator's input, as a catalog names it: `value`
    /// (one value of the field's kind), `pair` (two, low then high),
    /// `json` (`{"json"}`), `path_json` (`{"path", "json"}`), `path_pair`
    /// (`{"path", "low", "high"}`), `path` (`{"path"}`), `path_bound`
    /// (`{"path", "wildcard_bound"?}`), `path_predicates` (`{"path",
    /// "wildcard_bound"?, "predicates"}`) or `predicate` (`{"predicate",
    /// "vars"?, "wildcard_bound"?}`).
    pub fn input(self) -> &'static str {
        match self {
            Op::Between => "pair",
            Op::Contains | Op::ContainedBy => "json",
            Op::EqAt | Op::LtAt | Op::LteAt | Op::GtAt | Op::GteAt => "path_json",
            Op::BetweenAt => "path_pair",
            Op::Selector | Op::Children | Op::ChildCount => "path",
            Op::Subtree => "path_bound",
            Op::ElementMatch => "path_predicates",
            Op::Match => "predicate",
            Op::Eq | Op::Lt | Op::Lte | Op::Gt | Op::Gte | Op::Matches => "value",
        }
    }

    /// How far the server's answer to this operator can be trusted: what
    /// the typed path says by the trait the term implements. For the JSON
    /// reads and tokens (`selector`, `subtree`, `children`, `child_count`),
    /// which are not predicates, `exact` says only that the server finds
    /// the nodes the operand names, not that it returns them all (a read
    /// opens what the rows hold; see [`json_open`]). Equality at a wildcard
    /// path matches when any element does, and an ordering compared through
    /// `col -> sel` at one sees an unspecified element of each row.
    ///
    /// The orderings at a path (`lt_at` … `between_at`) and `element_match`
    /// compare ordering terms, and `exact` is of the terms: the server
    /// answers the comparison of the terms without false positives, and the
    /// terms order text case- and accent-folded and numbers as float64. So
    /// two values the plaintext tells apart can compare equal, and
    /// `element_match`'s `eq`, which is `gte` and `lte` at one value, is an
    /// equality of folded values, where `eq_at` is exact on the value.
    /// `match` is exact on the terms its leaves are: its equalities are
    /// `eq_at`'s save inside an element-scoped filter of more than one
    /// condition, which is `element_match`'s, and its orderings are the
    /// orderings' ([`Op::Match`] says where its answer and jsonpath's
    /// part).
    pub fn fidelity(self) -> Fidelity {
        match self {
            Op::Matches => Fidelity::Probabilistic,
            _ => Fidelity::Exact,
        }
    }

    /// Whether the operator takes a pair of values, low then high, rather
    /// than one: `between` does. `between_at` takes one object holding its
    /// path and both bounds (its [`input`](Self::input) is `path_pair`).
    pub fn takes_pair(self) -> bool {
        matches!(self, Op::Between)
    }

    /// The index among `indexes` that answers this operator for a field of
    /// `kind`, or `None` when none does: each index's declaration
    /// ([`IndexSpec::answers`]), read over the kind. A plan declares at
    /// most one index per operator, so at most one answers.
    ///
    /// ```
    /// use stack_encrypt::dynamic::{Op, ValueKind};
    /// use stack_encrypt::target::IndexSpec;
    ///
    /// let declared = [IndexSpec::Equality, IndexSpec::Ope];
    /// assert_eq!(Op::Lt.answered_by(ValueKind::UInt32, &declared), Some(&IndexSpec::Ope));
    /// assert_eq!(Op::Lt.answered_by(ValueKind::String, &declared), Some(&IndexSpec::Ope));
    /// assert_eq!(Op::Lt.answered_by(ValueKind::Float32, &declared), Some(&IndexSpec::Ope));
    /// assert_eq!(Op::Lt.answered_by(ValueKind::Bytes, &declared), None);
    /// assert_eq!(Op::Eq.answered_by(ValueKind::UInt32, &declared), Some(&IndexSpec::Equality));
    /// assert_eq!(Op::Matches.answered_by(ValueKind::UInt32, &declared), None);
    /// ```
    pub fn answered_by(self, kind: ValueKind, indexes: &[IndexSpec]) -> Option<&IndexSpec> {
        // One declaration per index (`IndexSpec::operators`), and a plan
        // declares at most one index per operator, so the first index that
        // answers is the one. A document field's JSON index answers the
        // document operators over a document alone; every other index
        // answers over the kinds it is defined for.
        // Bytes have no order term, so `admits` refuses an order index over
        // them, and no ordering is answered there.
        indexes.iter().find(|index| {
            index.answers(self)
                && match index {
                    IndexSpec::Json(_) => kind == ValueKind::Json,
                    _ => admits(kind, index),
                }
        })
    }
}

/// How far the server's answer to an operator can be trusted, as a catalog
/// reports it.
///
/// The typed path says this with traits, not a value: a term that
/// implements [`Probabilistic`](crate::op::Probabilistic) can be verified,
/// and one that does not cannot. A binding's generator asks before the
/// program runs, so it needs the answer as data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fidelity {
    /// `"exact"`: the server's answer is the answer.
    Exact,
    /// `"probabilistic"`: the answer can hold false positives and no false
    /// negatives; [`verify`] decides each row, and [`target_limit`] sizes
    /// the fetch.
    Probabilistic,
}

impl Fidelity {
    /// The fidelity's wire name.
    pub fn name(self) -> &'static str {
        match self {
            Fidelity::Exact => "exact",
            Fidelity::Probabilistic => "probabilistic",
        }
    }
}

/// The operators an EQL type answers, as [`TargetDescriptor::operators`]
/// lists them: none for a type the engine does not produce or that has no
/// query twin, and otherwise every operator of one value that one of the
/// type's indexes answers for its plaintext kind, `matches` only when the
/// type's match options are known, and a JSON operator only when the type
/// names the domain its operand binds as. The match index answers under those
/// options. See the [module docs](self#which-operators-a-field-answers).
pub(super) fn target_operators(target: &TargetDescriptor) -> Vec<(Op, IndexSpec)> {
    let Some(kind) = target
        .plaintext
        .filter(|_| target.producible && target.query.is_some())
    else {
        return Vec::new();
    };
    let indexes = target_indexes(target);
    // `between` through an EQL type is not answered yet; `between_at` on a
    // document is (its bounds are two leaf operands). A JSON operator is
    // listed only when the type names the SQL type its operand binds as,
    // as a field's list has it.
    Op::ALL
        .into_iter()
        .filter(|op| !op.takes_pair())
        .filter(|op| {
            super::json_query::binds(*op)
                .is_none_or(|binds| super::json_query::domain(target, binds).is_some())
        })
        .filter_map(|op| {
            op.answered_by(kind, &indexes)
                .map(|index| (op, index.clone()))
        })
        .collect()
}

/// The searchable-encryption indexes the target type has, in the type's
/// order. A match index takes the type's match options. If the type does
/// not state its match options, its match index is left out.
fn target_indexes(target: &TargetDescriptor) -> Vec<IndexSpec> {
    target
        .indexes
        .iter()
        .filter_map(
            |key| match (IndexSpec::parse(key)?, &target.match_options) {
                (IndexSpec::Match(_), Some(options)) => Some(IndexSpec::Match(options.clone())),
                (IndexSpec::Match(_), None) => None,
                (index, _) => Some(index),
            },
        )
        .collect()
}

/// A query term a binding asked for by operator: the operand to bind in
/// SQL, and what it is.
///
/// The bytes are not plaintext: an index term, or an EQL query value, which
/// is what the server compares. The query's own tokens, which
/// [`verify`] needs, are plaintext and are not here; [`verify`] cuts them
/// again from the query's input.
///
/// `Debug` ([`OpaqueDebug`]) shows the operator, the index, and the domain,
/// with the operand masked. A log of operands would show which rows a query
/// matched.
#[derive(Clone, OpaqueDebug, PartialEq, Eq)]
pub struct QueryTerm {
    #[non_sensitive]
    operator: Op,
    #[non_sensitive]
    index: IndexSpec,
    #[non_sensitive]
    domain: Option<String>,
    operand: Operand,
}

/// What a [`QueryTerm`] binds.
///
/// `Debug` shows the variant and the length of each term, but none of the
/// bytes or text. A log of operands would show which queries asked for the
/// same value.
#[derive(Clone, PartialEq, Eq)]
pub enum Operand {
    /// One term: an index term's frozen bytes ([`TermBytes`](super::TermBytes)), or an EQL
    /// query value's JSON bytes.
    One(Vec<u8>),
    /// A range's two terms, each the index term of one bound, inclusive:
    /// index terms' bytes, or for `between_at` two EQL leaf operands' JSON.
    Range {
        /// The low bound's term.
        lo: Vec<u8>,
        /// The high bound's term.
        hi: Vec<u8>,
    },
    /// Text: a JSON path's selector (`selector`), or one node's token
    /// (`children`, `child_count`). Binds as SQL `text`.
    Text(String),
    /// A list of text: the tokens of a subtree read (`subtree`), in the
    /// read's order. Binds as SQL `text[]`.
    TextList(Vec<String>),
}

/// The lengths only: a log of operands would show which queries asked for
/// the same value. The `len` of a `TextList` is its number of tokens.
impl fmt::Debug for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Operand::One(term) => f.debug_struct("One").field("len", &term.len()).finish(),
            Operand::Range { lo, hi } => f
                .debug_struct("Range")
                .field("lo_len", &lo.len())
                .field("hi_len", &hi.len())
                .finish(),
            Operand::Text(text) => f.debug_struct("Text").field("len", &text.len()).finish(),
            Operand::TextList(texts) => f
                .debug_struct("TextList")
                .field("len", &texts.len())
                .finish(),
        }
    }
}

/// The term in its wire form: an object with every key present, an
/// absent value null.
///
/// | key | value |
/// |---|---|
/// | `operator` | string: the [operator's name](Op::name), `"matches"` |
/// | `fidelity` | string: `"exact"` or `"probabilistic"` ([`Fidelity::name`]) |
/// | `index` | string: the [output key](IndexSpec::output_key) of the index that answers, `"match"` |
/// | `domain` | string or null: the SQL type the operand binds as: an EQL query domain for a field that names an EQL type, `text` or `text[]` for a selector or tokens, null for an index term's bytes |
/// | `encoding` | string: what `term` holds: `bytes` (an index term), `eql` (an EQL query value's JSON), `text` or `text_array` |
/// | `term` | bytes, or for a range a list of two (the low bound's then the high's); a string for `text`; a list of strings for `text_array` |
impl Serialize for QueryTerm {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            operator: &'static str,
            fidelity: &'static str,
            index: &'static str,
            domain: Option<&'a str>,
            encoding: &'static str,
            term: Term<'a>,
        }
        #[derive(Serialize)]
        #[serde(untagged)]
        enum Term<'a> {
            One(WireBytes<'a>),
            Range([WireBytes<'a>; 2]),
            Text(&'a str),
            TextList(&'a [String]),
        }
        Wire {
            operator: self.operator.name(),
            fidelity: self.fidelity().name(),
            index: self.index.output_key(),
            domain: self.domain.as_deref(),
            encoding: self.encoding(),
            term: match &self.operand {
                Operand::One(term) => Term::One(WireBytes(term)),
                Operand::Range { lo, hi } => Term::Range([WireBytes(lo), WireBytes(hi)]),
                Operand::Text(text) => Term::Text(text),
                Operand::TextList(texts) => Term::TextList(texts),
            },
        }
        .serialize(s)
    }
}

impl QueryTerm {
    /// The operator the term answers.
    pub fn operator(&self) -> Op {
        self.operator
    }

    /// How far the server's answer to it can be trusted.
    pub fn fidelity(&self) -> Fidelity {
        self.operator.fidelity()
    }

    /// The index that answers the operator for the field.
    pub fn index(&self) -> &IndexSpec {
        &self.index
    }

    /// The SQL type the operand is bound as: the PostgreSQL domain of an EQL
    /// type's query, `text` or `text[]` for a document's selector, token or
    /// tokens; `None` for a field with indexes, whose terms are bytes.
    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }

    /// What the term binds.
    pub fn operand(&self) -> &Operand {
        &self.operand
    }

    /// What the operand holds, as the wire's `encoding` names it: `bytes`
    /// for an index term, `eql` for an EQL query value's JSON, `text` for a
    /// selector or a token, `text_array` for a read's tokens.
    pub fn encoding(&self) -> &'static str {
        match &self.operand {
            Operand::Text(_) => "text",
            Operand::TextList(_) => "text_array",
            Operand::One(_) | Operand::Range { .. } if self.domain.is_some() => "eql",
            Operand::One(_) | Operand::Range { .. } => "bytes",
        }
    }
}

/// The field a query is about, and the index that answers its operator.
struct Answer<'p> {
    field: &'p FieldPlan,
    kind: ValueKind,
    index: IndexSpec,
    target: Option<TargetDescriptor>,
}

/// The input of a query, read as its field's kind.
enum Input {
    One(OwnedFrame),
    Pair(OwnedFrame, OwnedFrame),
}

/// Find `field` in `plan` and the index that answers `operator` for it.
///
/// # Errors
///
/// [`Error::Plan`] for a field the plan does not have
/// ([`Reason::NoSuchField`]), [`Error::Target`] for a target the resolver
/// refuses, and [`Error::Source`]
/// ([`Reason::OperatorNotAnswered`]) for an operator the field does not
/// answer.
fn answer<'p>(
    plan: &'p Plan,
    field: &str,
    operator: Op,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<Answer<'p>, Error> {
    let found = find(plan, field)?;
    let not_answered = || Error::bad_source(Reason::OperatorNotAnswered).in_field(field);
    let kind = found.field_type().ok_or_else(not_answered)?;
    let (operators, target) = answers(found, resolver)?;
    let index = operators
        .into_iter()
        .find_map(|(op, index)| (op == operator).then_some(index));
    Ok(Answer {
        field: found,
        kind,
        index: index.ok_or_else(not_answered)?,
        target,
    })
}

/// The field named `field`, or [`Error::Plan`] with
/// [`Reason::NoSuchField`].
pub(super) fn find<'p>(plan: &'p Plan, field: &str) -> Result<&'p FieldPlan, Error> {
    plan.fields()
        .iter()
        .find(|candidate| candidate.name() == field)
        .ok_or_else(|| Error::bad_plan(Reason::NoSuchField).in_field(field))
}

/// Operators a field answers, each with the index that answers it.
type Operators = Vec<(Op, IndexSpec)>;

/// Every operator `field` answers with the index that answers it, and the
/// EQL type it names, resolved: the one table [`answer`] and
/// [`field_operators`] both read, so what a generator is told a field
/// answers is what a query on it finds.
fn answers(
    field: &FieldPlan,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<(Operators, Option<TargetDescriptor>), Error> {
    let Some(kind) = field.field_type() else {
        return Ok((Vec::new(), None));
    };
    if let Some(name) = field.target() {
        let target = resolver.resolve(name).map_err(Error::Target)?;
        // A document's operators are its JSON index's under the options
        // the plan resolved for the field: the orderings at a path only
        // when it orders one.
        // An operator is listed only when the target names the SQL type
        // its operand binds as, so every one listed is one `query_term`
        // derives.
        if let Some(TargetOptions::Json(options)) = field.target_options() {
            let index = [IndexSpec::Json(options.clone())];
            let operators = Op::ALL
                .into_iter()
                .filter(|op| {
                    super::json_query::binds(*op)
                        .and_then(|binds| super::json_query::domain(&target, binds))
                        .is_some()
                })
                .filter_map(|op| op.answered_by(kind, &index).map(|i| (op, i.clone())))
                .collect();
            return Ok((operators, Some(target)));
        }
        return Ok((target_operators(&target), Some(target)));
    }
    let indexes = field.indexes();
    let operators = Op::ALL
        .into_iter()
        .filter_map(|op| {
            op.answered_by(kind, &indexes)
                .map(|index| (op, index.clone()))
        })
        .collect();
    Ok((operators, None))
}

/// The operators a field of a plan answers, each with the index that
/// answers it, in [`Op::ALL`]'s order: exactly the operators
/// [`query_term`] derives a term for on that field, so a generator asks the
/// engine which query methods to write rather than holding a copy of the
/// table.
///
/// A field with indexes answers each operator [`Op::answered_by`] finds
/// an index for under its declared kind; a field that names an EQL type
/// answers what the type's [`TargetDescriptor::operators`] lists; a field
/// with no declared kind answers none. The context does not matter, so a
/// plan whose context is a field of each record is taken. Write each entry
/// as an [`OperatorEntry`].
///
/// ```
/// use stack_encrypt::dynamic::{field_operators, record, NoTargets, Op};
/// use stack_encrypt::target::IndexSpec;
/// use stack_encrypt::AsProtectedRef;
///
/// let declaration = recipher_frame::serde::to_vec(&serde_json::json!({
///     "age": { "context": ["users", "age"], "outputs": ["c", "eq", "ore"], "type": "uint32" },
/// }))?;
/// let plan = record::Plan::from_frame(declaration.as_protected_ref())?;
///
/// let operators = field_operators(&plan, "age", &NoTargets)?;
/// assert_eq!(operators[0], (Op::Eq, IndexSpec::Equality));
/// assert_eq!(operators[1], (Op::Lt, IndexSpec::Ore));
/// assert_eq!(operators.len(), 6, "eq, the four comparisons and between");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// [`Error::Plan`] for a field the plan does not have
/// ([`Reason::NoSuchField`]), and [`Error::Target`] for a target the
/// resolver refuses.
pub fn field_operators(
    plan: &Plan,
    field: &str,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<Vec<(Op, IndexSpec)>, Error> {
    answers(find(plan, field)?, resolver).map(|(operators, _)| operators)
}

/// One operator a field answers in its wire form, as a catalog lists it: an
/// object with every key present.
///
/// | key | value |
/// |---|---|
/// | `operator` | string: the operator's name, `eq` ([`Op::name`]) |
/// | `fidelity` | string: `exact` or `probabilistic` ([`Fidelity::name`]) |
/// | `arity` | string: `one`, or `pair` for an operator whose input is two values, low then high |
/// | `index` | string: the [output key](IndexSpec::output_key) of the index that answers it, `eq` |
/// | `input` | string: the shape of the operator's input ([`Op::input`]): `value`, `pair`, `json`, `path_json`, `path_pair`, `path` or `path_bound` |
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct OperatorEntry {
    operator: &'static str,
    fidelity: &'static str,
    arity: &'static str,
    index: &'static str,
    input: &'static str,
}

impl OperatorEntry {
    /// The entry for `operator`, answered by `index`.
    pub fn new(operator: Op, index: &IndexSpec) -> Self {
        Self {
            operator: operator.name(),
            fidelity: operator.fidelity().name(),
            arity: if operator.takes_pair() { "pair" } else { "one" },
            index: index.output_key(),
            input: operator.input(),
        }
    }
}

/// Refuse a plan a query cannot derive under. One is a plan with a
/// binding: a term derives under the query context, which holds no
/// binding. The other is a plan [`names_its_context`] refuses.
/// [`verify`] and [`target_limit`] derive nothing and take such a plan.
fn has_context(plan: &Plan, field: &str) -> Result<(), Error> {
    if !plan.bindings().is_empty() {
        return Err(Error::bad_plan(Reason::BindInQuery).in_field(field));
    }
    names_its_context(plan, field)
}

/// Refuse a plan whose context is a field of each record: a term derives
/// under a context, and such a plan has none until a record names it, so a
/// binding sends the plan under the context its query names.
///
/// A read is checked by this alone. It takes a plan with a binding: the
/// entries it opens were sealed under the binding, so the reader supplies
/// it again.
fn names_its_context(plan: &Plan, field: &str) -> Result<(), Error> {
    match plan.context_field() {
        Some(_) => Err(Error::bad_plan(Reason::QueryContextField).in_field(field)),
        None => Ok(()),
    }
}

/// Read a query's input as the field's kind ([`read`]): one value, or for
/// `between` a list of two, low then high.
///
/// # Errors
///
/// [`Error::Source`] naming the field: [`Reason::FieldType`] for a value
/// that cannot be read as the kind, [`Reason::NotARange`] for a `between`
/// input that is not a list of two values.
fn read_input(answer: &Answer<'_>, operator: Op, input: impl Encrypt) -> Result<Input, Error> {
    let name = answer.field.name();
    if !operator.takes_pair() {
        let input = OwnedFrame::of(input)
            .map_err(|_| Error::bad_source(Reason::FieldType).in_field(name))?;
        // A null is found by its equality term, which a field that seals
        // its nulls stores beside each one (#1298); nothing else has one.
        if input.frame().is_null() {
            let sealed = answer.field.null() == Some(super::NullMode::Sealed);
            return match (sealed, &answer.index) {
                (true, IndexSpec::Equality) => Ok(Input::One(input)),
                _ => Err(Error::bad_source(Reason::NullQuery).in_field(name)),
            };
        }
        return read(answer.kind, input.frame())
            .map(Input::One)
            .map_err(|error| error.in_field(name));
    }
    let one = |value: Frame<'_>| read(answer.kind, value).map_err(|error| error.in_field(name));
    let input = OwnedFrame::of(input).map_err(|_| not_a_range(name))?;
    let mut bounds = input.frame().elements().ok_or_else(|| not_a_range(name))?;
    match (bounds.next(), bounds.next(), bounds.next()) {
        (Some(lo), Some(hi), None) => Ok(Input::Pair(one(lo)?, one(hi)?)),
        _ => Err(not_a_range(name)),
    }
}

fn not_a_range(field: &str) -> Error {
    Error::bad_source(Reason::NotARange).in_field(field)
}

/// What a query of `input` through `index` is refused for before any term
/// exists, and what it keeps: the `index` module's rules, which a typed
/// query's [`Supports::prepare`](crate::op::Supports::prepare) applies to
/// the same effect. A binding asks at its boundary ([`check_query`]), and
/// [`query_term`] and [`verify`] ask before they derive anything, so the
/// three refuse exactly the same inputs. A match query keeps its tokens.
///
/// # Errors
///
/// [`Error::Cipher`] with the term error: match options the index cannot
/// use ([`TermError::InvalidOptions`]), text no index can normalize
/// ([`TermError::Normalize`]), match text that cuts no token
/// ([`TermError::EmptyTermText`]), and block ORE text over its limit
/// ([`TermError::OreBlockTooLong`], [`TermError::OreBlockTrailingNul`]). A
/// range whose low bound is above its high bound is not refused: as SQL's
/// `BETWEEN`, it matches nothing.
fn prepare_input(index: &IndexSpec, input: &Input) -> Result<Option<QueryTokens>, Error> {
    let refused = |error: TermError| Error::Cipher(error.into());
    match (index, input) {
        (IndexSpec::Ore | IndexSpec::Ope, Input::One(value)) => {
            order_text(value, false).map_err(refused)?;
        }
        (IndexSpec::Ore | IndexSpec::Ope, Input::Pair(lo, hi)) => {
            order_text(lo, false).map_err(refused)?;
            order_text(hi, false).map_err(refused)?;
        }
        (IndexSpec::OreBlock, Input::One(value)) => {
            order_text(value, true).map_err(refused)?;
        }
        (IndexSpec::OreBlock, Input::Pair(lo, hi)) => {
            order_text(lo, true).map_err(refused)?;
            order_text(hi, true).map_err(refused)?;
        }
        (IndexSpec::Match(options), Input::One(value)) => {
            return query_tokens(value, options).map(Some);
        }
        (IndexSpec::Equality, Input::One(value)) => {
            crate::index::query::equality(value).map_err(refused)?;
        }
        _ => {}
    }
    Ok(None)
}

/// [`prepare_input`] for every index a query of `answer` derives a term
/// through: the index that answers the operator, and on a type whose query
/// twin carries every index's term
/// ([`TargetDescriptor::query_carries_every_term`]), each index the type
/// answers through, in the type's order, as a typed query of the type
/// prepares them. The first refusal is returned.
fn prepare_answer(answer: &Answer<'_>, input: &Input) -> Result<(), Error> {
    match answer
        .target
        .as_ref()
        .filter(|target| target.query_carries_every_term)
    {
        Some(target) => target_indexes(target)
            .iter()
            .try_for_each(|index| prepare_input(index, input).map(drop)),
        None => prepare_input(&answer.index, input).map(drop),
    }
}

/// Whether `value`, if it is order text, has an order encoding the index
/// takes ([`crate::index::query::order_text`]): the fold exists, and under
/// block ORE (`block`) fits the scheme and does not end in NUL. Anything
/// but text has nothing to refuse.
fn order_text(value: &OwnedFrame, block: bool) -> Result<(), TermError> {
    value
        .visit(OneScalar::new(
            |ty: Option<Logical>, value: Physical<'_>| match (ty, value) {
                (None, Physical::Text(text)) => Ok(crate::index::query::order_text(text, block)),
                _ => Err(None),
            },
        ))
        // Not one text scalar: nothing to refuse here.
        .unwrap_or(Ok(()))
}

/// The tokens a match query of `value` keeps, under the index's options.
///
/// # Errors
///
/// [`Error::Cipher`] with [`TermError::InvalidOptions`] for options the
/// index cannot use (a [`FieldPlan`] built by hand is not
/// checked, and an n-gram length of zero would panic in the tokenizer),
/// [`TermError::Normalize`] for text the index cannot normalize, and
/// [`TermError::EmptyTermText`] for text that cuts no token, whose filter
/// would match every row. [`Error::Internal`] for a value that is not text,
/// which [`read_input`] has ruled out.
fn query_tokens(value: &OwnedFrame, options: &MatchOptions) -> Result<QueryTokens, Error> {
    value
        .visit(OneScalar::new(
            |ty: Option<Logical>, value: Physical<'_>| match (ty, value) {
                // The typed query's rule, from the same function.
                (None, Physical::Text(text)) => {
                    Ok(crate::index::query::match_tokens(text, options)
                        .map_err(|error| Error::Cipher(error.into())))
                }
                _ => Err(None),
            },
        ))
        .map_err(|_| Error::Internal)?
}

/// Check a query without a cipher: everything [`query_term`] refuses before
/// it derives anything. A binding calls this at its boundary, so a bad
/// query is refused before a keyset is resolved.
///
/// A document field's `match` operator takes a jsonpath predicate, and
/// refuses what the index's terms cannot answer at the byte it starts,
/// by name, never quoting the text:
///
/// ```
/// use serde_json::json;
/// use stack_encrypt::dynamic::{check_query, frame, record, Op, Reason, frame::OwnedFrame};
/// use stack_encrypt::AsProtectedRef;
/// # use stack_encrypt::dynamic::{TargetDescriptor, TargetError, TargetOptions, TargetResolver, ValueKind};
/// # use stack_encrypt::context::DeclaredContext;
/// # use stack_encrypt::target::IndexSpec;
/// # use stack_encrypt::{KeysetCipher, Label, Pending, StackCipher};
/// # /// A host whose `JsonSearch` names the compiled predicate's domain.
/// # struct Documents;
/// # impl TargetResolver for Documents {
/// #     fn targets(&self) -> Vec<TargetDescriptor> {
/// #         vec![TargetDescriptor::new(
/// #             "JsonSearch", "json", "", Some(ValueKind::Json), "public.eql_v4_json_search",
/// #             vec!["json".to_owned()], Some("JsonSearchQuery".to_owned()),
/// #             Some("eql_v4.query_json".to_owned()), true, None,
/// #         )
/// #         .with_predicate_query_sql_domain("eql_v4.query_json_predicate")]
/// #     }
/// #     fn encrypt<'a, K: 'static>(&self, _: &str, _: Option<&TargetOptions>,
/// #         _: &'a KeysetCipher<'_, K>, _: &Label, _: &DeclaredContext, _: frame::Frame<'_>,
/// #     ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> { unreachable!() }
/// #     fn decrypt<'a, K: 'static>(&self, _: &str, _: &'a StackCipher<K>, _: &Label,
/// #         _: &DeclaredContext, _: &[u8],
/// #     ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> { unreachable!() }
/// #     fn query<'a, K: 'static>(&self, _: &str, _: &IndexSpec, _: &'a KeysetCipher<'_, K>,
/// #         _: &Label, _: &DeclaredContext, _: frame::Frame<'_>,
/// #     ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> { unreachable!() }
/// # }
/// // A document field that orders `$.age`.
/// let declaration = frame::serde::to_vec(&json!({"profile": {
///     "context": ["users", "profile"], "type": "json", "null": "sql",
///     "target": {"name": "JsonSearch", "options": {"ordered": ["$.age"]}}
/// }}))?;
/// let plan = record::Plan::from_frame_with(declaration.as_protected_ref(), &Documents)?;
/// // What `jsonb_path_match(col, $1, $2)` takes: the predicate, and its
/// // variables as the JSON text of one object.
/// // Each part goes straight into a protected frame, so no plain buffer
/// // holds the query's values.
/// let input = |predicate: &str| -> OwnedFrame {
///     let parts = std::collections::BTreeMap::from([
///         ("predicate", OwnedFrame::of(predicate).unwrap()),
///         ("vars", OwnedFrame::of(r#"{"min": 18, "r": "sibling"}"#).unwrap()),
///     ]);
///     OwnedFrame::of(&parts).unwrap()
/// };
/// let check = |predicate: &str| {
///     check_query(&plan, "profile", Op::Match, input(predicate), &Documents)
/// };
///
/// check("$.age >= $min && !(exists($.retired))")?;
/// check(r#"$.name == "ann" || $."first name" != null"#)?;
/// check("exists($.contacts[*] ? (@.relationship == $r))")?;
///
/// // Refused at the byte the construct starts, by name, never quoting
/// // the text.
/// let error = check(r#"$.email like_regex "@""#).unwrap_err();
/// assert_eq!(error.reason(), Some(Reason::JsonPredicateUnsupported));
/// let error = check("$.age + 1 > $min").unwrap_err();
/// assert!(error.to_string().contains("at byte 6"), "{error}");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// As [`query_term`].
pub fn check_query(
    plan: &Plan,
    field: &str,
    operator: Op,
    input: impl Encrypt,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<(), Error> {
    let answer = answer(plan, field, operator, resolver)?;
    has_context(plan, field)?;
    if operator.is_json() {
        let input = OwnedFrame::of(input).map_err(|_| json_input(field))?;
        return super::json_query::check(operator, json_options(&answer)?, input.frame())
            .map_err(|error| error.in_field(field));
    }
    let input = read_input(&answer, operator, input)?;
    prepare_answer(&answer, &input)
}

/// The JSON index options a document field's plan resolved.
fn json_options<'p>(answer: &Answer<'p>) -> Result<&'p crate::index::json::JsonOptions, Error> {
    match answer.field.target_options() {
        Some(TargetOptions::Json(options)) => Ok(options),
        // A JSON operator is answered only through a document target,
        // whose options the plan always resolves.
        _ => Err(Error::Internal),
    }
}

fn json_input(field: &str) -> Error {
    Error::bad_source(Reason::JsonInput).in_field(field)
}

/// A JSON operator's term: the operand [`json_query`](super::json_query)
/// derives, bound as the type its target names for it.
fn json_term<'a, K: 'static>(
    cipher: &'a KeysetCipher<'_, K>,
    plan: &Plan,
    answer: Answer<'_>,
    operator: Op,
    input: impl Encrypt,
) -> Result<Pending<'a, QueryTerm, K>, Error> {
    let field = answer.field.name();
    let input = OwnedFrame::of(input).map_err(|_| json_input(field))?;
    let target = answer.target.as_ref().ok_or(Error::Internal)?;
    // The SQL type each operand binds as, from the target: `answer` lists
    // no operator whose domain the target does not name.
    let binds = super::json_query::binds(operator).ok_or(Error::Internal)?;
    let domain = super::json_query::domain(target, binds).ok_or_else(|| {
        Error::Target(TargetError::NoQuery {
            name: target.name.clone(),
        })
    })?;
    let index = answer.index.clone();
    // Under the field's label, then the plan's scopes, as the document's
    // terms were derived when it was sealed.
    let under = super::json_query::Under::new(answer.field.label(), plan.declared_context());
    let derived = super::json_query::derive(
        cipher,
        &under,
        json_options(&answer)?,
        operator,
        input.frame(),
    )
    .map_err(|error| error.in_field(field))?;
    Ok(derived.map(move |operand| QueryTerm {
        operator,
        index,
        domain: Some(domain),
        operand,
    }))
}

/// Check a read of a document field without a cipher: everything
/// [`json_open`] refuses before it derives anything. A binding calls this
/// at its boundary.
///
/// # Errors
///
/// As [`json_open`].
pub fn check_json_open(
    plan: &Plan,
    field: &str,
    request: impl Encrypt,
    rows: impl Encrypt,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<(), Error> {
    let _ = answer(plan, field, Op::Selector, resolver)?;
    names_its_context(plan, field)?;
    let request = OwnedFrame::of(request).map_err(|_| json_input(field))?;
    let rows = OwnedFrame::of(rows).map_err(|_| json_input(field))?;
    super::json_query::check_open(request.frame(), rows.frame())
        .map_err(|error| error.in_field(field))
}

/// Opens the entries a read of a document field returned, against the
/// request that prepared the read. It is the runtime form of
/// [`JsonSelector::open`], [`JsonSubtreeKey::open`] and
/// [`JsonSubtreeKey::open_child`], for a language binding.
///
/// `request` is the read as the binding prepared it:
/// `{"operation": "selector" | "subtree" | "children", "path",
/// "wildcard_bound"?}`. `rows` is a list of groups of entries. Each entry
/// is `public.eql_v4_json_entry` JSON, as text or bytes.
///
/// - For `selector`, a group is one database row: the entry `->`
///   returned, or nothing for SQL `NULL`.
/// - For `subtree`, a group is one database row: the entries
///   `json_tree_subtree` returned.
/// - For `children`, a group is one entry `json_tree_children` returned,
///   or nothing.
///
/// The engine derives the selector or the read's key again, from the
/// request, `cipher`'s keyset, and the field's column and options. Then
/// the engine checks every entry against that selector or key. For
/// `children`, the engine checks that each entry is a child of the node at
/// the path.
///
/// Entries decrypt through that keyset alone. So a document encrypted under
/// another keyset is refused before any key is fetched.
///
/// The result is a list with one item per group:
///
/// - For `selector`, the scalar's JSON text as bytes, or nothing.
/// - For `subtree`, the JSON text, as bytes, of each value the read
///   reached in that row, in document order.
/// - For `children`, the child, or nothing. A child is a map:
///   `{"key": text, "json": bytes}` for a member of an object, or
///   `{"index": u64, "json": bytes}` for an element of an array. `json` is
///   the child's value as JSON text. The engine checked the key or index
///   with the value.
///
/// All the groups share one key request.
///
/// The read runs under the contexts the document was sealed under. The
/// selector or the read key derives under the field's column, then the
/// plan's scopes, as a query's term does. Every entry opens under the
/// plan's bindings too. So a read takes a plan with a binding, where a
/// query refuses one, and every row of one call opens under that binding.
/// For example, a document sealed for the tenant 7 and the row 9 is read
/// through a plan with the scope 7 and the binding 9. A plan with another
/// tenant derives a selector that names no entry. A plan with another row,
/// or none, finds the entry and does not open it.
///
/// [`JsonSelector::open`]: crate::index::json::JsonSelector::open
/// [`JsonSubtreeKey::open`]: crate::index::json::JsonSubtreeKey::open
/// [`JsonSubtreeKey::open_child`]: crate::index::json::JsonSubtreeKey::open_child
///
/// # Errors
///
/// As [`query_term`] refuses a field that does not answer the read's
/// operator, and a plan whose context comes from a field of each record
/// ([`Reason::QueryContextField`]): a read names no record, so it has no
/// context to derive under. A plan with a binding is not refused.
/// [`Error::Source`] names the field for a
/// request or rows that do not parse ([`Reason::JsonInput`]). An entry
/// that is not one the read asked for fails the pending
/// ([`Error::JsonWrongEntry`](crate::Error::JsonWrongEntry)). So does a
/// wildcard read of an array longer than its bound
/// ([`Error::JsonWildcardTruncated`](crate::Error::JsonWildcardTruncated)).
/// A `selector` or `children` entry that does not decrypt alone fails it
/// as [`Error::JsonNotALeaf`](crate::Error::JsonNotALeaf). That entry is a
/// container with members, or an altered entry. Read a container with
/// `subtree`.
pub fn json_open<'a, K>(
    cipher: &'a KeysetCipher<'_, K>,
    plan: &Plan,
    field: &str,
    request: impl Encrypt,
    rows: impl Encrypt,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<Pending<'a, OwnedFrame, K>, Error>
where
    K: Sync + 'static,
{
    // Answering `selector` is what makes a field a document field.
    let answer = answer(plan, field, Op::Selector, resolver)?;
    names_its_context(plan, field)?;
    let request = OwnedFrame::of(request).map_err(|_| json_input(field))?;
    let rows = OwnedFrame::of(rows).map_err(|_| json_input(field))?;
    // Under the field's label, then the plan's scopes and bindings, as
    // the document was sealed.
    let under = super::json_query::Under::new(answer.field.label(), plan.declared_context());
    super::json_query::open(
        cipher,
        &under,
        json_options(&answer)?,
        request.frame(),
        rows.frame(),
    )
    .map_err(|error| error.in_field(field))
}

/// Derive the query term for one field of a plan, an operator and its
/// input: one value for most operators, a list of two for
/// [`between`](Op::Between), and for a document's operators an object
/// of named inputs ([`Op::input`]), whose operand the engine derives
/// with the JSON index under the options the plan resolved for the field,
/// tagged with its encoding ([`QueryTerm::encoding`]) and the SQL type it
/// binds as ([`QueryTerm::domain`]).
///
/// The input is read as the field's declared kind first ([`read`]), so a
/// host's `34` as a float queries a `uint64` field as the `u64` it stored.
/// A field with indexes derives the term of the index that answers the
/// operator ([`Op::answered_by`]) under the field's context, by the
/// derivation its stored terms came from; a range derives one term per
/// bound under that one context. A field that names an EQL type runs the
/// type's query twin through `resolver`. A document's operand derives
/// under the field's column, then the plan's scopes, as the document's
/// terms did when it was sealed. So a query through a plan with the scope
/// 7 finds the documents sealed under the scope 7, and no others. Nothing
/// is requested: the pending settles without I/O, as a typed query's does.
///
/// # Examples
///
/// ```
/// use stack_encrypt::dynamic::{query_term, record, NoTargets, Op, Operand};
/// use stack_encrypt::index::OreTerm;
/// use stack_encrypt::target::EncryptTarget;
/// use stack_encrypt::{AsProtectedRef, Encrypted, StackCipher};
/// use zeroize::Zeroize;
///
/// #[derive(Zeroize)]
/// struct User {
///     age: u32,
/// }
///
/// // The typed record that declares the same field.
/// #[derive(EncryptTarget)]
/// #[stash(struct = User, scope = "users")]
/// struct EncryptedUser {
///     age: Encrypted<OreTerm<u32>>,
/// }
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
/// let declaration = recipher_frame::serde::to_vec(&serde_json::json!({
///     "age": { "context": ["users", "age"], "outputs": ["c", "ore"], "type": "uint32" },
/// }))?;
/// let plan = record::Plan::from_frame(declaration.as_protected_ref())?;
///
/// let term = query_term(&keyset, &plan, "age", Op::Lt, 40u32, &NoTargets)?.await?;
///
/// // The typed query of the same field, from its field reference, is the same term.
/// let typed = EncryptedUser::AGE.lt(40u32).encrypt(&keyset).await?;
/// assert_eq!(term.operand(), &Operand::One(typed.to_bytes()));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
///
/// # Errors
///
/// [`Error::Plan`] for a field the plan does not have
/// ([`Reason::NoSuchField`]), or a plan that takes its context from a field
/// of each record ([`Reason::QueryContextField`]): a query names the
/// context such a plan's records hold, so a binding sends the plan under
/// that context. [`Error::Source`] naming the field for an operator the
/// field does not answer ([`Reason::OperatorNotAnswered`]), an input that
/// cannot be read as the field's kind ([`Reason::FieldType`]) and a
/// `between` input that is not two values ([`Reason::NotARange`]). For a
/// document's operator: an input that is not its object
/// ([`Reason::JsonInput`]), JSON text that is not a document
/// ([`Reason::JsonSyntax`], [`Reason::JsonDuplicateKey`],
/// [`Reason::JsonIntegerRange`]), a position where the operand is a
/// selector ([`Reason::JsonPathPosition`]) and a wildcard where it names
/// one node ([`Reason::JsonPathWildcard`]); [`Error::Cipher`] for what the
/// JSON index refuses (a path that does not parse, a container at a path,
/// a path the field does not order).
/// [`Error::Cipher`] for the query refusals the typed path makes: match
/// text that cuts no token ([`TermError::EmptyTermText`]), and text the
/// index cannot normalize ([`TermError::Normalize`]). A range whose low
/// bound is above its high bound is not refused: as SQL's `BETWEEN`, it
/// matches nothing.
/// [`Error::Target`] for what the resolver refuses.
pub fn query_term<'a, K: 'static>(
    cipher: &'a KeysetCipher<'_, K>,
    plan: &Plan,
    field: &str,
    operator: Op,
    input: impl Encrypt,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<Pending<'a, QueryTerm, K>, Error> {
    let answer = answer(plan, field, operator, resolver)?;
    has_context(plan, field)?;
    if operator.is_json() {
        return json_term(cipher, plan, answer, operator, input);
    }
    let input = read_input(&answer, operator, input)?;
    // Prepared once, here, through every index whose term the query
    // derives: the derivation below refuses nothing a query refuses, so
    // what passes is derived. A match query's tokens are plaintext the
    // caller cuts again for `verify`; they cross no binding.
    prepare_answer(&answer, &input)?;
    let index = answer.index.clone();
    let made = move |domain: Option<String>, operand| QueryTerm {
        operator,
        index,
        domain,
        operand,
    };
    if let Some(target) = answer.target {
        let Input::One(value) = input else {
            return Err(Error::Internal);
        };
        let domain = target.query_sql_domain;
        // The answering index goes to the resolver: a type whose query
        // carries only its operator's term derives that index's alone.
        return Ok(
            super::record::query(cipher, plan, field, &answer.index, value, resolver)?
                .map(move |json| made(domain, Operand::One(json))),
        );
    }
    let context = answer.field.context();
    let term = |value: &OwnedFrame| {
        derive(cipher, value, &answer.index, context.clone(), Side::Query)
            .map_err(|error| error.in_field(field))
    };
    Ok(match input {
        Input::One(value) => {
            term(&value)?.map(move |term| made(None, Operand::One(term.into_bytes())))
        }
        Input::Pair(lo, hi) => term(&lo)?.zip(term(&hi)?).map(move |(lo, hi)| {
            made(
                None,
                Operand::Range {
                    lo: lo.into_bytes(),
                    hi: hi.into_bytes(),
                },
            )
        }),
    })
}

/// The options of the match index that answers a probabilistic operator
/// for the field, and whether the field names an EQL type (whose query
/// term is the twin's JSON rather than the filter's bytes), or the refusal
/// for an exact operator.
fn probabilistic(
    plan: &Plan,
    field: &str,
    operator: Op,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<(MatchOptions, bool), Error> {
    let answer = answer(plan, field, operator, resolver)?;
    let target = answer.target.is_some();
    // A match index answers `matches` alone, and `matches` is the one
    // probabilistic operator, so the index says which this is.
    match answer.index {
        IndexSpec::Match(options) => Ok((options, target)),
        _ => Err(Error::bad_source(Reason::ExactOperator).in_field(field)),
    }
}

/// Whether each of a page of decrypted values really matches a
/// probabilistic query, in order: [`Probabilistic::verify`] for every
/// value, run by the code the typed `MatchQuery` runs, under the options of
/// the field's match index.
///
/// The query is named as it was derived, by the plan, the field, the
/// operator and the input, and the input's tokens are cut again here: they
/// are plaintext, so no query term carries them across a binding. The
/// result needs no key.
///
/// A value that does not hold the query's tokens is `false`, and so is a
/// null (a row whose field is empty holds no token), as
/// [`Probabilistic::verify`] is `false` for every outcome but a match.
///
/// [`Probabilistic::verify`]: crate::op::Probabilistic::verify
///
/// # Errors
///
/// As [`query_term`] for the field, the operator and the input, before any
/// value is read, save that a plan whose context is a field of each record
/// is taken, since verifying derives nothing; [`Error::Source`] with
/// [`Reason::ExactOperator`] for an exact operator, which has nothing to
/// verify; and [`Error::Source`] with [`Reason::FieldType`] for a value
/// that is neither a string nor null.
pub fn verify<V: Encrypt>(
    plan: &Plan,
    field: &str,
    operator: Op,
    input: impl Encrypt,
    values: impl IntoIterator<Item = V>,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<Vec<bool>, Error> {
    let (options, _) = probabilistic(plan, field, operator, resolver)?;
    let input = read(ValueKind::String, input).map_err(|error| error.in_field(field))?;
    let tokens = query_tokens(&input, &options)?;
    // Each value is walked in place to its one scalar: text is checked for
    // the query's tokens, a null holds none, and anything else is not a
    // value of the field.
    values
        .into_iter()
        .map(|value| {
            value
                .visit(OneScalar::new(
                    |ty: Option<Logical>, value: Physical<'_>| match (ty, value) {
                        (None, Physical::Text(text)) => Ok(tokens.verify(text, &options)),
                        (None, Physical::Null) => Ok(false),
                        _ => Err(None),
                    },
                ))
                .map_err(|_| Error::bad_source(Reason::FieldType).in_field(field))
        })
        .collect()
}

/// How many rows to fetch so that, at the confidence `stats` names, `want`
/// of them [`verify`]: [`Probabilistic::target_limit`] for the term
/// [`query_term`] derived, run by the code the typed `MatchQuery` runs.
///
/// `term` is the term's bytes as [`query_term`] returned them, from which
/// the number of bits the query sets is read: a match index term's
/// positions, or for a field that names an EQL type, the `bf` of the query
/// twin's JSON (`TextMatchQuery`). The field's match index
/// declares no `expected_tokens` prior in a data plan, so a [`Stats`] with
/// no measured histogram answers [`Limit::Unbounded`]. The result needs no
/// key.
///
/// [`Probabilistic::target_limit`]: crate::op::Probabilistic::target_limit
///
/// # Errors
///
/// As [`verify`] for the plan, the field and the operator; and
/// [`Error::Source`] with [`Reason::NotAQueryTerm`] for bytes that are not
/// a match query term under the field's options: not whole positions, a
/// position outside the filter, positions out of order or repeated, or
/// none at all. For a field that names an EQL type, the same for the
/// twin's `bf`, and bytes that are not a JSON object holding one.
pub fn target_limit(
    plan: &Plan,
    field: &str,
    operator: Op,
    term: &[u8],
    want: u64,
    stats: &Stats,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<Limit, Error> {
    let (options, target) = probabilistic(plan, field, operator, resolver)?;
    let bits = if target {
        twin_query_bits(term, &options)
    } else {
        query_bits(term, &options)
    };
    let bits = bits.ok_or_else(|| Error::bad_source(Reason::NotAQueryTerm).in_field(field))?;
    Ok(match_limit(bits, &options, None, want, stats))
}

/// The number of positions a match query term sets, if `term` is one the
/// index derives under `options`: little-endian `u16` positions, each in
/// the filter, strictly ascending, at least one.
fn query_bits(term: &[u8], options: &MatchOptions) -> Option<usize> {
    if term.is_empty() || !term.len().is_multiple_of(2) {
        return None;
    }
    let positions: Vec<u32> = term
        .chunks_exact(2)
        .map(|pair| u32::from(u16::from_le_bytes([pair[0], pair[1]])))
        .collect();
    let in_filter = positions.iter().all(|&position| position < options.m);
    let ascending = positions.windows(2).all(|pair| pair[0] < pair[1]);
    (in_filter && ascending).then_some(positions.len())
}

/// The number of positions a match query twin's JSON sets, if `term` is an
/// object whose `bf` holds the positions the type derives under `options`:
/// integers, each in the filter, strictly ascending, at least one.
fn twin_query_bits(term: &[u8], options: &MatchOptions) -> Option<usize> {
    let value: serde_json::Value = serde_json::from_slice(term).ok()?;
    let positions = value
        .as_object()?
        .get("bf")?
        .as_array()?
        .iter()
        .map(|position| {
            position
                .as_u64()
                .filter(|&position| position < u64::from(options.m))
        })
        .collect::<Option<Vec<u64>>>()?;
    let ascending = positions.windows(2).all(|pair| pair[0] < pair[1]);
    (!positions.is_empty() && ascending).then_some(positions.len())
}

impl Stats {
    /// Read statistics from their wire form, a frame object:
    ///
    /// | key | value |
    /// |---|---|
    /// | `rows` | integer, required: the rows the query scans |
    /// | `histogram` | optional, or null: a list of `[bits, rows]` pairs of integers, a measured histogram of the stored filters' set-bit counts ([`Stats::measured`]); absent, the declared prior ([`Stats::declared`]) |
    /// | `confidence` | optional, or null: a float, the confidence to target instead of 99% ([`Stats::with_confidence`]) |
    ///
    /// Integers are read at any width up to 64 bits and must not be
    /// negative; `bits` must fit a `u32`. A confidence is a float of either
    /// width, never an integer.
    ///
    /// # Errors
    ///
    /// [`Error::Source`] with [`Reason::NotStats`] for anything else: not a
    /// frame, not an object, no `rows`, a key given twice or not one of the
    /// three, or a value of another type.
    pub fn from_frame(bytes: vitaminc_protected::ProtectedRef<'_, [u8]>) -> Result<Self, Error> {
        let wire: StatsWire = recipher_frame::serde::from_slice(bytes.risky_ref())
            .map_err(|_| Error::bad_source(Reason::NotStats))?;
        let stats = match wire.histogram {
            Some(histogram) => Stats::measured(wire.rows, histogram),
            None => Stats::declared(wire.rows),
        };
        Ok(match wire.confidence {
            Some(Confidence(confidence)) => stats.with_confidence(confidence),
            None => stats,
        })
    }
}

/// [`Stats`] as a binding writes it ([`Stats::from_frame`]).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StatsWire {
    rows: u64,
    #[serde(default)]
    histogram: Option<Vec<(u32, u64)>>,
    #[serde(default)]
    confidence: Option<Confidence>,
}

/// A confidence: a float of either width. serde's own `f64` would also take
/// an integer, which the wire form refuses.
struct Confidence(f64);

impl<'de> serde::Deserialize<'de> for Confidence {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = Confidence;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a float")
            }
            fn visit_f32<E>(self, v: f32) -> Result<Confidence, E> {
                Ok(Confidence(f64::from(v)))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Confidence, E> {
                Ok(Confidence(v))
            }
        }
        d.deserialize_any(V)
    }
}

#[cfg(test)]
mod tests;

/// The engine's answers, pinned byte for byte: these are the frames the
/// Tree encoders wrote before the answers were written by serde, and a
/// binding reads them.
#[cfg(test)]
mod wire_bytes {
    use super::*;
    use crate::index::{MatchOptions, Tokenizer};
    use recipher_frame::serde::to_vec;

    fn hex<T: Serialize>(value: &T) -> String {
        crate::Controlled::risky_ref(&to_vec(value).expect("frames"))
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn indexes() -> Vec<IndexSpec> {
        vec![
            IndexSpec::Equality,
            IndexSpec::Match(MatchOptions::default()),
            IndexSpec::Match(MatchOptions {
                tokenizer: Tokenizer::Standard,
                downcase: false,
                short_words: false,
                k: 4,
                m: 512,
            }),
            IndexSpec::Match(MatchOptions {
                tokenizer: Tokenizer::Ngram { length: 4 },
                ..MatchOptions::default()
            }),
            IndexSpec::Ore,
            IndexSpec::Ope,
            IndexSpec::Json(crate::index::json::JsonOptions::default()),
        ]
    }

    fn descriptor(
        kind: Option<ValueKind>,
        indexes: &[&str],
        query: bool,
        producible: bool,
    ) -> TargetDescriptor {
        TargetDescriptor::new(
            "Some",
            "some",
            "",
            kind,
            "public.some",
            indexes.iter().map(|i| (*i).to_owned()).collect(),
            query.then(|| "SomeQuery".to_owned()),
            query.then(|| "eql_v3.query_some".to_owned()),
            producible,
            (!producible).then(|| "not yet".to_owned()),
        )
    }

    /// Every index, the JSON index's included, and every operator entry
    /// under it; five query terms, one a range, one with a domain, one a
    /// selector's text and one a read's tokens; four limits; three pages
    /// of verdicts; four catalog entries.
    #[test]
    fn every_answer_writes_its_pinned_bytes() {
        let mut written = Vec::new();
        for index in indexes() {
            written.push(hex(&index));
            for op in Op::ALL {
                written.push(hex(&OperatorEntry::new(op, &index)));
            }
        }
        for term in [
            QueryTerm {
                operator: Op::Eq,
                index: IndexSpec::Equality,
                domain: None,
                operand: Operand::One(vec![1, 2, 3]),
            },
            QueryTerm {
                operator: Op::Between,
                index: IndexSpec::Ope,
                domain: Some("eql_v4.query_int".to_owned()),
                operand: Operand::Range {
                    lo: vec![4],
                    hi: vec![5, 6],
                },
            },
            QueryTerm {
                operator: Op::Matches,
                index: IndexSpec::Match(MatchOptions::default()),
                domain: None,
                operand: Operand::One(Vec::new()),
            },
            QueryTerm {
                operator: Op::Selector,
                index: IndexSpec::Json(crate::index::json::JsonOptions::default()),
                domain: Some("text".to_owned()),
                operand: Operand::Text("c2VsZWN0b3I=".to_owned()),
            },
            QueryTerm {
                operator: Op::Subtree,
                index: IndexSpec::Json(crate::index::json::JsonOptions::default()),
                domain: Some("text[]".to_owned()),
                operand: Operand::TextList(vec!["dA==".to_owned(), "dQ==".to_owned()]),
            },
        ] {
            written.push(hex(&term));
        }
        for limit in [
            Limit::Rows(0),
            Limit::Rows(11),
            Limit::Rows(u64::MAX),
            Limit::Unbounded,
        ] {
            written.push(hex(&limit.rows()));
        }
        for page in [vec![], vec![true], vec![true, false, true]] {
            written.push(hex(&page));
        }
        for target in [
            descriptor(Some(ValueKind::String), &["eq", "match"], true, true),
            descriptor(Some(ValueKind::String), &["eq", "match"], true, true)
                .with_match_options(MatchOptions::default()),
            descriptor(Some(ValueKind::Int64), &["ore"], true, true),
            descriptor(None, &[], false, false),
        ] {
            written.push(hex(&target));
        }
        assert_eq!(written, PINNED);
    }

    const PINNED: [&str; 170] = [
        "0a020000006571",
        "f105000000080000006f70657261746f720a02000000657108000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a020000006c7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a030000006c746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a02000000677408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a0300000067746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a070000006265747765656e08000000666964656c6974790a0500000065786163740500000061726974790a040000007061697205000000696e6465780a02000000657105000000696e7075740a0400000070616972",
        "f105000000080000006f70657261746f720a070000006d61746368657308000000666964656c6974790a0d00000070726f626162696c69737469630500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a08000000636f6e7461696e7308000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0c000000636f6e7461696e65645f627908000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0500000065715f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a050000006c745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006c74655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0500000067745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006774655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0a0000006265747765656e5f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a09000000706174685f70616972",
        "f105000000080000006f70657261746f720a0800000073656c6563746f7208000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a070000007375627472656508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0a000000706174685f626f756e64",
        "f105000000080000006f70657261746f720a080000006368696c6472656e08000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0b0000006368696c645f636f756e7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0d000000656c656d656e745f6d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0f000000706174685f70726564696361746573",
        "f105000000080000006f70657261746f720a050000006d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a09000000707265646963617465",
        "0a050000006d61746368",
        "f105000000080000006f70657261746f720a02000000657108000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a020000006c7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a030000006c746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a02000000677408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a0300000067746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a070000006265747765656e08000000666964656c6974790a0500000065786163740500000061726974790a040000007061697205000000696e6465780a050000006d6174636805000000696e7075740a0400000070616972",
        "f105000000080000006f70657261746f720a070000006d61746368657308000000666964656c6974790a0d00000070726f626162696c69737469630500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a08000000636f6e7461696e7308000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0c000000636f6e7461696e65645f627908000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0500000065715f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a050000006c745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006c74655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0500000067745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006774655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0a0000006265747765656e5f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f70616972",
        "f105000000080000006f70657261746f720a0800000073656c6563746f7208000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a070000007375627472656508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0a000000706174685f626f756e64",
        "f105000000080000006f70657261746f720a080000006368696c6472656e08000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0b0000006368696c645f636f756e7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0d000000656c656d656e745f6d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0f000000706174685f70726564696361746573",
        "f105000000080000006f70657261746f720a050000006d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000707265646963617465",
        "f101000000050000006d61746368f10400000009000000746f6b656e697a65720a080000007374616e6461726408000000646f776e6361736502010000006b070400000000000000010000006d070002000000000000",
        "f105000000080000006f70657261746f720a02000000657108000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a020000006c7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a030000006c746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a02000000677408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a0300000067746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a070000006265747765656e08000000666964656c6974790a0500000065786163740500000061726974790a040000007061697205000000696e6465780a050000006d6174636805000000696e7075740a0400000070616972",
        "f105000000080000006f70657261746f720a070000006d61746368657308000000666964656c6974790a0d00000070726f626162696c69737469630500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a08000000636f6e7461696e7308000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0c000000636f6e7461696e65645f627908000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0500000065715f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a050000006c745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006c74655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0500000067745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006774655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0a0000006265747765656e5f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f70616972",
        "f105000000080000006f70657261746f720a0800000073656c6563746f7208000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a070000007375627472656508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0a000000706174685f626f756e64",
        "f105000000080000006f70657261746f720a080000006368696c6472656e08000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0b0000006368696c645f636f756e7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0d000000656c656d656e745f6d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0f000000706174685f70726564696361746573",
        "f105000000080000006f70657261746f720a050000006d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000707265646963617465",
        "f101000000050000006d61746368f10400000009000000746f6b656e697a6572f101000000050000006e6772616d07040000000000000008000000646f776e6361736503010000006b070300000000000000010000006d070001000000000000",
        "f105000000080000006f70657261746f720a02000000657108000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a020000006c7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a030000006c746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a02000000677408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a0300000067746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a070000006265747765656e08000000666964656c6974790a0500000065786163740500000061726974790a040000007061697205000000696e6465780a050000006d6174636805000000696e7075740a0400000070616972",
        "f105000000080000006f70657261746f720a070000006d61746368657308000000666964656c6974790a0d00000070726f626162696c69737469630500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a08000000636f6e7461696e7308000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0c000000636f6e7461696e65645f627908000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0500000065715f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a050000006c745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006c74655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0500000067745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006774655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0a0000006265747765656e5f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000706174685f70616972",
        "f105000000080000006f70657261746f720a0800000073656c6563746f7208000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a070000007375627472656508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0a000000706174685f626f756e64",
        "f105000000080000006f70657261746f720a080000006368696c6472656e08000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0b0000006368696c645f636f756e7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0d000000656c656d656e745f6d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0f000000706174685f70726564696361746573",
        "f105000000080000006f70657261746f720a050000006d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a09000000707265646963617465",
        "0a030000006f7265",
        "f105000000080000006f70657261746f720a02000000657108000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a020000006c7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a030000006c746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a02000000677408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a0300000067746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a070000006265747765656e08000000666964656c6974790a0500000065786163740500000061726974790a040000007061697205000000696e6465780a030000006f726505000000696e7075740a0400000070616972",
        "f105000000080000006f70657261746f720a070000006d61746368657308000000666964656c6974790a0d00000070726f626162696c69737469630500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a08000000636f6e7461696e7308000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0c000000636f6e7461696e65645f627908000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0500000065715f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a050000006c745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006c74655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0500000067745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006774655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0a0000006265747765656e5f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a09000000706174685f70616972",
        "f105000000080000006f70657261746f720a0800000073656c6563746f7208000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a070000007375627472656508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0a000000706174685f626f756e64",
        "f105000000080000006f70657261746f720a080000006368696c6472656e08000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0b0000006368696c645f636f756e7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0d000000656c656d656e745f6d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0f000000706174685f70726564696361746573",
        "f105000000080000006f70657261746f720a050000006d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a09000000707265646963617465",
        "0a030000006f7065",
        "f105000000080000006f70657261746f720a02000000657108000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a020000006c7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a030000006c746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a02000000677408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a0300000067746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a070000006265747765656e08000000666964656c6974790a0500000065786163740500000061726974790a040000007061697205000000696e6465780a030000006f706505000000696e7075740a0400000070616972",
        "f105000000080000006f70657261746f720a070000006d61746368657308000000666964656c6974790a0d00000070726f626162696c69737469630500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a08000000636f6e7461696e7308000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0c000000636f6e7461696e65645f627908000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0500000065715f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a050000006c745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006c74655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0500000067745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006774655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0a0000006265747765656e5f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a09000000706174685f70616972",
        "f105000000080000006f70657261746f720a0800000073656c6563746f7208000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a070000007375627472656508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0a000000706174685f626f756e64",
        "f105000000080000006f70657261746f720a080000006368696c6472656e08000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0b0000006368696c645f636f756e7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0d000000656c656d656e745f6d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a0f000000706174685f70726564696361746573",
        "f105000000080000006f70657261746f720a050000006d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f706505000000696e7075740a09000000707265646963617465",
        "0a040000006a736f6e",
        "f105000000080000006f70657261746f720a02000000657108000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a020000006c7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a030000006c746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a02000000677408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a0300000067746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a070000006265747765656e08000000666964656c6974790a0500000065786163740500000061726974790a040000007061697205000000696e6465780a040000006a736f6e05000000696e7075740a0400000070616972",
        "f105000000080000006f70657261746f720a070000006d61746368657308000000666964656c6974790a0d00000070726f626162696c69737469630500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0500000076616c7565",
        "f105000000080000006f70657261746f720a08000000636f6e7461696e7308000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0c000000636f6e7461696e65645f627908000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a040000006a736f6e",
        "f105000000080000006f70657261746f720a0500000065715f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a050000006c745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006c74655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0500000067745f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a060000006774655f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a09000000706174685f6a736f6e",
        "f105000000080000006f70657261746f720a0a0000006265747765656e5f617408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a09000000706174685f70616972",
        "f105000000080000006f70657261746f720a0800000073656c6563746f7208000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a070000007375627472656508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0a000000706174685f626f756e64",
        "f105000000080000006f70657261746f720a080000006368696c6472656e08000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0b0000006368696c645f636f756e7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0400000070617468",
        "f105000000080000006f70657261746f720a0d000000656c656d656e745f6d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a0f000000706174685f70726564696361746573",
        "f105000000080000006f70657261746f720a050000006d6174636808000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a040000006a736f6e05000000696e7075740a09000000707265646963617465",
        "f106000000080000006f70657261746f720a02000000657108000000666964656c6974790a05000000657861637405000000696e6465780a02000000657106000000646f6d61696e0008000000656e636f64696e670a050000006279746573040000007465726d0b03000000010203",
        "f106000000080000006f70657261746f720a070000006265747765656e08000000666964656c6974790a05000000657861637405000000696e6465780a030000006f706506000000646f6d61696e0a1000000065716c5f76342e71756572795f696e7408000000656e636f64696e670a0300000065716c040000007465726df0020000000b01000000040b020000000506",
        "f106000000080000006f70657261746f720a070000006d61746368657308000000666964656c6974790a0d00000070726f626162696c697374696305000000696e6465780a050000006d6174636806000000646f6d61696e0008000000656e636f64696e670a050000006279746573040000007465726d0b00000000",
        "f106000000080000006f70657261746f720a0800000073656c6563746f7208000000666964656c6974790a05000000657861637405000000696e6465780a040000006a736f6e06000000646f6d61696e0a040000007465787408000000656e636f64696e670a0400000074657874040000007465726d0a0c000000633256735a574e306233493d",
        "f106000000080000006f70657261746f720a070000007375627472656508000000666964656c6974790a05000000657861637405000000696e6465780a040000006a736f6e06000000646f6d61696e0a06000000746578745b5d08000000656e636f64696e670a0a000000746578745f6172726179040000007465726df0020000000a0400000064413d3d0a0400000064513d3d",
        "070000000000000000",
        "070b00000000000000",
        "07ffffffffffffffff",
        "00",
        "f000000000",
        "f00100000003",
        "f003000000030203",
        "f10b000000040000006e616d650a04000000536f6d650600000066616d696c790a04000000736f6d65060000007375666669780a0000000009000000706c61696e746578740a06000000737472696e670a00000073716c5f646f6d61696e0a0b0000007075626c69632e736f6d6507000000696e6465786573f0020000000a0200000065710a050000006d617463680500000071756572790a09000000536f6d6551756572791000000071756572795f73716c5f646f6d61696e0a1100000065716c5f76332e71756572795f736f6d650a00000070726f64756369626c650306000000726561736f6e00090000006f70657261746f7273f001000000f105000000080000006f70657261746f720a02000000657108000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0500000076616c7565",
        "f10b000000040000006e616d650a04000000536f6d650600000066616d696c790a04000000736f6d65060000007375666669780a0000000009000000706c61696e746578740a06000000737472696e670a00000073716c5f646f6d61696e0a0b0000007075626c69632e736f6d6507000000696e6465786573f0020000000a0200000065710a050000006d617463680500000071756572790a09000000536f6d6551756572791000000071756572795f73716c5f646f6d61696e0a1100000065716c5f76332e71756572795f736f6d650a00000070726f64756369626c650306000000726561736f6e00090000006f70657261746f7273f002000000f105000000080000006f70657261746f720a02000000657108000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a02000000657105000000696e7075740a0500000076616c7565f105000000080000006f70657261746f720a070000006d61746368657308000000666964656c6974790a0d00000070726f626162696c69737469630500000061726974790a030000006f6e6505000000696e6465780a050000006d6174636805000000696e7075740a0500000076616c7565",
        "f10b000000040000006e616d650a04000000536f6d650600000066616d696c790a04000000736f6d65060000007375666669780a0000000009000000706c61696e746578740a05000000696e7436340a00000073716c5f646f6d61696e0a0b0000007075626c69632e736f6d6507000000696e6465786573f0010000000a030000006f72650500000071756572790a09000000536f6d6551756572791000000071756572795f73716c5f646f6d61696e0a1100000065716c5f76332e71756572795f736f6d650a00000070726f64756369626c650306000000726561736f6e00090000006f70657261746f7273f004000000f105000000080000006f70657261746f720a020000006c7408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0500000076616c7565f105000000080000006f70657261746f720a030000006c746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0500000076616c7565f105000000080000006f70657261746f720a02000000677408000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0500000076616c7565f105000000080000006f70657261746f720a0300000067746508000000666964656c6974790a0500000065786163740500000061726974790a030000006f6e6505000000696e6465780a030000006f726505000000696e7075740a0500000076616c7565",
        "f10b000000040000006e616d650a04000000536f6d650600000066616d696c790a04000000736f6d65060000007375666669780a0000000009000000706c61696e74657874000a00000073716c5f646f6d61696e0a0b0000007075626c69632e736f6d6507000000696e6465786573f000000000050000007175657279001000000071756572795f73716c5f646f6d61696e000a00000070726f64756369626c650206000000726561736f6e0a070000006e6f7420796574090000006f70657261746f7273f000000000",
    ];
}
