//! EQL types as plan field targets: what the host that holds them installs.
//!
//! A data plan field may name an EQL type instead of its outputs
//! (`{"target": "TextEq", "context": [...]}`; see [`record::Plan::from_frame`]). The
//! engine knows no EQL type: `eql-bindings` depends on this crate, so this
//! crate cannot depend on it. A host that has the EQL types resolves the
//! name, as the Go guest's EQL build does. This module is the seam: a
//! [`TargetResolver`] the host installs, which the lowering calls once per
//! target field, and [`NoTargets`], the resolver of a build without EQL
//! types, which refuses every name.
//!
//! The resolver runs the named type's own declaration (its `EncryptTarget` /
//! `DecryptSource`) and hands back the engine's [`Pending`], so a target field
//! settles in the same ZeroKMS request as the rest of the record: the
//! lowering zips it in. Nothing here derives a term or seals a byte; the
//! resolver reaches the engine through the typed call, as any Rust caller
//! does.
//!
//! # Wire format
//!
//! A [`TargetDescriptor`], serialized, is the entry a guest's `se_targets` export
//! lists for each type; the keys are fixed on [`TargetDescriptor`], in the
//! crate that owns the data grammar, and `eql-bindings` is tested to spell
//! its table the same way.
//!
//! [`record::Plan::from_frame`]: super::record::Plan::from_frame()

use std::fmt;

use super::query::target_operators;
use super::{Op, ValueKind};
use recipher_aead::frame::{Frame, OwnedFrame};

use crate::context::DeclaredContext;
use crate::index::json::JsonOptions;
use crate::index::MatchOptions;
use crate::target::IndexSpec;
use crate::{KeysetCipher, Label, Pending, StackCipher};

/// One EQL type a plan may name as a target, as the host describes it.
///
/// # Wire format
///
/// The descriptor, serialized (it is `Serialize`), is the entry a guest's `se_targets` export
/// lists for each type, so a generator can ask the engine it embeds which
/// EQL types it holds. Every key is always present; an absent value is
/// null, never a missing key.
///
/// | key | value |
/// |---|---|
/// | `name` | string: the type's name across languages, `TextEq`; what a plan's `"target"` names |
/// | `family` | string: the catalog family, `text` |
/// | `suffix` | string: the query-capability suffix, `Eq`; empty for a storage-only type |
/// | `plaintext` | string or null: the [`ValueKind`] name the type is produced from — the same names a field's `"type"` key uses — or null while unspecified |
/// | `sql_domain` | string: the stored value's PostgreSQL domain |
/// | `indexes` | list of strings: the indexes the type carries, by `IndexSpec::key()`: `eq`, `match`, `ore`, `ope`, and `json` for a document family's stored type (`JsonSearch`) |
/// | `query` | string or null: the query twin's type name |
/// | `query_sql_domain` | string or null: the query twin's PostgreSQL domain |
/// | `producible` | bool: whether the engine produces the type today |
/// | `reason` | string or null: why not, when it does not |
/// | `operators` | list of objects: the operators the engine answers for the type ([`operators`](Self::operators)), each `{"operator", "fidelity", "arity", "index"}`; empty for a type it does not produce |
///
/// Each `operators` entry has every key:
///
/// | key | value |
/// |---|---|
/// | `operator` | string: the operator's name, `eq` ([`Op::name`]) |
/// | `fidelity` | string: `exact` or `probabilistic` ([`Fidelity::name`](super::Fidelity::name)) |
/// | `arity` | string: `one`, or `pair` for an operator whose input is two values, low then high |
/// | `index` | string: the key of the type's index that answers it, `eq` |
///
/// The first ten keys are the row `eql-bindings` serializes for the type;
/// `operators` is the engine's, computed from the row by the table every
/// plan field is held to ([`Op::answered_by`]), so a generator reads the
/// operators from the engine it embeds rather than from a copy of the rules.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TargetDescriptor {
    /// The type's name across languages: `TextEq`.
    pub name: String,
    /// The catalog family: `text`.
    pub family: String,
    /// The query-capability suffix: `Eq`; empty for a storage-only type.
    pub suffix: String,
    /// The kind the type is produced from, or `None` while unspecified.
    pub plaintext: Option<ValueKind>,
    /// The stored value's PostgreSQL domain.
    pub sql_domain: String,
    /// The indexes the type carries, by `IndexSpec::key()` name.
    pub indexes: Vec<String>,
    /// The query twin's type name, or `None` for a storage-only type.
    pub query: Option<String>,
    /// The query twin's PostgreSQL domain, or `None` likewise.
    pub query_sql_domain: Option<String>,
    /// Whether the engine produces the type today.
    pub producible: bool,
    /// Why it does not, when it does not.
    pub reason: Option<String>,
    /// The options the type's match index is built under, for a type that
    /// carries one and whose builder says which ([`with_match_options`]).
    /// Not on the wire: the engine needs them to answer `matches` through
    /// the type (to cut the query's tokens for [`verify`] as the stored
    /// filter was cut, and to read a query term), and a host does not.
    ///
    /// [`with_match_options`]: Self::with_match_options
    /// [`verify`]: super::verify
    pub match_options: Option<MatchOptions>,
    /// The PostgreSQL domain of the type's ordering operand at a path, for
    /// a type that stores a JSON document
    /// ([`with_leaf_query_sql_domain`](Self::with_leaf_query_sql_domain)):
    /// what an ordering at a path binds as, beside the containment query
    /// [`query_sql_domain`](Self::query_sql_domain) names. Not on the
    /// wire; a generator reads it from the operators' terms.
    pub leaf_query_sql_domain: Option<String>,
    /// The PostgreSQL domain of the type's element-scoped predicate, for a
    /// type that stores a JSON document
    /// ([`with_elements_query_sql_domain`](Self::with_elements_query_sql_domain)):
    /// what `element_match` binds as. Not on the wire, as
    /// [`leaf_query_sql_domain`](Self::leaf_query_sql_domain) is not; a type
    /// that names none does not answer `element_match`.
    pub elements_query_sql_domain: Option<String>,
    /// The PostgreSQL domain of the type's compiled predicate, for a type
    /// that stores a JSON document
    /// ([`with_predicate_query_sql_domain`](Self::with_predicate_query_sql_domain)):
    /// what `match` binds as. Not on the wire; a type that names none does
    /// not answer `match`.
    pub predicate_query_sql_domain: Option<String>,
    /// Whether the query twin carries the term of every index the type
    /// carries, whatever index answers the operator
    /// ([`with_query_carrying_every_term`](Self::with_query_carrying_every_term)):
    /// EQL v4's `query_text_ord_ore` requires its `hm` and its `ob`
    /// together. A query on such a type derives every term, so it is
    /// refused, before any term exists, for what any of those indexes
    /// refuses, rather than for what the answering index refuses alone.
    /// Not on the wire.
    pub query_carries_every_term: bool,
}

/// The descriptor in its wire form: the object a guest's `se_targets`
/// lists, every key present (see [the type's wire format](TargetDescriptor#wire-format)).
impl serde::Serialize for TargetDescriptor {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(serde::Serialize)]
        struct Wire<'a> {
            name: &'a str,
            family: &'a str,
            suffix: &'a str,
            plaintext: Option<&'static str>,
            sql_domain: &'a str,
            indexes: &'a [String],
            query: Option<&'a str>,
            query_sql_domain: Option<&'a str>,
            producible: bool,
            reason: Option<&'a str>,
            operators: Vec<super::OperatorEntry>,
        }
        serde::Serialize::serialize(
            &Wire {
                name: &self.name,
                family: &self.family,
                suffix: &self.suffix,
                plaintext: self.plaintext.map(ValueKind::name),
                sql_domain: &self.sql_domain,
                indexes: &self.indexes,
                query: self.query.as_deref(),
                query_sql_domain: self.query_sql_domain.as_deref(),
                producible: self.producible,
                reason: self.reason.as_deref(),
                operators: self.operator_entries(),
            },
            s,
        )
    }
}

impl TargetDescriptor {
    /// A descriptor with every field given. The one constructor, so a host
    /// cannot leave a wire field out.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        family: impl Into<String>,
        suffix: impl Into<String>,
        plaintext: Option<ValueKind>,
        sql_domain: impl Into<String>,
        indexes: Vec<String>,
        query: Option<String>,
        query_sql_domain: Option<String>,
        producible: bool,
        reason: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            family: family.into(),
            suffix: suffix.into(),
            plaintext,
            sql_domain: sql_domain.into(),
            indexes,
            query,
            query_sql_domain,
            producible,
            reason,
            match_options: None,
            leaf_query_sql_domain: None,
            elements_query_sql_domain: None,
            predicate_query_sql_domain: None,
            query_carries_every_term: false,
        }
    }

    /// The descriptor of a type that stores a JSON document, whose
    /// ordering operand at a path is the domain `domain`.
    #[must_use]
    pub fn with_leaf_query_sql_domain(mut self, domain: impl Into<String>) -> Self {
        self.leaf_query_sql_domain = Some(domain.into());
        self
    }

    /// The descriptor of a type that stores a JSON document, whose
    /// element-scoped predicate is the domain `domain`.
    #[must_use]
    pub fn with_elements_query_sql_domain(mut self, domain: impl Into<String>) -> Self {
        self.elements_query_sql_domain = Some(domain.into());
        self
    }

    /// The descriptor of a type that stores a JSON document, whose compiled
    /// predicate is the domain `domain`.
    #[must_use]
    pub fn with_predicate_query_sql_domain(mut self, domain: impl Into<String>) -> Self {
        self.predicate_query_sql_domain = Some(domain.into());
        self
    }

    /// The descriptor of a type whose match index is built under `options`:
    /// such a type answers `matches` through its query twin
    /// ([`operators`](Self::operators)). A type with a match index and no
    /// options given answers no probabilistic operator, since `verify`
    /// could not cut the query's tokens as the stored filter was cut.
    #[must_use]
    pub fn with_match_options(mut self, options: MatchOptions) -> Self {
        self.match_options = Some(options);
        self
    }

    /// The descriptor of a type whose query twin carries the term of every
    /// index the type carries, whatever index answers the operator. A
    /// query on it is refused for what any of the type's indexes refuses
    /// for the value ([`check_query`](super::check_query),
    /// [`query_term`](super::query_term())). Without it, a twin is taken to
    /// carry the answering index's term alone, as EQL v4's
    /// `query_text_search` does.
    #[must_use]
    pub fn with_query_carrying_every_term(mut self) -> Self {
        self.query_carries_every_term = true;
        self
    }

    /// The entries of [`operators`](Self::operators), each with the index
    /// that answers it, as the wire form lists them.
    fn operator_entries(&self) -> Vec<super::OperatorEntry> {
        target_operators(self)
            .iter()
            .map(|(op, index)| super::OperatorEntry::new(*op, index))
            .collect()
    }

    /// The operators the engine answers for a field that names this type,
    /// in [`Op::ALL`]'s order: none for a type it does not produce or
    /// that has no query twin, and otherwise each operator of one value
    /// that one of the type's indexes answers for its plaintext kind
    /// ([`Op::answered_by`]): the exact ones, `matches` when the
    /// type's match options are known ([`with_match_options`](Self::with_match_options)),
    /// and a JSON operator when the type names the SQL type its operand
    /// binds as (`match` with
    /// [`with_predicate_query_sql_domain`](Self::with_predicate_query_sql_domain)).
    /// The query for each is the type's query twin. `between` is not
    /// answered through a type yet: see [`query_term`](super::query_term)'s
    /// module.
    pub fn operators(&self) -> Vec<Op> {
        target_operators(self)
            .into_iter()
            .map(|(op, _)| op)
            .collect()
    }
}

/// The options a plan field gives the EQL type it names: the options of
/// the index the type carries. A target that stores a JSON document
/// (`JsonSearch`) carries the JSON index and takes its options, the
/// sealed root and the ordered paths; no other target takes any today.
///
/// The plan resolves them once, when it is built ([`Plan::new_with`]):
/// a JSON target given none runs under the index's defaults, so the
/// field's writes, queries and reads run under one definition.
///
/// [`Plan::new_with`]: super::record::Plan::new_with
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetOptions {
    /// The JSON index's options.
    Json(JsonOptions),
}

impl TargetOptions {
    /// The JSON index's options, if these are they.
    pub fn json(&self) -> Option<&JsonOptions> {
        match self {
            TargetOptions::Json(options) => Some(options),
        }
    }
}

/// Why a target field could not be resolved or run.
///
/// Every variant but [`Other`](Self::Other) is a statement about the plan,
/// the value or the stored bytes, decided before any key is minted or
/// retrieved; a binding maps them to its malformed-input status. `Other` is
/// the resolver's own failure.
///
/// A resolver writes the `reason` strings, so they are under the rule on
/// [`ErrorPayload`](crate::ErrorPayload) like everything else here: a
/// resolver says what it refused, never a byte of the value or the stored
/// ciphertext it refused.
///
/// `Debug` is written by hand so that it leaves out
/// [`Column`](Self::Column)'s label, which is an encryption context.
#[derive(thiserror::Error, miette::Diagnostic)]
#[non_exhaustive]
pub enum TargetError {
    /// This build holds no EQL types: the plan names one, and only a build
    /// linked with them can run it.
    #[error("this build holds no EQL types; a plan cannot name {name} as a target")]
    #[diagnostic(code(stack_encrypt::target_none))]
    NoTargets {
        /// The name the plan gave.
        name: String,
    },
    /// No EQL type has this name.
    #[error("no such EQL type: {name}")]
    #[diagnostic(code(stack_encrypt::target_unknown))]
    Unknown {
        /// The name the plan gave.
        name: String,
    },
    /// The type exists and the engine cannot produce it yet.
    #[error("the engine cannot produce {name} yet: {reason}")]
    #[diagnostic(code(stack_encrypt::target_unproducible))]
    Unproducible {
        /// The type's name.
        name: String,
        /// The descriptor's reason.
        reason: String,
    },
    /// The type is produced and answers no query: a storage-only EQL type
    /// has no query twin, so a query on a field that names it derives
    /// nothing.
    #[error("{name} answers no query: it is a storage-only type")]
    #[diagnostic(code(stack_encrypt::target_no_query))]
    NoQuery {
        /// The type's name.
        name: String,
    },
    /// The plan takes its context from a field of each record (the
    /// plan-level `"context_field"`), so a field's label is its identity
    /// alone and the table is whatever each record names; an EQL value
    /// stores a table and a column fixed by the declaration. A plan with a
    /// target field has a context of its own.
    #[error(
        "{name}: an EQL value is stored under a table and a column, so a plan that takes \
         its context from its field {context_field} has no table for it"
    )]
    #[diagnostic(code(stack_encrypt::target_context_field))]
    ContextField {
        /// The target field's name.
        name: String,
        /// The field the plan takes its context from.
        context_field: String,
    },
    /// The field's declared `"type"` is not the kind the EQL type is
    /// produced from.
    #[error(
        "{name}: {target} is produced from a {} plaintext, and the field declares {declared}",
        expected.map_or("unspecified", ValueKind::name)
    )]
    #[diagnostic(
        code(stack_encrypt::target_kind),
        help("Declare the field's \"type\" as the kind the EQL type is produced from, or leave it out to take that kind.")
    )]
    Kind {
        /// The field's name.
        name: String,
        /// The EQL type.
        target: String,
        /// The kind the type takes.
        expected: Option<ValueKind>,
        /// The kind the field declared.
        declared: ValueKind,
    },
    /// The field's label is not a column the EQL type can be stored under.
    ///
    /// The message, the payload and `Debug` name the field and leave out
    /// the label: a label is an encryption context, and an error never
    /// shows a context's value. A resolver called directly leaves `name`
    /// empty, so the message then says "a target field" instead.
    #[error("{}", column_message(name, reason))]
    #[diagnostic(code(stack_encrypt::target_column))]
    Column {
        /// The target field's name.
        name: String,
        /// The label. Never shown: not in the message, the payload or
        /// `Debug`. Kept so that code which builds or matches this variant
        /// still compiles.
        label: String,
        /// What the resolver said.
        reason: String,
    },
    /// The value is not of the type's plaintext kind.
    #[error(
        "{name}: {target} is produced from a {} plaintext, not {}",
        expected.map_or("unspecified", ValueKind::name),
        found.map_or("a value with no kind", ValueKind::name)
    )]
    #[diagnostic(code(stack_encrypt::target_plaintext))]
    Plaintext {
        /// The field's name.
        name: String,
        /// The EQL type.
        target: String,
        /// The kind the type takes.
        expected: Option<ValueKind>,
        /// The kind it was given, or `None` for a null, undefined or
        /// passthrough value.
        found: Option<ValueKind>,
    },
    /// The value is not a JSON document by the engine's rules
    /// ([`crate::index::json::parse_text`]): not text or bytes, not JSON, an
    /// object that names a member twice, or an integer literal outside the
    /// 64-bit range. Decided before any key is touched.
    #[error("{name}: {target} stores a JSON document, and the value is not one: {reason}")]
    #[diagnostic(code(stack_encrypt::target_json))]
    Json {
        /// The field's name.
        name: String,
        /// The EQL type.
        target: String,
        /// What was wrong, by its code ([`super::JsonValueError::code`]):
        /// `json_not_text`, `json_syntax`, `json_duplicate_key` or
        /// `json_integer_range`. Never a byte of the value.
        reason: &'static str,
    },
    /// The stored bytes are not a value of the type.
    #[error("{name}: the stored value is not a {target}: {reason}")]
    #[diagnostic(code(stack_encrypt::target_stored))]
    Stored {
        /// The field's name.
        name: String,
        /// The EQL type.
        target: String,
        /// What the parser refused, by kind and position. Never the
        /// parser's own message: serde_json's quotes the input it refused,
        /// and the input is the stored value, ciphertext and index terms.
        /// [`describe_json_error`](crate::diagnostic::describe_json_error)
        /// writes one.
        reason: String,
    },
    /// The resolver's own failure: a value that did not serialize, an
    /// invariant of the host's that did not hold. Its message is the
    /// resolver's, shown as given, so a resolver writes it under the rule on
    /// [`ErrorPayload`](crate::ErrorPayload).
    #[error(transparent)]
    #[diagnostic(code(stack_encrypt::target_other))]
    Other(Box<dyn std::error::Error + Send + Sync + 'static>),
}

/// [`TargetError::Column`]'s message. The engine fills in the field's name.
/// A resolver called directly, such as `eql-bindings`' `EqlTargets`, leaves it
/// empty, so the message then names no field rather than starting with `: `.
fn column_message(name: &str, reason: &str) -> String {
    if name.is_empty() {
        format!("a target field's label is not an EQL column: {reason}")
    } else {
        format!("{name}: the field's label is not an EQL column: {reason}")
    }
}

/// The derived form, except that [`TargetError::Column`]'s label is shown as
/// `<redacted>`. A `Debug` of an error reaches logs through `unwrap` and
/// `{:?}`, so it keeps the rule the message keeps.
impl std::fmt::Debug for TargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoTargets { name } => f.debug_struct("NoTargets").field("name", name).finish(),
            Self::Unknown { name } => f.debug_struct("Unknown").field("name", name).finish(),
            Self::Unproducible { name, reason } => f
                .debug_struct("Unproducible")
                .field("name", name)
                .field("reason", reason)
                .finish(),
            Self::NoQuery { name } => f.debug_struct("NoQuery").field("name", name).finish(),
            Self::ContextField {
                name,
                context_field,
            } => f
                .debug_struct("ContextField")
                .field("name", name)
                .field("context_field", context_field)
                .finish(),
            Self::Kind {
                name,
                target,
                expected,
                declared,
            } => f
                .debug_struct("Kind")
                .field("name", name)
                .field("target", target)
                .field("expected", expected)
                .field("declared", declared)
                .finish(),
            Self::Column { name, reason, .. } => f
                .debug_struct("Column")
                .field("name", name)
                .field("label", &format_args!("<redacted>"))
                .field("reason", reason)
                .finish(),
            Self::Plaintext {
                name,
                target,
                expected,
                found,
            } => f
                .debug_struct("Plaintext")
                .field("name", name)
                .field("target", target)
                .field("expected", expected)
                .field("found", found)
                .finish(),
            Self::Json {
                name,
                target,
                reason,
            } => f
                .debug_struct("Json")
                .field("name", name)
                .field("target", target)
                .field("reason", reason)
                .finish(),
            Self::Stored {
                name,
                target,
                reason,
            } => f
                .debug_struct("Stored")
                .field("name", name)
                .field("target", target)
                .field("reason", reason)
                .finish(),
            Self::Other(error) => f.debug_tuple("Other").field(error).finish(),
        }
    }
}

impl crate::ErrorPayload for TargetError {
    fn payload(&self) -> serde_json::Map<String, serde_json::Value> {
        use crate::diagnostic::payload;
        let kind = |kind: &Option<ValueKind>| -> serde_json::Value {
            kind.map_or(serde_json::Value::Null, |kind| kind.name().into())
        };
        let mut fields = match self {
            Self::NoTargets { .. }
            | Self::Unknown { .. }
            | Self::NoQuery { .. }
            | Self::Other(_) => serde_json::Map::new(),
            Self::Unproducible { reason, .. } => payload([("reason", reason.as_str().into())]),
            Self::ContextField { context_field, .. } => {
                payload([("context_field", context_field.as_str().into())])
            }
            Self::Kind {
                target,
                expected,
                declared,
                ..
            } => payload([
                ("target", target.as_str().into()),
                ("expected", kind(expected)),
                ("declared", declared.name().into()),
            ]),
            // The label is a context: never in the payload.
            Self::Column { reason, .. } => payload([("reason", reason.as_str().into())]),
            Self::Plaintext {
                target,
                expected,
                found,
                ..
            } => payload([
                ("target", target.as_str().into()),
                ("expected", kind(expected)),
                ("found", kind(found)),
            ]),
            Self::Stored { target, reason, .. } => payload([
                ("target", target.as_str().into()),
                ("reason", reason.as_str().into()),
            ]),
            Self::Json { target, reason, .. } => payload([
                ("target", target.as_str().into()),
                ("reason", (*reason).into()),
            ]),
        };
        // `name` is the target type for the first four, and the field for
        // the rest (the lowering fills it in): keep the two apart.
        match self {
            Self::NoTargets { name }
            | Self::Unknown { name }
            | Self::NoQuery { name }
            | Self::Unproducible { name, .. } => {
                let _ = fields.insert("target".to_owned(), name.as_str().into());
            }
            Self::ContextField { name, .. }
            | Self::Kind { name, .. }
            | Self::Column { name, .. }
            | Self::Plaintext { name, .. }
            | Self::Json { name, .. }
            | Self::Stored { name, .. } => {
                if !name.is_empty() {
                    let _ = fields.insert("field".to_owned(), name.as_str().into());
                }
            }
            Self::Other(_) => {}
        }
        fields
    }
}

/// The EQL types a build holds, and how to run one.
///
/// A host installs one implementation: the guest build linked with the EQL
/// types implements it over `eql-bindings`' by-name dispatch; the build
/// without them installs [`NoTargets`]. The lowering of a
/// [`Planned`](super::Planned) record, which
/// [`record::encrypt_with`](super::record::encrypt_with) and its siblings
/// build, calls it once per target field, with the field's label and
/// value, and zips the returned [`Pending`] into the record's.
///
/// The three operations take the field's **label**, and the **parts** that
/// come after it.
///
/// - The label is the plan's context and the field's identity,
///   `users/email`. It is the column an EQL value stores.
/// - The parts are the scopes and the bindings of the plan and of the call,
///   such as a tenant or a row ID. An EQL value does not store them. A
///   resolver runs the type under the label, then the parts
///   (`parts.clone().under(label)`), as a field with outputs runs. So the
///   terms derive under the label and the scopes, the value is sealed under
///   the bindings too, and whoever reads the value supplies the parts
///   again.
pub trait TargetResolver {
    /// Every EQL type this build knows of, producible or not, in a fixed
    /// order: what `se_targets` lists.
    fn targets(&self) -> Vec<TargetDescriptor>;

    /// The descriptor of a type a plan may run: a name in
    /// [`targets`](Self::targets) whose `producible` is true.
    ///
    /// # Errors
    ///
    /// [`TargetError::NoTargets`] when this build holds none,
    /// [`TargetError::Unknown`] for a name no type has, and
    /// [`TargetError::Unproducible`] with the descriptor's reason.
    fn resolve(&self, name: &str) -> Result<TargetDescriptor, TargetError> {
        let targets = self.targets();
        if targets.is_empty() {
            return Err(TargetError::NoTargets {
                name: name.to_owned(),
            });
        }
        let descriptor = targets
            .into_iter()
            .find(|target| target.name == name)
            .ok_or_else(|| TargetError::Unknown {
                name: name.to_owned(),
            })?;
        if !descriptor.producible {
            return Err(TargetError::Unproducible {
                name: descriptor.name,
                reason: descriptor
                    .reason
                    .unwrap_or_else(|| "no reason recorded".to_owned()),
            });
        }
        Ok(descriptor)
    }

    /// Run the named type's own encryption plan over one value under
    /// `label`, then `parts`, resolving to the EQL value's JSON bytes. The
    /// value stores `label`'s column, and not the parts. `options` are the
    /// ones the plan resolved for the field ([`TargetOptions`]): the JSON
    /// index's for a type that carries it, `None` for every other type.
    ///
    /// # Errors
    ///
    /// The refusals of [`resolve`](Self::resolve), [`TargetError::Column`]
    /// for a label that is not a column, and [`TargetError::Plaintext`] for a
    /// value of another kind — all before any key is minted. The encryption
    /// itself fails through the pending.
    fn encrypt<'a, K: 'static>(
        &self,
        name: &str,
        options: Option<&TargetOptions>,
        keyset: &'a KeysetCipher<'_, K>,
        label: &Label,
        parts: &DeclaredContext,
        plaintext: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError>;

    /// Open a stored value of the named type back to its plaintext, checking
    /// it was stored under `label`'s column. The value opens under `label`,
    /// then `parts`. Opens through the client; the lowering confines the
    /// pending to a keyset when the caller ran it through one.
    ///
    /// # Errors
    ///
    /// As [`encrypt`](Self::encrypt), with [`TargetError::Stored`] for bytes
    /// that are not the type. A stored identifier that differs from `label`,
    /// and a failed authentication, fail through the pending.
    fn decrypt<'a, K: 'static>(
        &self,
        name: &str,
        cipher: &'a StackCipher<K>,
        label: &Label,
        parts: &DeclaredContext,
        stored: &[u8],
    ) -> Result<Pending<'a, OwnedFrame, K>, TargetError>;

    /// Run the named type's query twin over one value: the operand that
    /// matches stored values under `label`'s column and `scopes`, as JSON
    /// bytes. `scopes` holds no binding: a binding is in no query context.
    ///
    /// `index` is the type's index that answers the query's operator, one of
    /// the descriptor's [`indexes`](TargetDescriptor::indexes):
    /// [`query_term`](super::query_term()) passes the one
    /// [`Op::answered_by`] picks. A twin that carries every term of the
    /// type may ignore it. A twin whose terms are optional (EQL v4's
    /// `TextSearchQuery`) carries that index's term alone, so a query whose
    /// operator needs one term is not refused for want of another: a match
    /// term, which text shorter than one token cannot make, is derived only
    /// for `matches`.
    ///
    /// # Errors
    ///
    /// As [`encrypt`](Self::encrypt).
    fn query<'a, K: 'static>(
        &self,
        name: &str,
        index: &IndexSpec,
        keyset: &'a KeysetCipher<'_, K>,
        label: &Label,
        scopes: &DeclaredContext,
        plaintext: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError>;
}

/// The resolver of a build that holds no EQL types: every name is refused
/// with [`TargetError::NoTargets`], so a plan naming a target fails when it
/// is built ([`record::Plan::from_frame`](super::record::Plan::from_frame())), before any value is
/// read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoTargets;

impl NoTargets {
    fn refuse<T>(name: &str) -> Result<T, TargetError> {
        Err(TargetError::NoTargets {
            name: name.to_owned(),
        })
    }
}

impl TargetResolver for NoTargets {
    fn targets(&self) -> Vec<TargetDescriptor> {
        Vec::new()
    }

    fn encrypt<'a, K: 'static>(
        &self,
        name: &str,
        _: Option<&TargetOptions>,
        _: &'a KeysetCipher<'_, K>,
        _: &Label,
        _: &DeclaredContext,
        _: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
        Self::refuse(name)
    }

    fn decrypt<'a, K: 'static>(
        &self,
        name: &str,
        _: &'a StackCipher<K>,
        _: &Label,
        _: &DeclaredContext,
        _: &[u8],
    ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
        Self::refuse(name)
    }

    fn query<'a, K: 'static>(
        &self,
        name: &str,
        _: &IndexSpec,
        _: &'a KeysetCipher<'_, K>,
        _: &Label,
        _: &DeclaredContext,
        _: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
        Self::refuse(name)
    }
}

impl fmt::Display for TargetDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dynamic::test_frame::Tree;

    #[test]
    fn json_options_are_read_back_as_given() {
        let mut options = JsonOptions::new();
        options.sealed_root = false;
        let _ = options.ordered.insert("$.age".parse().unwrap());
        let target = TargetOptions::Json(options.clone());
        assert_eq!(target.json(), Some(&options));
        assert_ne!(target.json(), Some(&JsonOptions::default()));
    }

    fn text_eq() -> TargetDescriptor {
        TargetDescriptor::new(
            "TextEq",
            "text",
            "Eq",
            Some(ValueKind::String),
            "public.eql_v4_text_eq",
            vec!["eq".to_string()],
            Some("TextEqQuery".to_string()),
            Some("eql_v4.query_text_eq".to_string()),
            true,
            None,
        )
    }

    fn text_ord_ore() -> TargetDescriptor {
        TargetDescriptor::new(
            "TextOrdOre",
            "text",
            "OrdOre",
            Some(ValueKind::String),
            "public.eql_v4_text_ord_ore",
            vec!["eq".to_string(), "ore".to_string()],
            Some("TextOrdOreQuery".to_string()),
            Some("eql_v4.query_text_ord_ore".to_string()),
            false,
            Some("block ORE is not CLLW ORE".to_string()),
        )
    }

    /// A resolver over a fixed list, to test the default `resolve`.
    struct Fixed(Vec<TargetDescriptor>);

    impl TargetResolver for Fixed {
        fn targets(&self) -> Vec<TargetDescriptor> {
            self.0.clone()
        }
        fn encrypt<'a, K: 'static>(
            &self,
            _: &str,
            _: Option<&TargetOptions>,
            _: &'a KeysetCipher<'_, K>,
            _: &Label,
            _: &DeclaredContext,
            _: Frame<'_>,
        ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
            unreachable!("not run here")
        }
        fn decrypt<'a, K: 'static>(
            &self,
            _: &str,
            _: &'a StackCipher<K>,
            _: &Label,
            _: &DeclaredContext,
            _: &[u8],
        ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
            unreachable!("not run here")
        }
        fn query<'a, K: 'static>(
            &self,
            _: &str,
            _: &IndexSpec,
            _: &'a KeysetCipher<'_, K>,
            _: &Label,
            _: &DeclaredContext,
            _: Frame<'_>,
        ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
            unreachable!("not run here")
        }
    }

    #[test]
    fn the_wire_form_has_every_key_in_order_with_null_for_absent() {
        let Tree::Object(entries) = crate::dynamic::test_frame::value_of(&text_eq()) else {
            panic!("an object");
        };
        let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            [
                "name",
                "family",
                "suffix",
                "plaintext",
                "sql_domain",
                "indexes",
                "query",
                "query_sql_domain",
                "producible",
                "reason",
                "operators"
            ],
            "the se_targets entry's keys, in order"
        );
        assert!(matches!(&entries[3].1, Tree::String(s) if s.as_bytes() == b"string"));
        assert!(matches!(&entries[8].1, Tree::Bool(true)));
        assert!(
            matches!(&entries[9].1, Tree::Null),
            "no reason is null, not absent"
        );
        let mut unspecified = text_eq();
        unspecified.plaintext = None;
        unspecified.query = None;
        let Tree::Object(entries) = crate::dynamic::test_frame::value_of(&unspecified) else {
            panic!("an object");
        };
        assert!(matches!(&entries[3].1, Tree::Null));
        assert!(matches!(&entries[6].1, Tree::Null));
        assert_eq!(
            entries.len(),
            11,
            "an absent value is null, never a missing key"
        );
    }

    #[test]
    fn resolve_refuses_by_the_table_before_any_name_is_matched() {
        let empty = Fixed(vec![]);
        assert!(
            matches!(empty.resolve("TextEq"), Err(TargetError::NoTargets { name }) if name == "TextEq"),
            "an empty table is a build without EQL types"
        );
        let fixed = Fixed(vec![text_eq(), text_ord_ore()]);
        assert_eq!(fixed.resolve("TextEq").unwrap().name, "TextEq");
        assert!(
            matches!(fixed.resolve("Nope"), Err(TargetError::Unknown { name }) if name == "Nope")
        );
        assert!(matches!(
            fixed.resolve("TextOrdOre"),
            Err(TargetError::Unproducible { name, reason }) if name == "TextOrdOre" && reason.contains("CLLW")
        ));
        assert!(
            matches!(fixed.resolve("texteq"), Err(TargetError::Unknown { .. })),
            "names match exactly"
        );
    }

    /// A descriptor displays as its name alone, producible or not: what a
    /// log line or an error names a type by, with no status attached.
    #[test]
    fn a_descriptor_displays_as_its_name() {
        assert_eq!(text_eq().to_string(), "TextEq");
        assert_eq!(format!("{}", text_ord_ore()), "TextOrdOre");
        assert_eq!(
            format!("targets: {}, {}", text_eq(), text_ord_ore()),
            "targets: TextEq, TextOrdOre"
        );
    }

    #[test]
    fn no_targets_refuses_every_name_with_the_build_reason() {
        let error = NoTargets.resolve("TextEq").unwrap_err();
        assert_eq!(
            error.to_string(),
            "this build holds no EQL types; a plan cannot name TextEq as a target"
        );
        assert!(NoTargets.targets().is_empty());
    }

    #[test]
    fn error_messages_name_the_field_and_the_type() {
        let error = TargetError::Kind {
            name: "email".into(),
            target: "TextEq".into(),
            expected: Some(ValueKind::String),
            declared: ValueKind::UInt64,
        };
        assert_eq!(
            error.to_string(),
            "email: TextEq is produced from a string plaintext, and the field declares uint64"
        );
        let error = TargetError::Plaintext {
            name: "email".into(),
            target: "TextEq".into(),
            expected: Some(ValueKind::String),
            found: None,
        };
        assert_eq!(
            error.to_string(),
            "email: TextEq is produced from a string plaintext, not a value with no kind"
        );
    }

    /// A label is an encryption context, and an error never shows a
    /// context's value (#1981): not in the message, not in the payload, not
    /// in `Debug`. The field's name is a schema name, and stays.
    #[test]
    fn a_column_refusal_names_the_field_and_never_the_label() {
        use crate::ErrorPayload;
        let error = TargetError::Column {
            name: "email".into(),
            label: "tenant-acme/users/email".into(),
            reason: "an EQL column is a two-segment label: table and column".into(),
        };
        let shown = [
            error.to_string(),
            serde_json::Value::Object(error.payload()).to_string(),
            format!("{error:?}"),
            format!("{error:#?}"),
        ];
        for text in &shown {
            assert!(!text.contains("tenant-acme"), "the label leaked: {text}");
            assert!(text.contains("email"), "the field is not named: {text}");
        }
        assert_eq!(
            error.to_string(),
            "email: the field's label is not an EQL column: an EQL column is a two-segment \
             label: table and column"
        );
        assert_eq!(
            serde_json::Value::Object(error.payload()),
            serde_json::json!({
                "field": "email",
                "reason": "an EQL column is a two-segment label: table and column",
            })
        );
        assert_eq!(
            format!("{error:?}"),
            "Column { name: \"email\", label: <redacted>, reason: \"an EQL column is a \
             two-segment label: table and column\" }"
        );
    }

    /// A resolver called directly leaves the field's name empty. The
    /// message then names no field, and still leaves out the label.
    #[test]
    fn a_column_refusal_with_no_field_name_says_a_target_field() {
        use crate::ErrorPayload;
        let error = TargetError::Column {
            name: String::new(),
            label: "tenant-acme/users/email".into(),
            reason: "an EQL column is a two-segment label, table and column".into(),
        };
        assert_eq!(
            error.to_string(),
            "a target field's label is not an EQL column: an EQL column is a two-segment \
             label, table and column"
        );
        assert_eq!(
            serde_json::Value::Object(error.payload()),
            serde_json::json!({
                "reason": "an EQL column is a two-segment label, table and column",
            })
        );
    }

    /// The hand-written `Debug` keeps the derived form for every variant
    /// that carries no context. Each variant is pinned, so a dropped or
    /// renamed field fails here.
    #[test]
    fn debug_keeps_the_derived_form_for_the_other_variants() {
        let cases: Vec<(TargetError, &str)> = vec![
            (
                TargetError::NoTargets {
                    name: "TextEq".into(),
                },
                "NoTargets { name: \"TextEq\" }",
            ),
            (
                TargetError::Unknown {
                    name: "Nope".into(),
                },
                "Unknown { name: \"Nope\" }",
            ),
            (
                TargetError::Unproducible {
                    name: "TextEq".into(),
                    reason: "not yet".into(),
                },
                "Unproducible { name: \"TextEq\", reason: \"not yet\" }",
            ),
            (
                TargetError::NoQuery {
                    name: "Text".into(),
                },
                "NoQuery { name: \"Text\" }",
            ),
            (
                TargetError::ContextField {
                    name: "email".into(),
                    context_field: "tenant".into(),
                },
                "ContextField { name: \"email\", context_field: \"tenant\" }",
            ),
            (
                TargetError::Kind {
                    name: "email".into(),
                    target: "TextEq".into(),
                    expected: Some(ValueKind::String),
                    declared: ValueKind::UInt64,
                },
                "Kind { name: \"email\", target: \"TextEq\", expected: Some(String), declared: \
                 UInt64 }",
            ),
            (
                TargetError::Plaintext {
                    name: "email".into(),
                    target: "TextEq".into(),
                    expected: Some(ValueKind::String),
                    found: None,
                },
                "Plaintext { name: \"email\", target: \"TextEq\", expected: Some(String), \
                 found: None }",
            ),
            (
                TargetError::Json {
                    name: "doc".into(),
                    target: "JsonSearch".into(),
                    reason: "json_syntax",
                },
                "Json { name: \"doc\", target: \"JsonSearch\", reason: \"json_syntax\" }",
            ),
            (
                TargetError::Stored {
                    name: "email".into(),
                    target: "TextEq".into(),
                    reason: "expected an object at line 1 column 1".into(),
                },
                "Stored { name: \"email\", target: \"TextEq\", reason: \"expected an object \
                 at line 1 column 1\" }",
            ),
            (
                TargetError::Other("resolver failed".into()),
                "Other(\"resolver failed\")",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(format!("{error:?}"), expected);
        }
    }
}
