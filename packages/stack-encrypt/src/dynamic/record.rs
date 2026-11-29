//! Records from data: a plan spelled as a value, lowered to the
//! combinators.
//!
//! A binding has no types to name, so it declares a record as data: per
//! field, a context, what to produce and, optionally, what type the values
//! are. This module reads that declaration ([`plan`]) and *lowers* it to
//! the combinators the derive's generated code is made of
//! (`super::planned::compose`): `ciphertext`, `indexed`, the indexes'
//! `operations` or `passthrough` per field, each under the field's label.
//! Encrypting runs that description through
//! [`KeysetCipher::run`](crate::KeysetCipher::run); decrypting runs its
//! opening (`super::planned::opening`). There is no second executor here:
//! every field's context, every key request and the one batch they settle
//! in are the engine's, so a record written from Go and one written from
//! Rust under the same declaration are the same bytes because they ran the
//! same code.
//!
//! What stays dynamic is one step: a field whose type is known only when its
//! value arrives dispatches to the typed term operation then, through
//! [`IndexSpec`]'s [`Index`](crate::target::Index) impl (`scalar_term` in the `term` module is the
//! one table).
//!
//! # What a field's `"context"` must be
//!
//! A plan has **one** context, and every field is sealed under
//! `<context>/<identity>`; a declaration gives each field its whole label,
//! as a database column is named: `["users", "age"]`. The lowering reads the
//! label's last segment as the field's identity and the rest as the plan's
//! context, so every field of one plan must share that prefix, and a label
//! has at least two segments. A field's label may be extended by the
//! caller's parts, nested to the left as a binding extends one part at a
//! time (`[["users", "age"], 7]`, then `[[["users", "age"], 7], "eu"]`), and
//! every field must carry the same extension: it extends the context of
//! each field. A context that is not a label (one text part `"users/age"`,
//! an integer, bytes) is refused as a plan a fields plan cannot express.
//!
//! # A plan whose context is a field of the record
//!
//! A plan can take its context from a field of each record: a plan-level
//! key, `"context_field": "<field name>"`, beside
//! the field specs. The named field's value in each record is then the
//! context every other field is sealed under — a tenant label such as
//! `"tenants/acme"`, which must parse as a plain [`Label`] — and the field
//! itself is carried as a passthrough of type `"string"`, so the stored
//! record names its own context. With a context field the plan has no
//! context of its own, so each field's `"context"` is its identity alone, a
//! one-segment label (`["email"]`), extended by the caller's parts exactly
//! as above (`[["email"], 7]`). The context field's own spec names its
//! identity the same way, asks for `"passthrough"` and nothing else, and
//! declares `"string"` or no type (it is a string either way). Opening a
//! record reads the stored context field and opens every field under it;
//! [`decrypt`] takes the context the caller expects, when it has one, and
//! refuses a record whose stored context differs with
//! [`Error::ContextMismatch`](crate::Error::ContextMismatch) before any
//! key is requested. A stored context changed in storage opens nothing
//! either way: every field was sealed under the original. The keys
//! `"context_field"` and `"bind"` (the caller's bindings, below) are
//! reserved at the top level of a plan, so no field may be called either.
//! Without the key, a plan follows the two-segment and shared-prefix rules.
//!
//! # A field that names an EQL type
//!
//! Instead of outputs, a field may name an EQL type as its **target**:
//! `{"context": [...], "target": "TextEq"}`. The two forms are exclusive —
//! a field with both is refused — and the lowering runs the named type's
//! own plan through the [`TargetResolver`] the host installed
//! ([`plan_with`], [`encrypt_with`], [`decrypt_with`], [`query`]), zipping
//! its [`Pending`] into the record's so the whole record is still one
//! ZeroKMS request. The bare entry points ([`plan`], [`encrypt`],
//! [`decrypt`]) run with [`NoTargets`], the resolver of a build without EQL
//! types, which refuses every target name when the plan is built: a plan
//! that parses there has no target field.
//!
//! A target field's label must be a column, `<table>/<column>`, because
//! that is what an EQL value stores in its `i`: [`Plan::new_with`] refuses
//! a target field whose label has any other number of segments
//! ([`TargetError::Column`]) — [`FieldPlan::with_target`] itself takes any
//! label, as every field constructor does; the segment rules are the
//! plan's. A plan with a context field is refused too: its labels are
//! identities alone, under whatever table each record names
//! ([`TargetError::ContextField`]).
//!
//! The scopes and the bindings of the plan and of the call come after the
//! label, as they do for a field with outputs: a tenant part on every
//! label, a row ID. The resolver runs the type under the label, then
//! those parts. The EQL value stores the column alone, so whoever reads
//! the value supplies the parts again.
//! The field's `"type"`, when declared, must be the kind the EQL type is
//! produced from ([`TargetError::Kind`]); undeclared, it is that kind, so
//! every value is checked against it as any typed field's is.
//!
//! # What a field's `"type"` decides, and what it does not
//!
//! Every field lowered from data is an [`OwnedFrame`]: its plaintext type is
//! the runtime value itself, held as its transport frame and walked in place
//! into the encrypting sink, and it seals in vitaminc's self-describing
//! tagged leaf encoding (`[tag] ++ payload`) whatever its declared
//! `"type"`. The
//! type decides which indexes the field admits ([`admits`](super::admits)), which values it
//! seals and which it opens to (checked by kind, both ways), and nothing
//! about the bytes: declaring a type on a field written without one changes
//! no leaf. A field with any index declares its type, and a plan whose
//! indexed field has none is refused when it is built
//! ([`Error::UntypedIndex`], naming the field): the term then derives
//! from the one declared kind, every value checked against it, never from
//! whatever tag each value arrived with (`34` sent once as a float and once
//! as an integer would otherwise store two terms under one field). A field
//! that only seals, or only carries its value through, may leave the type
//! out. A field's terms derive at the value's one scalar — of the declared
//! kind, once checked — by the typed path's derivation, so they are the
//! bytes a Rust `u32` or `String` field derives under the same label.
//!
//! The ciphertext is where a data plan and typed Rust code meet too. Every
//! leaf is tagged with its type, a typed Rust value's as much as
//! an [`OwnedFrame`]'s, so a Rust `u32` field and a `uint32` data field seal
//! the same leaf under the same context, and each opens the other's. A reader
//! of another type refuses a leaf rather than reading it as changed
//! plaintext: the tag is authenticated. The lowering never chooses an
//! encoding from the type; it has none to choose.
//!
//! # The stored record is wire format
//!
//! A record is stored as `field → { output-key → node }`: `"c"` is the
//! field's ciphertext, each term rides under its index key (`"eq"`,
//! `"match"`, `"ore"`, `"ope"`) as a passthrough byte node, a passthrough
//! field rides under `"passthrough"`, and a target field's EQL value rides
//! under [`EQL_KEY`] (`"eql"`) as a passthrough byte node holding the EQL
//! JSON. A row written under one spelling is read under the same spelling
//! or not at all, so the keys are fixed here and every binding agrees on
//! them by construction.
//!
//! The `"eql"` node is a passthrough on the wire and that is safe where a
//! passthrough under `"c"` is not: its bytes are not handed back as
//! plaintext. Opening them runs the EQL type's own decryption, which reads
//! the ciphertext *inside* the JSON, authenticates it under the field's
//! column and refuses a different stored identifier — so a forged `"eql"`
//! node opens to nothing, as a forged `"c"` leaf does.
//!
//! Under `"c"` a passthrough is refused in both directions, and that is
//! load-bearing: opening a passthrough retrieves no key and opens no AEAD,
//! it hands the payload back — so without the decrypt-side refusal an
//! attacker with write access to the stored tree could replace a field's
//! `"c"` subtree with a passthrough carrying forged plaintext and have it
//! reported as a successful decrypt. The encrypt-side refusal is what makes
//! that a round-trip invariant rather than data loss.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{Deserializer, MapAccess, Visitor};
use serde::Deserialize;

use super::source::{split_source, SourceRecord, SplitRefusal, SplitSource};
use super::term::{IndexWire, JsonWire, MatchWire};
use super::{TargetOptions, ValueKind};
use vitaminc_aead::frame::{Frame, FrameWriteError, FrameWriter, OwnedFrame};
use vitaminc_aead::plaintext::{Logical, MapSink, Physical, SealedNull, SeqSink, Sink};
use vitaminc_aead::Encrypt;
use vitaminc_protected::{Controlled, Protected};

use super::kind::convert;
use super::planned::{check_stored, check_values, compose, opening_base, Planned};
use super::{
    not_admitted, Error, Found, NoTargets, Reason, TargetError, TargetResolver, TermBytes,
};
use crate::plan::FieldValues;
use crate::target::{CallerContext, DeclaredContext, Encrypted, IndexSpec};
use crate::{
    CipherRef, CipherText, ContextPiece, KeysetCipher, Label, NonEmpty, PassthroughFrame, Pending,
    StackCipherText,
};
use vitaminc_aead::IntoContext as _;

/// The map key a target field's EQL value rides under in a stored record:
/// wire format, like the output keys (see the
/// [module docs](self#the-stored-record-is-wire-format)).
pub const EQL_KEY: &str = "eql";

/// What a plan field asks for.
///
/// The keys are wire format twice over: they are how a binding spells an
/// output, *and* the keys of the per-field output map in the stored result.
/// That is why this enum is exhaustive — see the [module docs](super#stability).
#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub enum Output {
    /// `"c"` — the field's [`StackCipherText`].
    Ciphertext,
    /// An index term, keyed `"eq"`, `"match"`, `"ore"` or `"ope"`: the
    /// index, with its options, that derives it.
    Term(IndexSpec),
    /// `"passthrough"` — the field carried as it is, **unsealed and
    /// unauthenticated**, so the record is whole. A field's only output
    /// when it has it.
    Passthrough,
}

impl Output {
    /// The output a bare key names, or `None` for a key that is not one. A
    /// `"match"` key names the match index under default options; a plan
    /// spells other options in the object form (see [`plan`]).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "c" => Some(Output::Ciphertext),
            "passthrough" => Some(Output::Passthrough),
            _ => IndexSpec::parse(s).map(Output::Term),
        }
    }

    /// The map key this output rides under.
    pub fn key(&self) -> &'static str {
        match self {
            Output::Ciphertext => "c",
            Output::Term(kind) => kind.key(),
            Output::Passthrough => "passthrough",
        }
    }
}

/// The verb a field's outputs lower to: one of the four combinators, or a
/// target, which the resolver runs beside the lowered fields.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Verb {
    Encrypt,
    EncryptIndex,
    Index,
    Passthrough,
    Target,
}

/// How a field stores a value that is not there: what a plan's `"null"`
/// says. A field with no `"null"` needs every row to have it, and
/// refuses a null where it declares a type.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum NullMode {
    /// `"sealed"`: a null is sealed like a value, under the field's label,
    /// as a typed null as long as a value of the field's type (vitaminc
    /// 0.8), so the stored record does not say which rows are absent. It
    /// opens as a null. An equality index stores a null's term beside it,
    /// the one term every null of the field shares, so an `eq` query of a
    /// null finds the absent rows; no other index has a term for a null.
    /// A field can use this mode only when it declares a type of fixed
    /// width. Those types are a boolean, a number, a date, a timestamp, a
    /// decimal, and a UUID. Equality must also be the only index of the
    /// field. For a target field, equality must be the only index of its
    /// EQL type.
    Sealed,
    /// `"sql"`: a null, or a row with no entry for the field, produces
    /// nothing: the stored record has no entry for the field, so the host
    /// stores SQL `NULL` in its columns, which shows that the value is
    /// absent. A stored record with no entry for the field opens it as a
    /// null. Any field but a passthrough takes it.
    Sql,
}

impl NullMode {
    /// How a plan spells the mode: `"sealed"` or `"sql"`. Frozen wire
    /// format.
    pub const fn name(self) -> &'static str {
        match self {
            NullMode::Sealed => "sealed",
            NullMode::Sql => "sql",
        }
    }
}

/// One field of a record plan: what to call it, what label to seal it
/// under, what to produce for it, and, optionally, what type its values are.
///
/// A field may declare the type of its values (a [`ValueKind`]), and must
/// when it has a term output: [`Plan::new_with`] refuses the plan otherwise
/// ([`Error::UntypedIndex`]). A typed field admits only the indexes that
/// kind is defined for ([`admits`](super::admits), checked when the plan is built), seals
/// only values of that kind and opens only to one (checked per value), so
/// the engine verifies what a binding hands it rather than trusting the
/// binding's tagging. A field that only seals, or only carries its value
/// through, may leave the type out; see the
/// [module docs](self#what-a-fields-type-decides-and-what-it-does-not).
#[derive(Clone, Debug)]
pub struct FieldPlan {
    name: String,
    context: NonEmpty<ContextPiece<'static>>,
    label: Label,
    extension: Vec<ContextPiece<'static>>,
    outputs: Vec<Output>,
    target: Option<String>,
    target_options: Option<TargetOptions>,
    field_type: Option<ValueKind>,
    null: Option<NullMode>,
}

impl FieldPlan {
    /// A field plan.
    ///
    /// `context` is the field's whole context as a binding spells it: its
    /// label, a list of plain segments, extended by zero or more scalar
    /// parts nested to the left (see the
    /// [module docs](self#what-a-fields-context-must-be)). Build one from a
    /// value with [`super::context`](super::context()). How many segments
    /// the label needs is the plan's rule, not the field's: two or more
    /// under a plan with a context of its own ([`Plan::new`]), exactly one
    /// under a plan that takes its context from a field
    /// ([`Plan::with_context_field`]).
    ///
    /// # Errors
    ///
    /// [`Error::Plan`] if `outputs` is empty, names an output twice (two
    /// outputs with the same [key](Output::key) are the same output — two
    /// match indexes under different options would both ride under
    /// `"match"`), or names [`Output::Passthrough`] beside another output;
    /// or if `context` is not a label, optionally extended.
    pub fn new(
        name: impl Into<String>,
        context: NonEmpty<ContextPiece<'static>>,
        outputs: Vec<Output>,
    ) -> Result<Self, Error> {
        let name = name.into();
        let refuse = |reason| Error::bad_plan(reason).in_field(&name);
        if outputs.is_empty() {
            return Err(refuse(Reason::NoOutputs));
        }
        for (at, output) in outputs.iter().enumerate() {
            if outputs[..at]
                .iter()
                .any(|prior| prior.key() == output.key())
            {
                return Err(refuse(Reason::DuplicateOutput));
            }
        }
        if outputs.contains(&Output::Passthrough) && outputs.len() > 1 {
            return Err(refuse(Reason::PassthroughWithOutputs));
        }
        // At most one index per operator, as the typed plan refuses
        // (`PlanError::IndexOverlap`): `ore` beside `ope` would store a
        // term no query uses.
        let indexes: Vec<IndexSpec> = outputs
            .iter()
            .filter_map(|output| match output {
                Output::Term(index) => Some(index.clone()),
                _ => None,
            })
            .collect();
        if crate::target::index::overlapping(&indexes).is_some() {
            return Err(refuse(Reason::OverlappingOutputs));
        }
        let (label, extension) = field_context(&name, context.get())?;
        Ok(Self {
            name,
            context,
            label,
            extension,
            outputs,
            target: None,
            target_options: None,
            field_type: None,
            null: None,
        })
    }

    /// A field plan that names an EQL type as its target instead of
    /// outputs: the type's own plan decides what is sealed and which terms
    /// sit beside it. Whether the name is one this build can run is decided
    /// when the plan is built ([`Plan::new_with`]), against the resolver.
    ///
    /// # Errors
    ///
    /// [`Error::Plan`] if `target` is empty, or if `context` is not a label,
    /// optionally extended. How many segments the label needs is the plan's
    /// rule ([`Plan::new_with`]), as it is for [`new`](Self::new).
    pub fn with_target(
        name: impl Into<String>,
        context: NonEmpty<ContextPiece<'static>>,
        target: impl Into<String>,
    ) -> Result<Self, Error> {
        let name = name.into();
        let target = target.into();
        if target.is_empty() {
            return Err(Error::bad_plan(Reason::InvalidTarget).in_field(&name));
        }
        let (label, extension) = field_context(&name, context.get())?;
        Ok(Self {
            name,
            context,
            label,
            extension,
            outputs: Vec::new(),
            target: Some(target),
            target_options: None,
            field_type: None,
            null: None,
        })
    }

    /// Give the field's target its options: the options of the index the
    /// target carries, such as a JSON document's sealed root and ordered
    /// paths. Whether the target takes them is decided when the plan is
    /// built ([`Plan::new_with`]), against the resolver; a target that
    /// carries the JSON index and is given none takes the index's
    /// defaults. Options on a field with no target are refused there too.
    #[must_use]
    pub fn with_target_options(mut self, options: TargetOptions) -> Self {
        self.target_options = Some(options);
        self
    }

    /// The options the field's target runs under: the ones given, or for a
    /// target that carries the JSON index and was given none, the index's
    /// defaults, once the plan is built. `None` for a target that takes
    /// none, and for a field with no target.
    pub fn target_options(&self) -> Option<&TargetOptions> {
        self.target_options.as_ref()
    }

    /// Declare the type of this field's values.
    ///
    /// # Errors
    ///
    /// [`Error::Plan`] if the field asks for an index the kind is not
    /// defined for ([`admits`](super::admits)), with the reason [`not_admitted`] gives:
    /// [`Reason::IndexNotAdmitted`] for match on an integer, equality or an
    /// order index on a boolean, an order index on an 8-bit integer or on
    /// bytes, any index on a composite.
    pub fn with_type(mut self, field_type: ValueKind) -> Result<Self, Error> {
        for output in &self.outputs {
            if let Output::Term(index) = output {
                if let Some(reason) = not_admitted(field_type, index) {
                    return Err(Error::bad_plan(reason).in_field(&self.name));
                }
            }
        }
        self.field_type = Some(field_type);
        Ok(self)
    }

    /// Say how the field stores a value that is not there ([`NullMode`]).
    /// Whether the field can is decided when the plan is built
    /// ([`Plan::new_with`]), once its type is known.
    pub fn with_null(mut self, null: NullMode) -> Self {
        self.null = Some(null);
        self
    }

    /// How the field stores a value that is not there, if the plan says.
    pub fn null(&self) -> Option<NullMode> {
        self.null
    }

    /// The field's name — its key in the source and in the result.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The field's whole context as it was declared: its label, extended
    /// by the call's parts if any. What a probe for the field takes.
    pub fn context(&self) -> &NonEmpty<ContextPiece<'static>> {
        &self.context
    }

    /// The label the field is sealed and indexed under before any
    /// extension: the plan's context, then the field's identity — or the
    /// identity alone, under a plan that takes its context from a field.
    pub fn label(&self) -> &Label {
        &self.label
    }

    /// The label segment the field's data is keyed under: the last segment
    /// of its label.
    pub fn identity(&self) -> &str {
        // A label has at least one segment by construction (`new`), so
        // this never falls back.
        self.label.segments().last().unwrap_or("")
    }

    /// What the field produces. Empty for a field that names a target: its
    /// outputs are the EQL type's own.
    pub fn outputs(&self) -> &[Output] {
        &self.outputs
    }

    /// The EQL type this field names as its target, if it does.
    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }

    /// The declared type of the field's values, if the plan declares one.
    /// A host with no types of its own reads this to know what a decrypted
    /// value is.
    pub fn field_type(&self) -> Option<ValueKind> {
        self.field_type
    }

    /// Whether the field has a ciphertext to seal and open.
    pub fn has_ciphertext(&self) -> bool {
        self.outputs.contains(&Output::Ciphertext)
    }

    /// Whether the field comes back from [`decrypt`]: sealed and passthrough
    /// fields do, index-only fields do not.
    pub(super) fn opens(&self) -> bool {
        self.verb() != Verb::Index
    }

    pub(super) fn verb(&self) -> Verb {
        if self.target.is_some() {
            Verb::Target
        } else if self.outputs.contains(&Output::Passthrough) {
            Verb::Passthrough
        } else if self.has_ciphertext() {
            if self.indexes().is_empty() {
                Verb::Encrypt
            } else {
                Verb::EncryptIndex
            }
        } else {
            Verb::Index
        }
    }

    /// The indexes the field declares, in output order.
    pub(super) fn indexes(&self) -> Vec<IndexSpec> {
        self.outputs
            .iter()
            .filter_map(|output| match output {
                Output::Term(index) => Some(index.clone()),
                Output::Ciphertext | Output::Passthrough => None,
            })
            .collect()
    }

    /// The plan context the field's label sits under: every segment but
    /// the last.
    fn prefix(&self) -> Result<Label, Error> {
        let segments: Vec<&str> = self.label.segments().collect();
        let Some((_, prefix)) = segments.split_last() else {
            return Err(Error::Internal);
        };
        Label::new(prefix)
            .map_err(|_| Error::bad_plan(Reason::ContextNotLabel).in_field(&self.name))
    }

    /// What the output adapters need of the field: no context, which is the
    /// engine's by then.
    fn shape(&self) -> FieldShape {
        FieldShape {
            name: self.name.clone(),
            verb: self.verb(),
            keys: self.indexes().iter().map(IndexSpec::key).collect(),
            kind: self.field_type,
            null: self.null,
        }
    }

    /// Why the field cannot store a null as its [`NullMode`] says, if it
    /// cannot: a passthrough carries a null as it is; a sealed null needs
    /// a type of fixed width and no term. A target field's terms are its
    /// type's, which [`Plan::new_with`] checks.
    fn null_refusal(&self) -> Option<Reason> {
        let null = self.null?;
        if self.verb() == Verb::Passthrough {
            return Some(Reason::NullPassthrough);
        }
        if null == NullMode::Sql {
            return None;
        }
        if self
            .indexes()
            .iter()
            .any(|index| !matches!(index, IndexSpec::Equality))
        {
            return Some(Reason::SealedNullIndex);
        }
        match self.field_type.and_then(ValueKind::sealed_null) {
            Some(_) => None,
            None => Some(Reason::SealedNullType),
        }
    }

    /// Whether the field is run by the resolver rather than the lowered plan.
    pub(super) fn is_target(&self) -> bool {
        self.target.is_some()
    }

    /// Extend the field's context by `part`, nested to the left as a
    /// binding spells it (`[[..label], part]`), and record it in the
    /// extension: what [`Plan::with_scopes`] does to every field.
    fn extend(&mut self, part: ContextPiece<'static>) {
        let own = self.context.get().clone();
        let nested = ContextPiece::List(vec![own, part.clone()]);
        self.context = NonEmpty::new(nested)
            .unwrap_or_else(|_| unreachable!("a list of two parts is not empty"));
        self.extension.push(part);
    }
}

/// The text of a text part.
fn text_of<'a>(piece: &'a ContextPiece<'_>) -> Option<&'a str> {
    match piece {
        ContextPiece::Text(text) => Some(text.as_ref()),
        _ => None,
    }
}

/// A field's declared context, taken apart into its label and the
/// extension parts around it.
///
/// A non-empty list of plain text segments is the label. A two-element list
/// whose second element is a scalar is a context extended by that part,
/// nested to the left, so the first element is taken apart in turn.
/// Anything else — a bare part, an empty list, a list mixing segments and
/// other parts, a part that is itself a list — is not a context a fields
/// plan can give a field. A one-segment label is a label here; whether the
/// plan admits one is [`Plan::new`]'s and [`Plan::with_context_field`]'s
/// rule.
fn split_context(piece: &ContextPiece<'_>) -> Option<(Label, Vec<ContextPiece<'static>>)> {
    let ContextPiece::List(parts) = piece else {
        return None;
    };
    if let Some(segments) = parts.iter().map(text_of).collect::<Option<Vec<&str>>>() {
        if !segments.is_empty() {
            let label = Label::new(segments).ok()?;
            return Some((label, Vec::new()));
        }
    }
    match parts.as_slice() {
        [inner, part] if !matches!(part, ContextPiece::List(_)) => {
            let (label, mut extension) = split_context(inner)?;
            extension.push(part.clone().into_owned());
            Some((label, extension))
        }
        _ => None,
    }
}

/// [`split_context`] for the field `name`, refusing a context that is not
/// a label, optionally extended, as that field's.
fn field_context(
    name: &str,
    piece: &ContextPiece<'_>,
) -> Result<(Label, Vec<ContextPiece<'static>>), Error> {
    split_context(piece).ok_or_else(|| Error::bad_plan(Reason::ContextNotLabel).in_field(name))
}

/// A refusal of the lowering or the engine's own check, as the field it
/// names and the nearest [`Reason`]. Matched exhaustively, so a new
/// [`PlanError`](crate::PlanError) says here which reason it reads as; an
/// engine failure that is not a plan refusal is [`Reason::Refused`].
fn refusal(error: crate::Error) -> (Option<String>, Reason) {
    use crate::PlanError as P;
    let crate::Error::Plan(error) = error else {
        return (None, Reason::Refused);
    };
    match error {
        P::ContextLabel(_) => (None, Reason::ContextNotLabel),
        P::FieldLabel { field, .. } => (Some(field), Reason::ContextNotLabel),
        P::DuplicateField { field } => (Some(field), Reason::DuplicateField),
        P::SharedIdentity { second, .. } => (Some(second), Reason::SharedIdentity),
        P::DuplicateIndex { at, .. } => (Some(at), Reason::DuplicateOutput),
        P::IndexOverlap { at, .. } => (Some(at), Reason::OverlappingOutputs),
        P::EmptyIndexes => (None, Reason::NoOutputs),
        P::NotInPlan { field } => (Some(field), Reason::UnknownField),
        P::NotInValue { field } => (Some(field), Reason::FieldMissing),
        P::FieldType { field, .. } => (Some(field), Reason::FieldType),
        P::NoSuchField { field } => (Some(field), Reason::NoSuchField),
        P::BindInQuery => (None, Reason::BindInQuery),
        P::EmptyPart => (None, Reason::EmptyBinding),
        P::TwoContextSources { .. } | P::ContextNotStorable { .. } => (None, Reason::Refused),
    }
}

/// A record plan: the fields a record has, each with what to call it, what
/// label to seal it under, and what to produce for it.
///
/// Opaque, because the operations over a plan rely on properties of the
/// whole that no single [`FieldPlan`] can carry: there is at least one
/// field, no two fields share a name, every field's label sits under the
/// one plan context (or, under a context field, is its identity alone) and
/// carries the one extension, and no two keyed fields share an identity,
/// so the whole composes. Both the parser ([`plan`]) and the
/// manual constructors ([`Plan::new`], [`Plan::with_context_field`]) go
/// through the one check, so a plan in hand is a plan that holds them,
/// whichever way it was built.
#[derive(Clone, Debug)]
pub struct Plan {
    context: Context,
    extension: Vec<ContextPiece<'static>>,
    /// The caller's bindings, in order: in the stored context of every
    /// field, after the scopes, and in no query context. The plan-level
    /// `"bind"` key.
    bindings: Vec<ContextPiece<'static>>,
    fields: Vec<FieldPlan>,
}

/// Where a data plan takes its context from: the plan, or a field of each
/// record. A binding names the context in the declaration it sends.
#[derive(Clone, Debug)]
pub(super) enum Context {
    /// The plan's own label, which every field's label extends.
    Label(Label),
    /// The named field of each record, whose value is the context.
    Field(String),
}

impl Plan {
    /// A plan over `fields`, in the order given — which is the order of the
    /// fields in every result — under the context every field's label
    /// shares, for a build without EQL types: [`new_with`](Self::new_with)
    /// under [`NoTargets`], so a field that names a target is refused.
    ///
    /// # Errors
    ///
    /// As [`new_with`](Self::new_with).
    pub fn new(fields: Vec<FieldPlan>) -> Result<Self, Error> {
        Self::new_with(fields, &NoTargets)
    }

    /// A plan over `fields`, in the order given — which is the order of the
    /// fields in every result — under the context every field's label
    /// shares, resolving each target field's name through `resolver`.
    ///
    /// # Errors
    ///
    /// [`Error::Plan`] if `fields` is empty, names a field twice, has a
    /// field whose label has fewer than two segments, has fields whose
    /// labels sit under different contexts or carry different extensions,
    /// or does not build as a fields plan: two sealed or indexed fields
    /// keyed under one identity, for instance, whose terms would be
    /// interchangeable. [`Error::UntypedIndex`], naming the field, if a field
    /// with a term output declares no type: every constructor shares that
    /// rule, so a parsed and a hand-built plan are refused alike.
    /// [`Error::Target`] if a target field names a type the
    /// resolver does not know or cannot produce, declares a `"type"` other
    /// than the kind that type is produced from, or has a label that is not
    /// a column.
    pub fn new_with(
        mut fields: Vec<FieldPlan>,
        resolver: &(impl TargetResolver + ?Sized),
    ) -> Result<Self, Error> {
        let Some(first) = fields.first() else {
            return Err(Error::bad_plan(Reason::NoFields));
        };
        let context = first.prefix()?;
        for field in &fields {
            // `prefix` refuses a one-segment label, which has nothing to
            // sit under; a longer one must sit under the first field's.
            if field.prefix()? != context {
                return Err(Error::bad_plan(Reason::MixedContexts).in_field(&field.name));
            }
        }
        for field in fields.iter_mut().filter(|field| field.is_target()) {
            let name = field.target.clone().unwrap_or_default();
            let descriptor = resolver.resolve(&name)?;
            // An EQL value is stored under a table and a column, so the
            // label is exactly two segments. Decided here, where the plan is
            // built and se_plan_check reports it, not at the first value: a
            // generator that asks the engine must be told before it writes
            // the code. The resolver re-checks, since it is public API.
            if field.label.segments().len() != 2 {
                return Err(TargetError::Column {
                    name: field.name.clone(),
                    label: field.label.to_string(),
                    reason: "an EQL column is a two-segment label: table and column".to_owned(),
                }
                .into());
            }
            match (field.field_type, descriptor.plaintext) {
                (Some(declared), expected) if expected != Some(declared) => {
                    return Err(TargetError::Kind {
                        name: field.name.clone(),
                        target: name,
                        expected,
                        declared,
                    }
                    .into());
                }
                (None, Some(kind)) => field.field_type = Some(kind),
                _ => {}
            }
            // A target takes the options of the index it carries, the JSON
            // index's alone today. Defaults are filled in here, once, so
            // every write, query and read of the field runs under one
            // resolved definition.
            let carries_json = descriptor
                .indexes
                .iter()
                .any(|index| index == IndexSpec::Json(Default::default()).key());
            field.target_options = match (field.target_options.take(), carries_json) {
                (None, false) => None,
                (None, true) => Some(TargetOptions::Json(Default::default())),
                (Some(TargetOptions::Json(options)), true) => {
                    options.check().map_err(|_| {
                        Error::bad_plan(Reason::InvalidTarget).in_field(&field.name)
                    })?;
                    Some(TargetOptions::Json(options))
                }
                (Some(_), false) => {
                    return Err(Error::bad_plan(Reason::TargetOptions).in_field(&field.name))
                }
            };
            // A null has an equality term and no other, so a sealed null
            // needs a type whose terms are equality's alone.
            if field.null == Some(NullMode::Sealed)
                && descriptor
                    .indexes
                    .iter()
                    .any(|index| index != IndexSpec::Equality.key())
            {
                return Err(Error::bad_plan(Reason::SealedNullIndex).in_field(&field.name));
            }
        }
        Self::build(Context::Label(context), fields)
    }

    /// A plan over `fields` that takes its context from the field named
    /// `context_field`. That
    /// field's value in each record is the context every other field is
    /// sealed under, and the field is carried as a passthrough of type
    /// string. Each field's label is its identity alone, a one-segment
    /// label, optionally extended; see the
    /// [module docs](self#a-plan-whose-context-is-a-field-of-the-record).
    ///
    /// # Errors
    ///
    /// [`Error::Plan`] as [`new`](Self::new) refuses, and if no field is
    /// named `context_field`, that field asks for anything but
    /// [`Output::Passthrough`] (a context is not sealed, and indexing it
    /// would derive a term from a value that is not secret), declares a
    /// type other than [`ValueKind::String`], or any field's label has
    /// more than one segment. [`Error::UntypedIndex`], naming the field, as
    /// [`new_with`](Self::new_with) refuses. [`Error::Target`]
    /// ([`TargetError::ContextField`]) if a field names an EQL type as its
    /// target: an EQL value is stored under a table the declaration fixes,
    /// and a plan with a context field has none.
    pub fn with_context_field(
        context_field: impl Into<String>,
        fields: Vec<FieldPlan>,
    ) -> Result<Self, Error> {
        let context_field = context_field.into();
        let refuse = |reason| Error::bad_plan(reason).in_field(&context_field);
        let Some(field) = fields.iter().find(|field| field.name == context_field) else {
            return Err(refuse(Reason::NoSuchField));
        };
        if field.outputs != [Output::Passthrough]
            || field
                .field_type
                .is_some_and(|kind| kind != ValueKind::String)
        {
            return Err(refuse(Reason::ContextField));
        }
        if let Some(field) = fields
            .iter()
            .find(|field| field.label.segments().count() != 1)
        {
            return Err(Error::bad_plan(Reason::ContextNotLabel).in_field(&field.name));
        }
        // A target field's label must be a column, `<table>/<column>`,
        // which a context field's one-segment identity is not: the table
        // is each record's own, and an EQL value stores one fixed by the
        // declaration.
        if let Some(target) = fields.iter().find(|field| field.is_target()) {
            return Err(TargetError::ContextField {
                name: target.name.clone(),
                context_field,
            }
            .into());
        }
        let fields = fields
            .into_iter()
            .map(|mut field| {
                if field.name == context_field {
                    // A string whether or not the declaration says so: the
                    // value is read as a label, and the opener checks the
                    // stored one is text before any key is requested.
                    field.field_type = Some(ValueKind::String);
                }
                field
            })
            .collect();
        Self::build(Context::Field(context_field), fields)
    }

    /// The rules both constructors share: fields named once, one extension,
    /// every field with a term output typed, no two keyed fields under one
    /// identity.
    fn build(context: Context, fields: Vec<FieldPlan>) -> Result<Self, Error> {
        let Some(first) = fields.first() else {
            return Err(Error::bad_plan(Reason::NoFields));
        };
        let extension = first.extension.clone();
        for (at, field) in fields.iter().enumerate() {
            let refuse = |reason| Error::bad_plan(reason).in_field(&field.name);
            if fields[..at].iter().any(|prior| prior.name == field.name) {
                return Err(refuse(Reason::DuplicateField));
            }
            if field.extension != extension {
                return Err(refuse(Reason::MixedContexts));
            }
            if let Some(reason) = field.null_refusal() {
                return Err(refuse(reason));
            }
            // A JSON document is stored through a target that stores one;
            // a target's options belong to a target.
            if !field.is_target() && field.field_type == Some(ValueKind::Json) {
                return Err(refuse(Reason::JsonNeedsTarget));
            }
            if !field.is_target() && field.target_options.is_some() {
                return Err(refuse(Reason::TargetOptions));
            }
            // An indexed field declares its type: every value's term derives
            // from the one declared kind, never from whatever tag each value
            // arrived with. A target field's kind is the type's own.
            if !field.is_target() && !field.indexes().is_empty() && field.field_type.is_none() {
                return Err(Error::UntypedIndex {
                    field: field.name.clone(),
                });
            }
            // Two fields that key something, sealed or indexed or a target,
            // cannot share one identity: their data would share one
            // descriptor. A passthrough keys nothing (the context field is
            // one), so two may share a label, and one may share a sealed
            // field's. A target shares with nothing.
            let keys = |f: &FieldPlan| f.verb() != Verb::Passthrough;
            if fields[..at].iter().any(|prior| {
                prior.identity() == field.identity()
                    && (prior.is_target() || field.is_target() || (keys(prior) && keys(field)))
            }) {
                return Err(refuse(Reason::SharedIdentity));
            }
        }
        let plan = Self {
            context,
            extension,
            bindings: Vec::new(),
            fields,
        };
        Ok(plan)
    }

    /// The plan's fields, in result order. Never empty, and no two share a
    /// name. Under a context field, that field is among them.
    pub fn fields(&self) -> &[FieldPlan] {
        &self.fields
    }

    /// The plan's one context: the label every field's label extends.
    /// `None` for a plan that takes its context from a field
    /// ([`context_field`](Self::context_field)).
    pub fn label(&self) -> Option<&Label> {
        match &self.context {
            Context::Label(label) => Some(label),
            Context::Field(_) => None,
        }
    }

    /// The field the plan takes its context from, if it has one.
    pub fn context_field(&self) -> Option<&str> {
        match &self.context {
            Context::Field(name) => Some(name),
            Context::Label(_) => None,
        }
    }

    /// The parts every field's label is extended by, in order; empty when
    /// the declaration carries none.
    pub fn extension(&self) -> &[ContextPiece<'static>] {
        &self.extension
    }

    /// The contexts this plan's fields are sealed and indexed under, with
    /// the plan's extension applied and a placeholder for a context read
    /// from a field of each record. No key is requested. The same view as
    /// a derived record's `contexts()`, so a binding can show a record's
    /// contexts, and a test in that language can pin them.
    ///
    /// # Errors
    ///
    /// Unreachable for a plan from [`plan`], [`Plan::new`] or
    /// [`Plan::with_context_field`]: a parsed plan always composes.
    pub fn contexts(&self) -> Result<crate::Contexts, crate::Error> {
        let shapes = self.placed(compose::<()>(self, &Absent::new())?.shapes());
        Ok(crate::contexts::resolve(
            crate::contexts::under_declared(shapes, &self.declared_context()),
            crate::contexts::CallerShape::none(),
        ))
    }

    /// The shape of every field's context, in plan order: the `lowered`
    /// fields' shapes, and each target field under its label, then the
    /// context it is handed. The resolver runs an EQL type under its label
    /// and the plan's parts, as the lowering runs a field with outputs, so
    /// the two kinds of field show the same parts.
    fn placed(&self, lowered: crate::contexts::Shapes) -> crate::contexts::Shapes {
        let mut lowered = lowered.into_iter().peekable();
        let mut shapes = crate::contexts::Shapes::with_capacity(self.fields.len());
        for field in &self.fields {
            if field.is_target() {
                shapes.push(crate::contexts::leaf_under(
                    &field.name,
                    field.label.clone().into_context(),
                ));
                continue;
            }
            while lowered
                .peek()
                .is_some_and(|leaf| leaf.name() == Some(field.name.as_str()))
            {
                shapes.extend(lowered.next());
            }
        }
        shapes.extend(lowered);
        shapes
    }

    /// Where this plan takes its context from.
    pub(super) fn context_source(&self) -> &Context {
        &self.context
    }

    /// This plan with the caller's bindings `parts`, each in the stored
    /// context of every field after the scopes, and in no query context.
    /// What a binding's `"bind"` key carries.
    ///
    /// # Errors
    ///
    /// [`Error::Plan`] with [`Reason::EmptyBinding`] for an empty part: a
    /// row ID not yet assigned would bind every row to one context, and
    /// the typed path refuses the same.
    pub fn with_bindings(mut self, parts: Vec<ContextPiece<'static>>) -> Result<Self, Error> {
        if parts.iter().any(crate::MaybeEmpty::is_empty) {
            return Err(Error::bad_plan(Reason::EmptyBinding));
        }
        self.bindings = parts;
        Ok(self)
    }

    /// The caller's bindings, in order. Empty for a plan with none.
    pub fn bindings(&self) -> &[ContextPiece<'static>] {
        &self.bindings
    }

    /// Add a caller's scopes to this plan. Each scope becomes one more part
    /// at the end of every field's context, after the parts the plan
    /// already has, in the order given. A scoped call runs the plan this
    /// returns. So a field is sealed and indexed under its label, then the
    /// plan's own extension, then the scopes. A call with no scope borrows
    /// the plan instead, and copies nothing.
    ///
    /// A field that names an EQL type is scoped as any other field is. Its
    /// EQL value stores its table and column, and not the scope.
    ///
    /// The scope shows in the context of the call. Here a record under a
    /// one-field plan is encrypted under the scope `42u64`:
    ///
    /// ```
    /// use stack_encrypt::dynamic::{record, Planned, frame::OwnedFrame};
    /// use stack_encrypt::target::Scope;
    /// use stack_encrypt::{AsProtectedRef, EncryptInto, Pending, StackCipher, StackCipherText};
    /// use recipher_frame::serde::to_vec;
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // With no `.kms(..)`, the cipher uses ZeroKMS. It reads credentials from
    /// // the environment, or from the profile that `npx stash auth login` writes.
    /// let cipher = StackCipher::builder()
    /// #     .kms(stack_encrypt::kms::FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let declaration = to_vec(&serde_json::json!({
    ///     "email": { "context": ["users", "email"], "outputs": ["c"], "type": "string" },
    /// }))?;
    /// let plan = record::plan(declaration.as_protected_ref())?;
    /// let values = OwnedFrame::from_buffer(to_vec(&serde_json::json!({"email": "ada@example.com"}))?)?;
    /// let call: Pending<'_, StackCipherText, _> =
    ///     Planned::new(&plan, values).encrypt_into_with_context(&keyset, Scope::new(42u64));
    /// // The field's context is its label, then the scope.
    /// # #[cfg(feature = "testing")]
    /// stack_encrypt::assert_context!(call.context(), [["users", "email"], 42u64]);
    /// let _row = call.await?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Plan`] with [`Reason::EmptyContext`] for an empty part.
    pub(super) fn with_scopes(
        mut self,
        parts: impl IntoIterator<Item = ContextPiece<'static>>,
    ) -> Result<Self, Error> {
        let parts: Vec<_> = parts.into_iter().collect();
        if parts.iter().any(crate::MaybeEmpty::is_empty) {
            return Err(Error::bad_plan(Reason::EmptyContext));
        }
        for field in &mut self.fields {
            for part in &parts {
                field.extend(part.clone());
            }
        }
        self.extension.extend(parts);
        Ok(self)
    }

    /// The shapes of every field's leaf, run under this plan's context and
    /// then the context the caller hands a [`Planned`]
    /// record.
    pub(super) fn caller_shapes(&self) -> Result<crate::contexts::Shapes, crate::Error> {
        Ok(crate::contexts::under_declared_then_caller(
            self.placed(compose::<()>(self, &Absent::new())?.shapes()),
            &self.declared_context(),
        ))
    }

    /// The scopes every field's label is run under: the extension. A
    /// query runs under these alone.
    fn scopes(&self) -> DeclaredContext {
        self.extension
            .iter()
            .cloned()
            .fold(DeclaredContext::default(), |context, part| {
                context.with(CallerContext::from_piece(part))
            })
    }

    /// The context every field's label is run under: the scopes, then the
    /// bindings.
    pub(super) fn declared_context(&self) -> DeclaredContext {
        self.bindings
            .iter()
            .cloned()
            .fold(self.scopes(), |context, part| {
                context.with(CallerContext::bind_piece(part))
            })
    }

    pub(super) fn shape(&self) -> Vec<FieldShape> {
        self.fields.iter().map(FieldPlan::shape).collect()
    }

    /// The fields that name a target, in plan order: the resolver's.
    pub(super) fn target_fields(&self) -> impl Iterator<Item = &FieldPlan> + '_ {
        self.fields.iter().filter(|field| field.is_target())
    }

    /// This plan with the field `name` and no other field. The context,
    /// the extension, and the bindings stay the same. A field's label,
    /// context, and lowering depend on those and on the field itself. They
    /// never depend on the plan's other fields. So the field seals, derives
    /// its terms, and opens under this plan exactly as in a whole row.
    ///
    /// # Errors
    ///
    /// [`Error::Plan`], naming the field, with one of these reasons:
    ///
    /// - [`Reason::NoSuchField`] for a name that the plan does not declare.
    /// - [`Reason::ContextFromRecord`] for a plan that takes its context
    ///   from a field of each record.
    /// - [`Reason::PassthroughField`] for a passthrough field.
    pub(super) fn narrowed(&self, name: &str) -> Result<Self, Error> {
        let refuse = |reason| Error::bad_plan(reason).in_field(name);
        let field = self
            .fields
            .iter()
            .find(|field| field.name == name)
            .ok_or_else(|| refuse(Reason::NoSuchField))?;
        // The field's context is the value of another field of the row.
        // A call with one field does not have that value.
        if self.context_field().is_some() {
            return Err(refuse(Reason::ContextFromRecord));
        }
        if field.verb() == Verb::Passthrough {
            return Err(refuse(Reason::PassthroughField));
        }
        Ok(Self {
            context: self.context.clone(),
            extension: self.extension.clone(),
            bindings: self.bindings.clone(),
            fields: vec![field.clone()],
        })
    }
}

/// Read a record plan from its frame, for a build without EQL types:
/// [`plan_with`] under [`NoTargets`], so a field that names a `"target"` is
/// refused ([`TargetError::NoTargets`]).
///
/// # Errors
///
/// As [`plan_with`].
pub fn plan(frame: vitaminc_protected::ProtectedRef<'_, [u8]>) -> Result<Plan, Error> {
    plan_with(frame, &NoTargets)
}

/// Read a record plan from its frame, resolving each target field's name
/// through `resolver`.
///
/// The plan is a frame object, read by serde
/// (`recipher_frame::serde`):
///
/// ```text
/// { <field>: { "context": <context>, "outputs": [ "c" | "passthrough" | <index>, ... ], "type": <type> }, ... }
/// ```
///
/// with one optional key beside the field specs, `"context_field":
/// "<field name>"`, which makes the plan take its context from that field
/// of each record ([`Plan::with_context_field`]; the
/// [module docs](self#a-plan-whose-context-is-a-field-of-the-record) give
/// the shape), and one more, `"bind": [<part>, ...]`, the caller's
/// bindings ([`Plan::with_bindings`]). Both keys are reserved: a top-level
/// `"context_field"` whose value is not a string, or a `"bind"` whose
/// value is not a list of context parts, is refused rather than read as a
/// field of that name ([`Reason::ContextField`], [`Reason::Bind`]).
///
/// A field may name an EQL type as its target instead of outputs:
///
/// ```text
/// { <field>: { "context": <context>, "target": "<EQL type name>", "type": <type> }, ... }
/// ```
///
/// A field has `"outputs"` or `"target"`, never both. `"target"` is the
/// type's name as the resolver lists it (`"TextEq"`), resolved when the plan
/// is built so a name the build cannot run fails here and not at the first
/// value; its `"type"`, when given, must be the kind the type is produced
/// from. See the [module docs](self#a-field-that-names-an-eql-type). A
/// target field needs a column for its label, so it is refused under a
/// context field ([`TargetError::ContextField`]).
///
/// `"target"` may instead be an object of the name and the options of the
/// index the type carries: a type that stores a JSON document
/// (`JsonSearch`) takes the JSON index's options object, as the
/// `{"json": ...}` output spells it, and no other type takes any.
///
/// ```text
/// "target": { "name": "JsonSearch",
///             "options": { "sealed_root": <bool>, "ordered": [<path>, ...] } }
/// ```
///
/// Such a field declares the `"json"` type (or leaves it to the target),
/// hands each document over as UTF-8 JSON text, and stores a null as SQL
/// `NULL` (`"null": "sql"`): a document has no length to pad.
///
/// `<index>` is an index in its wire form, which is its key — `"eq"`,
/// `"match"`, `"ore"` or `"ope"` — save for a match index with options other
/// than the defaults, which is a one-entry object mapping `"match"` to them:
///
/// ```text
/// { "match": { "tokenizer": "standard" | { "ngram": <length> },
///              "downcase": <bool>, "short_words": <bool>,
///              "k": <int>, "m": <int> } }
/// ```
///
/// A bare `"match"` is the default options ([`MatchOptions::default`]:
/// 3-grams, downcased, no short-word tokens, `k = 3`, `m = 256`), so a plan
/// written before options had a wire form means what it always meant. In
/// the object form each option is optional and defaults the same way; an
/// unknown or repeated option, or a set the match scheme refuses (`k`
/// outside `3..=16`, `m` not a power of two in `32..=65536`, a zero n-gram
/// length, `short_words` beside the standard tokenizer or an n-gram length
/// under 3), is refused. The
/// other three indexes have no options and no object form. A field names
/// each output key at most once, so it carries at most one match index.
/// [`IndexSpec`] serializes to this form and [`IndexSpec::from_frame`]
/// reads it. `"passthrough"` is a field's only output when it has it.
///
/// [`MatchOptions::default`]: crate::sem::MatchOptions::default
///
/// `"type"` names a [`ValueKind`] (`"int64"`, `"string"`, …; see
/// [`ValueKind::name`]): vitaminc's vocabulary, not one of this crate's. It
/// is **required on every field with a term output** (`"eq"`, `"match"`,
/// `"ore"`, `"ope"`): the field's terms derive from that one kind, and every
/// value is checked against it on the way in and on the way out, so a
/// binding is never trusted to have tagged each value alike (a `34` sent once
/// as a `Float64` and once as an `Int64` would store two terms under one
/// field). A field with term outputs and no `"type"` is refused when the plan
/// is built ([`Error::UntypedIndex`], naming the field). It is optional on a
/// field whose only output is `"c"` or
/// `"passthrough"`, and on a target field, whose kind is the EQL type's own.
/// Declared, it is checked against the field's outputs here ([`admits`](super::admits)) and
/// decides nothing about the bytes (see the
/// [module docs](self#what-a-fields-type-decides-and-what-it-does-not)).
///
/// `"null"`, when given, is `"sealed"` or `"sql"`: how the field stores a
/// value that is not there ([`NullMode`]). Without it a row must
/// have the field, and a typed field refuses a null. `"sealed"` seals a
/// null as a typed null as long as a value, so the stored record does not
/// show it, and beside an equality index stores a null's equality term, the
/// one every null of the field shares, which an `eq` query of a null finds.
/// The field must declare a type of fixed width: a bool, a number, a date, a
/// timestamp, a decimal, or a UUID. Equality must be the only index of the
/// field, or of a target field's EQL type. `"sql"` stores nothing for a null
/// or a missing field, so the host's columns hold SQL `NULL`; any field but
/// a passthrough takes it.
///
/// `<context>` is read by [`super::context`](super::context()) and must be
/// the field's label, optionally extended; the
/// [module docs](self#what-a-fields-context-must-be) give the shape.
///
/// # Examples
///
/// ```
/// use stack_encrypt::dynamic::{record, NoTargets, Output};
/// use stack_encrypt::target::IndexSpec;
/// use stack_encrypt::AsProtectedRef;
///
/// // As a binding sends it: seal `age` under the label users/age and index
/// // it for equality.
/// let frame = recipher_frame::serde::to_vec(&serde_json::json!({
///     "age": {
///         "context": ["users", "age"],
///         "outputs": ["c", "eq"],
///         "type": "uint32",
///     },
/// }))?;
/// let plan = record::plan_with(frame.as_protected_ref(), &NoTargets)?;
///
/// assert_eq!(plan.fields().len(), 1);
/// assert_eq!(plan.fields()[0].name(), "age");
/// assert_eq!(plan.label().map(ToString::to_string).as_deref(), Some("users"));
/// assert_eq!(
///     plan.fields()[0].outputs(),
///     [Output::Ciphertext, Output::Term(IndexSpec::Equality)]
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// [`Error::Plan`] for a plan that is not an object of field specs
/// (including bytes that are not one frame, which is how a field or key
/// given twice is refused: the frame refuses it), an empty plan, a spec with
/// a key other than `"context"`, `"outputs"`, `"target"`, `"type"` and
/// `"null"`, a `"null"` other than `"sealed"` or `"sql"`, a field that cannot
/// store a null as its `"null"` says ([`NullMode`]),
/// missing `"context"`, having neither `"outputs"` nor `"target"` or having
/// both, an output list that is not a list of outputs (above), is empty,
/// names an output key twice or names `"passthrough"` beside another
/// output, a `"target"` that is not a non-empty string, a `"type"` that is
/// not a string naming a [`ValueKind`], a type that does not admit one of
/// the field's index outputs, a context that is not a label of at least two
/// segments (optionally extended), fields under different contexts or
/// extensions, or a plan [`Plan::new`] refuses; with
/// `"context_field"`, a value that is not a string, naming no field of the
/// plan, or a plan [`Plan::with_context_field`] refuses.
/// [`Error::UntypedIndex`], naming the field, for a field with a term output
/// and no `"type"`. [`Error::Context`] for a `"context"` that is present but
/// is not a context at all, or renders empty. [`Error::Target`] for a
/// target the resolver refuses ([`Plan::new_with`]).
pub fn plan_with(
    frame: vitaminc_protected::ProtectedRef<'_, [u8]>,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<Plan, Error> {
    let frame = frame.risky_ref();
    let wire: PlanWire =
        recipher_frame::serde::from_slice(frame).map_err(|e| plan_refusal(&e, frame))?;
    let mut fields: Vec<FieldPlan> = Vec::with_capacity(wire.fields.len());
    for (name, spec) in wire.fields {
        let spec =
            FieldSpec::try_from(spec).map_err(|reason| Error::bad_plan(reason).in_field(&name))?;
        let context = super::context::non_empty(spec.context.0).map_err(|e| e.in_field(&name))?;
        let field = match spec.what {
            What::Outputs(outputs) => FieldPlan::new(name, context, outputs)?,
            What::Target(target, options) => {
                let field = FieldPlan::with_target(name, context, target)?;
                match options {
                    Some(options) => field.with_target_options(options),
                    None => field,
                }
            }
        };
        let field = match spec.field_type {
            Some(KindName(field_type)) => field.with_type(field_type)?,
            None => field,
        };
        fields.push(match spec.null {
            Some(NullName(null)) => field.with_null(null),
            None => field,
        });
    }
    // The whole-plan rules are the constructors', so a parsed plan and a
    // hand-built one are refused alike.
    let plan = match wire.context_field {
        Some(name) => Plan::with_context_field(name, fields),
        None => Plan::new_with(fields, resolver),
    }?;
    // The grammar's `bind` is a nonempty list of scalar parts: an explicit
    // empty list is not an absent key, and a grouped part is not a part Go
    // can supply through `Bind`.
    match wire.bindings {
        None => Ok(plan),
        Some(parts) if parts.is_empty() => Err(Error::bad_plan(Reason::EmptyBinding)),
        Some(parts)
            if parts
                .iter()
                .any(|part| matches!(part, ContextPiece::List(_))) =>
        {
            Err(Error::bad_plan(Reason::Bind))
        }
        Some(parts) => plan.with_bindings(parts),
    }
}

/// A plan as a binding writes it: an object of field specs, in order, with
/// two reserved keys beside them, `"context_field"` and `"bind"`. A visitor
/// only to tell those keys from a field's name; every value below it is
/// derived.
struct PlanWire {
    context_field: Option<String>,
    /// `None` when the plan has no `"bind"` key: an explicit empty list is
    /// kept apart from an absent key, and refused.
    bindings: Option<Vec<ContextPiece<'static>>>,
    fields: Vec<(String, FieldSpecWire)>,
}

impl<'de> Deserialize<'de> for PlanWire {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PlanWire;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a plan: an object of field specs")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<PlanWire, A::Error> {
                let mut plan = PlanWire {
                    context_field: None,
                    bindings: None,
                    fields: Vec::with_capacity(super::context::reserved(map.size_hint())),
                };
                while let Some(name) = map.next_key::<&'de str>()? {
                    if name == CONTEXT_FIELD {
                        plan.context_field = Some(map.next_value()?);
                    } else if name == BIND {
                        let parts: Vec<super::context::Context> = map.next_value()?;
                        plan.bindings = Some(parts.into_iter().map(|part| part.0).collect());
                    } else {
                        plan.fields.push((name.to_owned(), map.next_value()?));
                    }
                }
                Ok(plan)
            }
        }
        d.deserialize_map(V)
    }
}

/// The key of the `position`th entry of the object `frame` holds, or `None`
/// when it is not an object of that many entries.
fn entry_key(frame: &[u8], position: usize) -> Option<String> {
    let root = Frame::parse(frame).ok()?;
    super::found::object_keys(root)?.into_iter().nth(position)
}

/// The keys a field's spec reads ([`FieldSpecWire`]).
const SPEC_KEYS: [&str; 5] = ["context", "outputs", "target", "type", "null"];

/// The plan-level key naming the field a plan takes its context from.
const CONTEXT_FIELD: &str = "context_field";
/// The plan-level key listing the caller's bindings: a list of parts, each
/// a context as [`context`](super::context()) reads one.
const BIND: &str = "bind";

/// One field's spec: a context, and exactly one of `"outputs"` and
/// `"target"` (checked in `TryFrom`, once the field's name is known, so the
/// refusal names it), and optionally a `"type"`. A key that is present must
/// hold its kind of value: a null is refused.
struct FieldSpec {
    context: super::context::Context,
    what: What,
    field_type: Option<KindName>,
    null: Option<NullName>,
}

enum What {
    Outputs(Vec<Output>),
    Target(String, Option<TargetOptions>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldSpecWire {
    context: super::context::Context,
    #[serde(default, deserialize_with = "present")]
    outputs: Option<Vec<OutputWire>>,
    #[serde(default, deserialize_with = "present")]
    target: Option<TargetWire>,
    #[serde(default, deserialize_with = "present", rename = "type")]
    field_type: Option<KindName>,
    #[serde(default, deserialize_with = "present")]
    null: Option<NullName>,
}

impl TryFrom<FieldSpecWire> for FieldSpec {
    type Error = Reason;

    fn try_from(wire: FieldSpecWire) -> Result<Self, Reason> {
        let what = match (wire.outputs, wire.target) {
            (Some(outputs), None) => What::Outputs(outputs.into_iter().map(Output::from).collect()),
            (None, Some(TargetWire::Name(target))) => What::Target(target, None),
            (None, Some(TargetWire::Configured(ConfiguredTarget { name, options }))) => {
                What::Target(name, options.map(|options| TargetOptions::Json(options.0)))
            }
            (Some(_), Some(_)) => return Err(Reason::OutputsWithTarget),
            (None, None) => return Err(Reason::MissingOutputs),
        };
        Ok(FieldSpec {
            context: wire.context,
            what,
            field_type: wire.field_type,
            null: wire.null,
        })
    }
}

/// A field's `"target"`: the target's name, which runs it under its
/// defaults, or an object of its name and its options, which are the
/// options of the index the target carries (the JSON index's options
/// object, as an output spells it).
///
/// The options are read in the JSON index's grammar whatever the target,
/// since that is the only grammar any target takes, and the target is
/// resolved after: options that are not that grammar (`{"x": 1}`) make
/// the target unreadable ([`Reason::InvalidTarget`]), and well-formed
/// options on a target that takes none (`{}` on `TextEq`) are
/// [`Reason::TargetOptions`]. Both refuse the plan before anything is
/// sealed.
#[derive(Deserialize)]
#[serde(untagged)]
enum TargetWire {
    Name(String),
    Configured(ConfiguredTarget),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfiguredTarget {
    name: String,
    #[serde(default, deserialize_with = "present")]
    options: Option<super::term::JsonWire>,
}

/// Absent is `None`. Present, a value must be of its kind: a null is
/// refused, as any other value of the wrong kind is.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// One entry of a field's `"outputs"`: `"c"`, `"passthrough"`, or an index
/// in its wire form ([`IndexSpec`'s docs](IndexSpec#wire-form)).
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum OutputWire {
    #[serde(rename = "c")]
    Ciphertext,
    Passthrough,
    Eq,
    Match(Option<MatchWire>),
    Ore,
    Ope,
    #[serde(rename = "ore_block")]
    OreBlock,
    Json(Option<JsonWire>),
}

impl From<OutputWire> for Output {
    fn from(output: OutputWire) -> Self {
        let index = match output {
            OutputWire::Ciphertext => return Output::Ciphertext,
            OutputWire::Passthrough => return Output::Passthrough,
            OutputWire::Eq => IndexWire::Eq,
            OutputWire::Match(options) => IndexWire::Match(options),
            OutputWire::Ore => IndexWire::Ore,
            OutputWire::Ope => IndexWire::Ope,
            OutputWire::OreBlock => IndexWire::OreBlock,
            OutputWire::Json(options) => IndexWire::Json(options),
        };
        Output::Term(index.into())
    }
}

/// A `"type"`: the name of a [`ValueKind`].
#[derive(Deserialize)]
#[serde(try_from = "&str")]
struct KindName(ValueKind);

impl TryFrom<&str> for KindName {
    type Error = Reason;

    fn try_from(name: &str) -> Result<Self, Reason> {
        name.parse().map(KindName).map_err(|_| Reason::UnknownType)
    }
}

/// A `"null"`: the name of a [`NullMode`].
#[derive(Deserialize)]
#[serde(try_from = "&str")]
struct NullName(NullMode);

impl TryFrom<&str> for NullName {
    type Error = Reason;

    fn try_from(name: &str) -> Result<Self, Reason> {
        match name {
            "sealed" => Ok(NullName(NullMode::Sealed)),
            "sql" => Ok(NullName(NullMode::Sql)),
            _ => Err(Reason::UnknownNull),
        }
    }
}

/// The parser's refusal of a plan the frame reader refused: the field from
/// the error's path, and the reason from where in the field it happened,
/// or from the reason a field's own rule gave.
fn plan_refusal(error: &recipher_frame::serde::Error, frame: &[u8]) -> Error {
    use recipher_frame::serde::PathSegment::{Entry, Key};

    let path = error.path();
    // A plan's keys are the host's, so the adapter places an error under one
    // by its position, never its text; the field is read back from the
    // frame that was refused.
    let field = match path.first() {
        Some(Entry(position)) => entry_key(frame, *position),
        _ => None,
    };
    let Some(field) = field else {
        // The error is at the root of the plan. Either the bytes are not
        // one frame, or the frame is not an object.
        return match Frame::parse(frame) {
            Err(_) => Error::bad_plan(Reason::NotAFrame),
            Ok(root) => Error::Plan {
                field: None,
                reason: Reason::NotAnObject,
                found: Some(Found::of_frame(root)),
            },
        };
    };
    let field = &field;
    if field == CONTEXT_FIELD {
        return Error::bad_plan(Reason::ContextField);
    }
    if field == BIND {
        return Error::bad_plan(Reason::Bind);
    }
    let reason = match path.get(1) {
        Some(Key(key)) if key == "context" => {
            return Error::bad_context(Reason::ContextKind).in_field(field)
        }
        Some(Key(key)) if key == "outputs" && path.len() == 2 => Reason::OutputsNotList,
        Some(Key(key)) if key == "outputs" => Reason::UnknownOutput,
        Some(Key(key)) if key == "target" => Reason::InvalidTarget,
        Some(Key(key)) if key == "null" => Reason::UnknownNull,
        // `"type"`: the one other key a spec reads, and so the only other
        // key an error inside a spec's value is placed under (an unknown
        // key is never on the path).
        Some(_) => Reason::UnknownType,
        // The error is at the field spec itself. There are three possible
        // causes: the spec is not an object, the spec has a key that a spec
        // does not take, or the spec has no context. The code decides
        // between them from the kind of the spec and from its keys. The
        // code does not read the text of the error, so a change to that
        // text cannot change the reason.
        //
        // An object with only known keys must lack its context, because
        // nothing else fails at this level:
        // - An error in the value under a key is reported under that key.
        // - A frame never contains a repeated key.
        // - The rule that a spec has outputs or a target is checked after
        //   parsing.
        None => match Frame::parse(frame)
            .ok()
            .and_then(|root| Found::of_entry(root, field))
        {
            Some((Found::Kind(ValueKind::Object), keys)) => {
                if keys.iter().any(|key| !SPEC_KEYS.contains(&key.as_str())) {
                    Reason::UnknownKey
                } else {
                    Reason::MissingContext
                }
            }
            found => {
                return Error::Plan {
                    field: Some(field.clone()),
                    reason: Reason::NotAnObject,
                    found: found.map(|(found, _)| found),
                }
            }
        },
    };
    Error::bad_plan(reason).in_field(field)
}

/// Encrypt a record — or a batch of records — per a plan.
///
/// `source` is a map of `{ field: value }` (one record), or a sequence of
/// such maps (a batch), described by any source ([`Encrypt`]): a
/// [`OwnedFrame`] or a transport frame a binding was handed. Every plan
/// field must be present in each record, and every record field must be
/// named by the plan — silently dropping a field on either side would lose
/// data or index nothing.
///
/// The source is walked once, and each field's value written into a
/// [`OwnedFrame`] of its own, which is all the engine keeps of it. It is
/// checked here, with no cipher: that is [`check_source`], and it is where
/// [`Error::Source`] comes from. What
/// comes back is the plan's [`Pending`], with every term
/// derived and every key request queued and nothing sent: one batched
/// `generate_keys` for every ciphertext leaf of every row when it is
/// awaited, however many rows and fields there are. Its failure is the
/// engine's [`Error`](crate::Error).
///
/// The result is per record a map of `field → { output-key → node }` (see
/// the [module docs](self#the-stored-record-is-wire-format)): `"c"` first,
/// then each term in the order the plan named its indexes. A batch is a
/// sequence of such maps.
///
/// # Examples
///
/// ```
/// use stack_encrypt::dynamic::{record, frame::OwnedFrame};
/// use stack_encrypt::{AsProtectedRef, StackCipher};
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // With no `.kms(..)`, the cipher uses ZeroKMS. It reads credentials from
/// // the environment, or from the profile that `npx stash auth login` writes.
/// let cipher = StackCipher::builder()
/// #     .kms(stack_encrypt::kms::FakeDataKeySource::new())
///     .init()
///     .await?;
/// let keyset = cipher.default_keyset();
///
/// // Seal `age` under users/age with an equality term beside it.
/// let declaration = recipher_frame::serde::to_vec(&serde_json::json!({
///     "age": { "context": ["users", "age"], "outputs": ["c", "eq"], "type": "uint32" },
/// }))?;
/// let plan = record::plan(declaration.as_protected_ref())?;
///
/// // The row as a binding hands it over: one transport frame. Here a Rust
/// // map writes it; a binding's codec writes the same bytes.
/// let row = std::collections::BTreeMap::from([("age", 34u32)]);
/// let frame = OwnedFrame::of(&row)?;
/// let sealed = record::encrypt(&keyset, &frame, &plan)?.await?;
///
/// // Only the ciphertext comes back, as the record's frame; the term is
/// // one-way.
/// let opened = record::decrypt(&cipher, sealed, &plan, None)?.await?;
/// assert_eq!(opened.frame(), frame.frame());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
///
/// # Errors
///
/// [`Error::Source`] if the source does not fit the plan — a row that is
/// not an object, a field the plan does not name or one it names that the
/// row lacks, or a value of another kind than its field declares, which is
/// how a value no term is defined for is refused: every indexed field
/// declares its kind and the kind check comes first. Decided here, before
/// the pending exists. A failure of the pending itself is the engine's.
///
/// A plan with a target field needs the resolver that built it:
/// [`encrypt_with`]. This runs under [`NoTargets`], so such a plan is
/// refused ([`Error::Target`]).
pub fn encrypt<'a, K: 'static>(
    cipher: &'a KeysetCipher<'_, K>,
    source: impl Encrypt,
    plan: &Plan,
) -> Result<Pending<'a, StackCipherText, K>, Error> {
    encrypt_with(cipher, source, plan, &NoTargets)
}

/// [`encrypt`], running each target field's EQL type through `resolver`:
/// the type's own plan yields a [`Pending`] that is zipped into the
/// record's, so a record with target fields is still one ZeroKMS request.
/// A target field's value rides under [`EQL_KEY`] in the result.
///
/// This builds a [`Planned`] record and runs its lowering: the stored row
/// is the one [`Planned::with_resolver`] encrypts to with no caller
/// context, given the same resolver by value. That entry point takes an
/// owned `R: TargetResolver`; this borrows any resolver, a
/// `dyn TargetResolver` included. A refusal of the input also comes back
/// at another place: here, as the dynamic [`Error`], before the pending
/// exists, where the owned entry point fails its pending with it.
///
/// # Errors
///
/// As [`encrypt`], plus [`Error::Target`] for a target value of another
/// kind than the type takes, or a name the resolver refuses.
pub fn encrypt_with<'a, K: 'static>(
    cipher: &'a KeysetCipher<'_, K>,
    source: impl Encrypt,
    plan: &Plan,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<Pending<'a, StackCipherText, K>, Error> {
    Planned::with_resolver(plan, source, resolver).run_encrypt(cipher)
}

/// Derive the EQL query value of one target field for one plaintext: the
/// operand that matches stored values of the field, as JSON bytes, through
/// the type's own query plan. It runs under the field's label, then the
/// plan's scopes, and under no binding. A query derives no data key, so the pending
/// settles without I/O; it is a [`Pending`] all the same, for one shape at
/// the call site.
///
/// `index` is the type's index that answers the query's operator, handed to
/// the resolver ([`TargetResolver::query`]): a type whose query carries only
/// the term its operator reads derives that index's term alone.
/// [`query_term`](super::query_term()) passes the index
/// [`Op::answered_by`](super::Op::answered_by) picks.
///
/// # Errors
///
/// [`Error::Plan`] if the plan has no field `field` or it is not a target
/// field (a term of an indexed field is [`super::term`](super::term()));
/// [`Error::Source`] for a value of another kind than the field declares;
/// [`Error::Target`] for what the resolver refuses.
pub fn query<'a, K: 'static>(
    cipher: &'a KeysetCipher<'_, K>,
    plan: &Plan,
    field: &str,
    index: &IndexSpec,
    value: impl Encrypt,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<Pending<'a, Vec<u8>, K>, Error> {
    let field = plan
        .fields
        .iter()
        .find(|candidate| candidate.name == field)
        .ok_or_else(|| Error::bad_plan(Reason::NoSuchField).in_field(field))?;
    let name = field
        .target()
        .ok_or_else(|| Error::bad_plan(Reason::NotATarget).in_field(&field.name))?;
    let value = OwnedFrame::of(value)
        .map_err(|_| Error::bad_source(Reason::FieldType).in_field(&field.name))?;
    // A null is queried by the term a field that seals its nulls stores
    // beside each (#1298), through the type's equality index alone.
    let value = if value.frame().is_null() {
        if field.null != Some(NullMode::Sealed) || *index != IndexSpec::Equality {
            return Err(Error::bad_source(Reason::NullQuery).in_field(&field.name));
        }
        value
    } else {
        check_field(value, field)?
    };
    resolver
        .query(
            name,
            index,
            cipher,
            field.label(),
            &plan.scopes(),
            value.frame(),
        )
        .map_err(|error| Error::Target(name_target(error, &field.name)))
}

/// A resolver's refusal, with the field named where the resolver could not
/// name it: a resolver sees a type and a label, the lowering knows the
/// field.
pub(super) fn name_target(error: TargetError, field: &str) -> TargetError {
    match error {
        TargetError::Column { label, reason, .. } => TargetError::Column {
            name: field.to_owned(),
            label,
            reason,
        },
        TargetError::Plaintext {
            target,
            expected,
            found,
            ..
        } => TargetError::Plaintext {
            name: field.to_owned(),
            target,
            expected,
            found,
        },
        TargetError::Stored { target, reason, .. } => TargetError::Stored {
            name: field.to_owned(),
            target,
            reason,
        },
        TargetError::Json { target, reason, .. } => TargetError::Json {
            name: field.to_owned(),
            target,
            reason,
        },
        other => other,
    }
}

/// Decrypt a record — or a batch — produced by [`encrypt`] under the same
/// plan.
///
/// Only the `"c"` and `"passthrough"` outputs participate: terms are
/// one-way. The stored tree is checked and read here, with no cipher: that
/// is [`check_record`], and it is where [`Error::Record`] comes from. What
/// comes back is the plan's opener as a [`Pending`]: one batched
/// `retrieve_keys` for every ciphertext leaf when it is awaited and, when
/// opening through a reference to the client, one per keyset the leaves were sealed
/// under. Its value is one [`OwnedFrame`]: a map per record holding the
/// plan's fields that come back, in plan order, or a sequence of them for a
/// batch. Each field opens straight into a frame of its own, which is walked
/// into its entry of the record's frame and wiped; no value tree holds the
/// plaintext.
///
/// A passthrough field comes back exactly as the store holds it, beside the
/// decrypted fields in the same map. It is not authenticated: anyone who can
/// write to the store can change it, and `decrypt` does not detect the
/// change. The fields a plan seals (`"c"`) are checked, and so, in effect, is
/// a plan's [context field](Plan::with_context_field), although it too is
/// stored as a passthrough: every other field was sealed under it, so a
/// changed context field either fails [`Error::ContextMismatch`](crate::Error::ContextMismatch)
/// against `expected` or leaves the sealed fields unable to open.
///
/// `expected` is the context the caller expects, for a plan with a
/// [context field](Plan::with_context_field). Each record's stored context field is
/// checked against it before any key is requested, and a record that
/// names another context fails the pending with
/// [`Error::ContextMismatch`](crate::Error::ContextMismatch). `None`
/// opens each record under whatever context it stores. For a plan with a
/// context of its own there is nothing to expect: `Some` is refused with
/// [`PlanError::TwoContextSources`](crate::PlanError::TwoContextSources).
///
/// # Errors
///
/// [`Error::Record`] if the stored tree does not fit the plan, decided
/// here. A failure of the pending is the engine's: a wrong context, a wrong
/// key, a tampered ciphertext, a leaf from a keyset other than the one a
/// keyset reference names ([`Error::ForeignKeyset`](crate::Error::ForeignKeyset),
/// before any key is retrieved), a stored context field that is not the
/// one expected ([`Error::ContextMismatch`](crate::Error::ContextMismatch),
/// likewise before any key is retrieved), or a typed field that opens to a
/// value of another kind than it declares
/// ([`PlanError::FieldType`](crate::PlanError::FieldType) — the type tag
/// is inside the AEAD envelope, so only opening can see it).
///
/// A plan with a target field needs the resolver that built it:
/// [`decrypt_with`]. This runs under [`NoTargets`], so such a plan is
/// refused ([`Error::Target`]).
pub fn decrypt<'a, K: 'static>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    record: StackCipherText,
    plan: &Plan,
    expected: Option<Label>,
) -> Result<Pending<'a, OwnedFrame, K>, Error> {
    decrypt_with(cipher_ref, record, plan, expected, &NoTargets)
}

/// [`decrypt`], opening each target field's EQL value (the [`EQL_KEY`]
/// node) through `resolver`: the type's own decryption, under the field's
/// column, zipped into the record's pending and confined to the caller's
/// keyset as every other leaf is.
///
/// This builds a [`Planned`] stored row and runs its lowering, and
/// `expected` is checked as [`decrypt`] describes. The values are the ones
/// `Planned<Plan, StackCipherText, R>` decrypts to with no caller context,
/// given the same resolver by value. That entry point opens the row in a
/// closure the cipher runs later, so it takes an owned
/// `R: TargetResolver + Send + Sync + 'static`; this runs the resolver
/// before it returns, so it borrows any resolver, a `dyn TargetResolver`
/// included. A refusal of the stored tree comes back here, as the dynamic
/// [`Error`], before the pending exists.
///
/// # Errors
///
/// As [`decrypt`], plus [`Error::Target`] for a stored value that is not
/// the type, or a name the resolver refuses.
pub fn decrypt_with<'a, K: 'static>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    record: StackCipherText,
    plan: &Plan,
    expected: Option<Label>,
    resolver: &(impl TargetResolver + ?Sized),
) -> Result<Pending<'a, OwnedFrame, K>, Error> {
    Planned::with_resolver(plan, record, resolver).run_decrypt(cipher_ref, expected)
}

/// Check a source against a plan without encrypting it — everything
/// [`encrypt`] checks before it builds its pending.
///
/// A binding runs this at its boundary so a malformed call fails the same
/// way whether or not a cipher is available, and never costs a keyset load.
/// It is the same conversion [`encrypt`] runs, followed by the lowered
/// plan's own check of the value, so the two cannot disagree on what is
/// malformed.
///
/// # Errors
///
/// As [`encrypt`], minus the cipher.
pub fn check_source(source: impl Encrypt, plan: &Plan) -> Result<(), Error> {
    let rows = source_rows(source, plan)?;
    let check = |row: &Row| {
        check_values(plan, &row.values, &row.absent).map_err(|error| {
            let (field, reason) = refusal(error);
            Error::Source {
                field,
                reason,
                found: None,
                row: None,
            }
        })
    };
    match &rows {
        Rows::One(row) => check(row),
        Rows::Batch(rows) => rows.iter().try_for_each(check),
    }
}

/// Check a stored record against a plan without opening it — everything
/// [`decrypt`] checks before it builds its pending. See [`check_source`].
///
/// A typed field's declared type is not among them: the type is the sealed
/// leaf's tag, inside the AEAD envelope, so only awaiting [`decrypt`] can
/// check it. A stored context field *is*: it is a passthrough, so the
/// check reads it and compares it with `expected`, as [`decrypt`] does
/// before any key is requested.
///
/// # Errors
///
/// As [`decrypt`], minus the cipher: [`Error::Record`] for a tree that
/// does not fit the plan, including a stored context field that is not
/// text or an `expected` given for a plan with a context of its own, and
/// [`Error::Cipher`] holding
/// [`Error::ContextMismatch`](crate::Error::ContextMismatch) for a stored
/// context that is not the one expected — the same error the pending
/// would fail with.
pub fn check_record(
    record: StackCipherText,
    plan: &Plan,
    expected: Option<&Label>,
) -> Result<(), Error> {
    let rows = record_rows(record, plan)?;
    let check = |row: &StoredRow| {
        check_stored(plan, &row.values, &row.absent)
            .and_then(|()| opening_base(plan, &row.values, expected.cloned()).map(drop))
            .map_err(|error| match error {
                mismatch @ crate::Error::ContextMismatch { .. } => Error::Cipher(mismatch),
                error => {
                    let (field, reason) = refusal(error);
                    Error::Record {
                        field,
                        reason,
                        found: None,
                        row: None,
                    }
                }
            })
    };
    match &rows {
        Rows::One(row) => check(row),
        Rows::Batch(rows) => rows.iter().try_for_each(check),
    }
}

// =============================================================================
// The two trees a record path reads
// =============================================================================

/// A tree that may carry a passthrough or a repeated map key somewhere
/// inside it: a stored ciphertext ([`StackCipherText`]), walked the one way
/// the record rules need. A source value is an [`OwnedFrame`], which holds
/// no repeated key by construction, and is asked for a passthrough
/// directly.
trait RecordTree: Sized {
    /// The error a tree that does not fit its plan reports, for the field
    /// at fault.
    fn misfit(field: &str, reason: Reason) -> Error;

    /// Whether this node is a passthrough.
    fn is_passthrough(&self) -> bool;

    /// The node's children, for a container.
    fn children(&self) -> Children<'_, Self>;
}

/// A node's children.
enum Children<'a, T> {
    Sequence(&'a [T]),
    Map(&'a [(String, T)]),
    None,
}

impl RecordTree for StackCipherText {
    fn misfit(field: &str, reason: Reason) -> Error {
        Error::bad_record(reason).in_field(field)
    }

    fn is_passthrough(&self) -> bool {
        matches!(self, CipherText::Passthrough(_))
    }

    // Exhaustive, so a variant added to `CipherText` has to say here whether
    // it can hide a passthrough.
    fn children(&self) -> Children<'_, Self> {
        match self {
            CipherText::Sequence(items) => Children::Sequence(items),
            CipherText::Map(entries) => Children::Map(entries),
            CipherText::Passthrough(_)
            | CipherText::Single(_)
            | CipherText::EmptySequence(_)
            | CipherText::EmptyMap(_) => Children::None,
        }
    }
}

/// The rows of a call, as the engine's records: one, or a batch, so the
/// result takes the shape the input had.
pub(super) enum Rows<R> {
    One(R),
    Batch(Vec<R>),
}

/// One source row: the lowered plan's values, each target field's value in
/// plan order, for the resolver, and the fields the row leaves out.
pub(super) struct Row {
    pub(super) values: FieldValues,
    pub(super) targets: Vec<OwnedFrame>,
    pub(super) absent: Absent,
}

/// One stored row: the lowered plan's ciphertexts, each target field's EQL
/// bytes in plan order, for the resolver, and the fields the row leaves
/// out.
pub(super) struct StoredRow {
    pub(super) values: FieldValues,
    pub(super) targets: Vec<Vec<u8>>,
    pub(super) absent: Absent,
}

/// The `"null": "sql"` fields a row leaves out: null in a source, or with
/// no entry in a source or a stored record. Nothing is sealed, derived or
/// opened for them, so a row is run by the plan composed without them
/// (`super::planned::compose`), with the other rows that leave out the same
/// fields.
pub(super) type Absent = BTreeSet<String>;

/// Take the one entry named `name` out of a row, whatever order the row had
/// it in. `None` if the row has no such entry — or has it twice: the maps
/// this is used on (a row, a field's output map) are stripped here and never
/// reach the cipher's own duplicate-key refusal, so a first-match take would
/// quietly pick one of two `"c"` nodes for a field, and an attacker with
/// write access to the stored tree could append a stale-but-valid
/// ciphertext beside the current one and have it chosen.
fn take<T>(row: &mut Vec<(String, T)>, name: &str) -> Option<(String, T)> {
    let mut matches = row.iter().enumerate().filter(|(_, (n, _))| n == name);
    let (at, _) = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(row.swap_remove(at))
}

/// Why [`take`] found no single `name` in `entries`: `repeated` if the key
/// is there more than once, `missing` if it is not there at all. Read before
/// anything is taken, so the count is the row's own.
fn absence<T>(entries: &[(String, T)], name: &str, missing: Reason, repeated: Reason) -> Reason {
    if entries.iter().any(|(key, _)| key == name) {
        repeated
    } else {
        missing
    }
}

/// Whether no key in `entries` repeats.
fn keys_are_unique<T>(entries: &[(String, T)]) -> bool {
    let mut seen = std::collections::HashSet::with_capacity(entries.len());
    entries.iter().all(|(key, _)| seen.insert(key.as_str()))
}

/// Reject a tree that contains a passthrough anywhere, or a map with a key
/// given twice anywhere.
///
/// The duplicate-key half keeps the preflight honest. The cipher refuses a
/// repeated key itself — at seal, because a map it cannot open must never
/// be produced, and at open, because a stale entry appended beside the
/// current one *verifies* under the same per-entry AAD — but it does so
/// only once the value reaches it, after the plan check has passed. A
/// `check_source`/`check_record` that let such a tree through would say
/// "well-formed" of a value the operation then refuses, so the walk refuses
/// it here, as the misfit it is.
///
/// The passthrough half is the invariant the
/// [module docs](self#the-stored-record-is-wire-format) call load-bearing:
/// on the encrypt side a passthrough inside a sealed field's value would
/// produce a `"c"` subtree whose bytes verify nothing; on the decrypt side a
/// passthrough under `"c"` would be handed back as if it had been opened.
fn check_tree<T: RecordTree>(tree: &T, field: &str) -> Result<(), Error> {
    if tree.is_passthrough() {
        return Err(T::misfit(field, Reason::Passthrough));
    }
    match tree.children() {
        Children::Sequence(items) => items.iter().try_for_each(|item| check_tree(item, field)),
        Children::Map(entries) => {
            if !keys_are_unique(entries) {
                return Err(T::misfit(field, Reason::RepeatedKey));
            }
            entries
                .iter()
                .try_for_each(|(_, node)| check_tree(node, field))
        }
        Children::None => Ok(()),
    }
}

// =============================================================================
// Encrypt side: the source as the engine's record
// =============================================================================

/// The rows of a record source, each as the [`FieldValues`] the lowered
/// plan runs over, with everything that can be checked without a cipher
/// checked: the source is one object or an array of objects, every plan
/// field is present exactly once in every row and no row carries a field
/// the plan does not name, and each value fits its field ([`check_field`]).
///
/// The source is walked once ([`split_source`]): each field's value is written
/// into an [`OwnedFrame`] of its own as the walk reaches it, and nothing else
/// is copied. A value the frame cannot carry, or that holds a repeated key,
/// is refused naming its field.
pub(super) fn source_rows(source: impl Encrypt, plan: &Plan) -> Result<Rows<Row>, Error> {
    let row = |at: Option<usize>, record: SourceRecord| match record {
        Ok(fields) => source_row(fields, plan),
        Err(found) => Err(Error::Source {
            field: None,
            row: at,
            reason: Reason::NotAnObject,
            found: Some(found),
        }),
    };
    match split_source(source).map_err(split_refusal)? {
        SplitSource::One(one) => Ok(Rows::One(row(None, one)?)),
        SplitSource::Batch(rows) => Ok(Rows::Batch(
            rows.into_iter()
                .enumerate()
                .map(|(at, record)| row(Some(at), record))
                .collect::<Result<Vec<_>, _>>()?,
        )),
    }
}

/// A value of one field as an [`OwnedFrame`] of its own: a copy of a
/// value that the caller keeps. A value that the frame cannot carry is
/// refused, naming the field, as [`source_rows`] refuses it.
///
/// # Errors
///
/// As [`source_rows`] for the field's value.
pub(super) fn owned_field_frame(value: impl Encrypt, name: &str) -> Result<OwnedFrame, Error> {
    OwnedFrame::of(value).map_err(|error| {
        split_refusal(SplitRefusal {
            row: None,
            field: Some(name.to_owned()),
            error,
        })
    })
}

/// The rows of a call that encrypts one field alone. Each value is the
/// field's entry in a row of a plan narrowed to that field
/// ([`Plan::narrowed`]). Each value is moved into its row, not copied.
/// [`source_row`] checks each row, as it checks every row. So a value is
/// read and converted as in a whole row, and its null mode decides what a
/// null stores.
///
/// # Errors
///
/// As [`source_rows`] for the field's values.
pub(super) fn field_rows(values: Rows<OwnedFrame>, plan: &Plan) -> Result<Rows<Row>, Error> {
    let name = &plan.fields.first().ok_or(Error::Internal)?.name;
    let row = |value| source_row(vec![(name.clone(), value)], plan);
    Ok(match values {
        Rows::One(value) => Rows::One(row(value)?),
        Rows::Batch(values) => Rows::Batch(values.into_iter().map(row).collect::<Result<_, _>>()?),
    })
}

/// Converts the error from [`split_source`] into the [`Error`] that the
/// caller gets. The result keeps the field and the row that the split
/// names.
///
/// An error that the source returned becomes [`Error::SourceFailed`], with
/// the source's error as its cause.
///
/// An error from the frame writer becomes [`Error::Source`]. When the
/// split names a field, the reason is:
///
/// - [`Reason::RepeatedKey`] for a map that repeats a key.
/// - [`Reason::FieldType`] for a scalar that its logical type does not
///   allow.
/// - [`Reason::Unframeable`] for anything else. Examples are a value that
///   is nested too deep or is too long for a frame, and a value that the
///   source never wrote.
///
/// When the split names no field, the reason is always
/// [`Reason::Unframeable`], with the row, because the error cannot name
/// the value at fault. That happens in two cases:
///
/// - The source started a row and never wrote it.
/// - The source kept an error from the frame writer and returned it after
///   the field ended.
fn split_refusal(SplitRefusal { row, field, error }: SplitRefusal) -> Error {
    let error = match error {
        FrameWriteError::Source(cause) => return Error::SourceFailed { field, row, cause },
        error => error,
    };
    let reason = match (error, field.is_some()) {
        (FrameWriteError::DuplicateKey, true) => Reason::RepeatedKey,
        (FrameWriteError::Invalid, true) => Reason::FieldType,
        _ => Reason::Unframeable,
    };
    Error::Source {
        field,
        row,
        reason,
        found: None,
    }
}

fn source_row(mut row: Vec<(String, OwnedFrame)>, plan: &Plan) -> Result<Row, Error> {
    let misfit = |field: &str, reason| Error::bad_source(reason).in_field(field);
    let mut values = FieldValues::new();
    let mut targets = Vec::new();
    let mut absent = Absent::new();
    for field in &plan.fields {
        let Some((_, value)) = take(&mut row, &field.name) else {
            let reason = absence(
                &row,
                &field.name,
                Reason::FieldMissing,
                Reason::FieldRepeated,
            );
            if reason == Reason::FieldMissing && field.null == Some(NullMode::Sql) {
                let _ = absent.insert(field.name.clone());
                continue;
            }
            return Err(misfit(&field.name, reason));
        };
        let value = match field.null {
            Some(NullMode::Sql) if value.frame().is_null() => {
                let _ = absent.insert(field.name.clone());
                continue;
            }
            // A null the field seals: as a typed null of its type, as long
            // as a value of it, or as the plain null for a boolean, which
            // is already as long as one. `Plan::build` refuses a sealed
            // null on any other type, and on a field with a term other than
            // equality's, which a null has.
            Some(NullMode::Sealed) if value.frame().is_null() => {
                match field.field_type.and_then(ValueKind::sealed_null) {
                    Some(SealedNull::Typed(ty)) => OwnedFrame::typed_null(ty),
                    _ => value,
                }
            }
            _ => check_field(value, field)?,
        };
        if field.is_target() {
            targets.push(value);
        } else {
            let _ = values.insert(&field.name, value);
        }
    }
    // Every plan field is taken; anything left is a field the plan does not
    // name, which would otherwise be dropped unencrypted.
    if let Some((extra, _)) = row.first() {
        return Err(misfit(extra, Reason::UnknownField));
    }
    Ok(Row {
        values,
        targets,
        absent,
    })
}

/// A source value against its plan field, as the value the field takes: a
/// typed field's value is read as its type, converted when the conversion
/// is exact ([`read`](super::read)); every term output needs a scalar the
/// scheme defines the term for ([`IndexSpec::defines`]); and a ciphertext
/// refuses a passthrough anywhere in the value. An [`OwnedFrame`] holds no
/// repeated key, and is a frame already, so a passthrough output needs
/// nothing more.
///
/// This is where a write meets its field's type, once: every write path
/// (`encrypt`, `encrypt_with`, `check_source`, [`Planned`]) splits its
/// source into rows here, and a target field's query reads its value here
/// too. What comes back is what is sealed: a value already of the type,
/// as it came, or the converted one, with the value it came as wiped.
fn check_field(value: OwnedFrame, field: &FieldPlan) -> Result<OwnedFrame, Error> {
    let misfit = |reason| Error::bad_source(reason).in_field(&field.name);
    let value = match field.field_type {
        Some(declared) => convert(declared, value.frame())
            .map_err(|error| error.in_field(&field.name))?
            .unwrap_or(value),
        None => value,
    };
    let frame = value.frame();
    // A document is read by the engine's rules here, before any key, so a
    // check refuses what encrypt refuses, and no resolver has to. The
    // parse is kept to a check and the document dropped (wiped, as every
    // `JsonPlaintext` is): the resolver parses it again when it seals, so
    // a large document is parsed twice. Deliberate: the check runs before
    // any key or keyset load and needs no resolver, and a resolver takes
    // the field's value as a frame, as it does for every target, so it
    // reads the text it is handed.
    if field.field_type == Some(ValueKind::Json) {
        if let Err(error) = super::read_json(frame) {
            return Err(Error::Target(TargetError::Json {
                name: field.name.clone(),
                target: field.target().unwrap_or_default().to_owned(),
                reason: error.code(),
            }));
        }
    }
    // A target field's value is sealed by the type's own plan, which
    // refuses a passthrough as any ciphertext does.
    let sealed = field.is_target() || field.outputs.contains(&Output::Ciphertext);
    if sealed && frame.has_passthrough() {
        return Err(misfit(Reason::Passthrough));
    }
    for output in &field.outputs {
        if let Output::Term(kind) = output {
            if !kind.defines(frame) {
                return Err(Error::Term {
                    field: Some(field.name.clone()),
                    kind: kind.clone(),
                });
            }
        }
    }
    Ok(value)
}

// =============================================================================
// Output adapters: the engine's record as the stored shape, and back
// =============================================================================

/// What the adapters know of a field once the engine has run.
#[derive(Clone, Debug)]
pub(super) struct FieldShape {
    name: String,
    verb: Verb,
    keys: Vec<&'static str>,
    kind: Option<ValueKind>,
    null: Option<NullMode>,
}

/// A slot of the record the engine built from the plan, at the type the
/// plan's verb produces. A missing or mistyped slot is the engine answering
/// with a shape other than the one it was asked for — a bug here, never the
/// caller's input — so it is [`ResponseShape`](crate::Error::ResponseShape),
/// as a miscounted term list is, and not a plan refusal.
fn slot<T: std::any::Any>(values: &mut FieldValues, name: &str) -> Result<T, crate::Error> {
    values.take(name).map_err(|_| crate::Error::ResponseShape)
}

/// A term as the stored tree carries it: a passthrough byte node.
fn term_node(term: TermBytes) -> Result<StackCipherText, crate::Error> {
    bytes_node(term.into_bytes())
}

/// Bytes as a passthrough node: their frame, in the clear. A term and an
/// EQL value are bytes. Bytes always frame; a frame writer that refuses
/// them anyway is refused as a value vitaminc refuses to encrypt is, with
/// [`Aead`](crate::Error::Aead).
fn bytes_node(bytes: Vec<u8>) -> Result<StackCipherText, crate::Error> {
    let bytes = Protected::new(bytes);
    let frame = vitaminc_aead::to_frame(bytes.risky_ref()).map_err(|_| crate::Error::Aead)?;
    Ok(CipherText::Passthrough(PassthroughFrame(
        frame.risky_unwrap(),
    )))
}

/// A passthrough field's value as its node: its frame, as it is, in the
/// clear (a passthrough is not secret by contract).
fn passthrough_frame(value: Frame<'_>) -> StackCipherText {
    CipherText::Passthrough(PassthroughFrame(value.as_bytes().to_vec()))
}

/// The one value a passthrough node carries, in the value model, or `None`
/// if its frame holds something the model does not.
fn passthrough_value(payload: &PassthroughFrame) -> Option<OwnedFrame> {
    OwnedFrame::of(payload.parse().ok()?).ok()
}

/// The bytes a passthrough node carries, if it carries bytes: what a stored
/// EQL value is.
fn passthrough_bytes(payload: &PassthroughFrame) -> Option<Vec<u8>> {
    let frame = Frame::parse(&payload.0).ok()?;
    frame
        .visit(super::term::OneScalar::new(
            |ty: Option<Logical>, value: Physical<'_>| match (ty, value) {
                (None, Physical::Bytes(bytes)) => Ok(bytes.to_vec()),
                _ => Err(None),
            },
        ))
        .ok()
}

/// The record the plan produced, in the stored shape: per field, in plan
/// order, its output map.
pub(super) fn shape_record(
    mut values: FieldValues,
    eql: Vec<Vec<u8>>,
    shape: &[FieldShape],
    absent: &Absent,
) -> Result<StackCipherText, crate::Error> {
    let mut fields = Vec::with_capacity(shape.len());
    let mut eql = eql.into_iter();
    // A field the row leaves out has no entry: nothing was sealed or
    // derived for it, and the host stores SQL `NULL`.
    for field in shape.iter().filter(|field| !absent.contains(&field.name)) {
        let outputs = match field.verb {
            Verb::Target => {
                // The resolver answered one value per target field, in plan
                // order; running short is the engine answering with a
                // different shape than it was asked.
                let value = eql.next().ok_or(crate::Error::ResponseShape)?;
                vec![(EQL_KEY.to_string(), bytes_node(value)?)]
            }
            Verb::Encrypt => {
                let ciphertext: StackCipherText = slot(&mut values, &field.name)?;
                vec![("c".to_string(), ciphertext)]
            }
            Verb::EncryptIndex => {
                let sealed: Encrypted<Vec<TermBytes>> = slot(&mut values, &field.name)?;
                let mut outputs = Vec::with_capacity(1 + field.keys.len());
                outputs.push(("c".to_string(), sealed.ciphertext));
                outputs.extend(keyed_terms(sealed.terms, &field.keys)?);
                outputs
            }
            Verb::Index => keyed_terms(slot(&mut values, &field.name)?, &field.keys)?,
            Verb::Passthrough => {
                let value = take_leaf(&mut values, &field.name)?;
                vec![("passthrough".to_string(), passthrough_frame(value.frame()))]
            }
        };
        fields.push((field.name.clone(), CipherText::Map(outputs)));
    }
    Ok(CipherText::Map(fields))
}

/// Each term under its index key, in the order the plan named the indexes.
/// The counts cannot disagree: both come from the plan's indexes; if they
/// did, the engine answered with a different shape than it was asked.
fn keyed_terms(
    terms: Vec<TermBytes>,
    keys: &[&'static str],
) -> Result<Vec<(String, StackCipherText)>, crate::Error> {
    if terms.len() != keys.len() {
        return Err(crate::Error::ResponseShape);
    }
    keys.iter()
        .zip(terms)
        .map(|(key, term)| Ok(((*key).to_string(), term_node(term)?)))
        .collect()
}

/// The field `name` out of the record, as the value it holds.
fn take_leaf(values: &mut FieldValues, name: &str) -> Result<OwnedFrame, crate::Error> {
    slot::<OwnedFrame>(values, name)
}

/// The record the plan opened: the fields that come back, in plan order,
/// each as the frame it was opened into and checked against its declared
/// kind. The tag is authenticated, so a mismatch is not tampering: the row
/// was sealed as another type than the plan now declares.
pub(super) fn open_record(
    mut values: FieldValues,
    eql: Vec<OwnedFrame>,
    shape: &[FieldShape],
    absent: &Absent,
) -> Result<Vec<(String, OwnedFrame)>, crate::Error> {
    let mut fields = Vec::with_capacity(shape.len());
    let mut eql = eql.into_iter();
    for field in shape.iter().filter(|field| field.verb != Verb::Index) {
        // A field the stored row leaves out was null: it opens as one.
        if absent.contains(&field.name) {
            fields.push((field.name.clone(), OwnedFrame::null()));
            continue;
        }
        let value = if field.verb == Verb::Target {
            eql.next().ok_or(crate::Error::ResponseShape)?
        } else {
            take_leaf(&mut values, &field.name)?
        };
        // A field that stores a null opens one, sealed: a typed null
        // opens as a plain null, as every frame carries one.
        let null = field.null.is_some() && value.frame().is_null();
        if let Some(kind) = field.kind.filter(|_| !null) {
            // The error names the type that the field declares. The error
            // never names the kind that the value decrypted to. That kind
            // was inside the ciphertext, so it is part of the plaintext.
            if !kind.holds(value.frame().kind()) {
                return Err(crate::PlanError::FieldType {
                    field: field.name.clone(),
                    expected: kind.name(),
                }
                .into());
            }
        }
        fields.push((field.name.clone(), value));
    }
    Ok(fields)
}

/// The opened records as one frame: an object per record, its fields in
/// plan order, or an array of them for a batch. Each field's frame is walked
/// straight into its entry of the record's [`FrameWriter`], and dropped,
/// which wipes it; the result is the only copy of the record's plaintext
/// left.
pub(super) fn write_record(
    rows: Rows<Vec<(String, OwnedFrame)>>,
) -> Result<OwnedFrame, crate::Error> {
    fn row<S: MapSink<Error = vitaminc_aead::frame::FrameWriteError>>(
        mut map: S,
        fields: Vec<(String, OwnedFrame)>,
    ) -> Result<S::Ok, vitaminc_aead::frame::FrameWriteError> {
        for (name, value) in fields {
            let _ = value.visit(map.entry(&name)?)?;
        }
        map.end()
    }
    let mut out = vitaminc_protected::Buffer::new();
    let writer = FrameWriter::new(&mut out);
    let written = match rows {
        Rows::One(fields) => writer
            .map(Some(fields.len()))
            .and_then(|map| row(map, fields)),
        Rows::Batch(rows) => writer.seq(Some(rows.len())).and_then(|mut seq| {
            for fields in rows {
                let element = seq.element()?;
                row(element.map(Some(fields.len()))?, fields)?;
            }
            seq.end()
        }),
    };
    // Every field is a frame in the value model and the plan names each
    // field once, so the writer refuses nothing here that was not refused
    // already; one that did would be the engine answering with another
    // shape than it was asked.
    written.map_err(|_| crate::Error::ResponseShape)?;
    OwnedFrame::from_buffer(out).map_err(|_| crate::Error::ResponseShape)
}

// =============================================================================
// Decrypt side: the stored tree as the engine's record
// =============================================================================

/// The rows of a stored record, each as the [`FieldValues`] the lowered
/// plan opens: the tree is one map or a sequence of maps; each sealed field
/// is present exactly once, is a map of outputs with exactly one `"c"`, and
/// that node has no passthrough and no repeated key in it ([`check_tree`]);
/// each passthrough field is present exactly once with exactly one
/// `"passthrough"` node carrying a value of the field's kind. Terms, and
/// entries the plan does not open, are ignored: comparands, not ciphertext.
pub(super) fn record_rows(tree: StackCipherText, plan: &Plan) -> Result<Rows<StoredRow>, Error> {
    let not_an_object = |row, tree: &StackCipherText| Error::Record {
        field: None,
        row,
        reason: Reason::NotAnObject,
        found: Some(stored_kind(tree)),
    };
    match tree {
        CipherText::Map(row) => Ok(Rows::One(record_row(row, plan)?)),
        CipherText::Sequence(items) => Ok(Rows::Batch(
            items
                .into_iter()
                .enumerate()
                .map(|(at, item)| match item {
                    CipherText::Map(row) => record_row(row, plan),
                    other => Err(not_an_object(Some(at), &other)),
                })
                .collect::<Result<Vec<_>, _>>()?,
        )),
        other => Err(not_an_object(None, &other)),
    }
}

/// The stored rows of a call that decrypts one field alone. Each node is
/// the field's entry in a stored row of a plan narrowed to that field
/// ([`Plan::narrowed`]). For `None`, the row has no entry. [`record_row`]
/// checks each row, as it checks every stored row. So a missing node opens
/// as a null only for a `"null": "sql"` field.
///
/// # Errors
///
/// As [`record_rows`] for the field's nodes.
pub(super) fn stored_field_rows(
    nodes: Rows<Option<StackCipherText>>,
    plan: &Plan,
) -> Result<Rows<StoredRow>, Error> {
    let name = &plan.fields.first().ok_or(Error::Internal)?.name;
    let row = |node: Option<StackCipherText>| {
        let entry = node.map(|node| (name.clone(), node));
        record_row(entry.into_iter().collect(), plan)
    };
    Ok(match nodes {
        Rows::One(node) => Rows::One(row(node)?),
        Rows::Batch(nodes) => Rows::Batch(nodes.into_iter().map(row).collect::<Result<_, _>>()?),
    })
}

/// The node of the one field of a record encrypted under a plan narrowed
/// to it. The node is `None` when the record has no entry for the field:
/// a null that the field stores as SQL `NULL`.
///
/// A record of any other shape is the engine answering with another shape
/// than it was asked: [`ResponseShape`](crate::Error::ResponseShape).
pub(super) fn field_node(
    record: StackCipherText,
    name: &str,
) -> Result<Option<StackCipherText>, crate::Error> {
    let CipherText::Map(fields) = record else {
        return Err(crate::Error::ResponseShape);
    };
    let mut fields = fields.into_iter();
    match (fields.next(), fields.next()) {
        (None, _) => Ok(None),
        (Some((key, node)), None) if key == name => Ok(Some(node)),
        _ => Err(crate::Error::ResponseShape),
    }
}

/// The node of the one field of each record of a batch encrypted under a
/// plan narrowed to it, in order, as [`field_node`] reads each.
///
/// Anything but a sequence of records is the engine answering with another
/// shape than it was asked: [`ResponseShape`](crate::Error::ResponseShape).
pub(super) fn field_nodes(
    records: StackCipherText,
    name: &str,
) -> Result<Vec<Option<StackCipherText>>, crate::Error> {
    let CipherText::Sequence(records) = records else {
        return Err(crate::Error::ResponseShape);
    };
    records
        .into_iter()
        .map(|record| field_node(record, name))
        .collect()
}

/// The value of the one field of a record opened under a plan narrowed to
/// it.
///
/// Anything but one record of one field is the engine answering with
/// another shape than it was asked:
/// [`ResponseShape`](crate::Error::ResponseShape).
pub(super) fn field_value(
    rows: Rows<Vec<(String, OwnedFrame)>>,
) -> Result<OwnedFrame, crate::Error> {
    let Rows::One(fields) = rows else {
        return Err(crate::Error::ResponseShape);
    };
    only_value(fields)
}

/// The value of the one field of each record of a batch opened under a
/// plan narrowed to it, in order.
///
/// Anything but a batch of records of one field each is the engine
/// answering with another shape than it was asked:
/// [`ResponseShape`](crate::Error::ResponseShape).
pub(super) fn field_values(
    rows: Rows<Vec<(String, OwnedFrame)>>,
) -> Result<Vec<OwnedFrame>, crate::Error> {
    let Rows::Batch(rows) = rows else {
        return Err(crate::Error::ResponseShape);
    };
    rows.into_iter().map(only_value).collect()
}

/// The value of an opened record of exactly one field.
fn only_value(fields: Vec<(String, OwnedFrame)>) -> Result<OwnedFrame, crate::Error> {
    let mut fields = fields.into_iter();
    match (fields.next(), fields.next()) {
        (Some((_, value)), None) => Ok(value),
        _ => Err(crate::Error::ResponseShape),
    }
}

/// The kind of a stored node, for the error about a node that is not a map
/// of fields.
fn stored_kind(tree: &StackCipherText) -> Found {
    match tree {
        CipherText::Sequence(_) => Found::Kind(ValueKind::Array),
        CipherText::Passthrough(_) => Found::Passthrough,
        CipherText::Map(_) => Found::Kind(ValueKind::Object),
        CipherText::Single(_) | CipherText::EmptySequence(_) | CipherText::EmptyMap(_) => {
            Found::Sealed
        }
    }
}

fn record_row(mut row: Vec<(String, StackCipherText)>, plan: &Plan) -> Result<StoredRow, Error> {
    let mut values = FieldValues::new();
    let mut targets = Vec::new();
    let mut absent = Absent::new();
    for field in plan.fields.iter().filter(|field| field.opens()) {
        let misfit = |reason| StackCipherText::misfit(&field.name, reason);
        let Some((_, node)) = take(&mut row, &field.name) else {
            let reason = absence(
                &row,
                &field.name,
                Reason::FieldMissing,
                Reason::FieldRepeated,
            );
            // A `"null": "sql"` field left out of the record was null when
            // it was stored: it opens as a null.
            if reason == Reason::FieldMissing && field.null == Some(NullMode::Sql) {
                let _ = absent.insert(field.name.clone());
                continue;
            }
            return Err(misfit(reason));
        };
        let CipherText::Map(mut outputs) = node else {
            return Err(misfit(Reason::OutputsNotMap));
        };
        // The one node under `key`, or why there is not exactly one.
        let mut node = |key: &str, missing: Reason| {
            take(&mut outputs, key)
                .map(|(_, node)| node)
                .ok_or_else(|| misfit(absence(&outputs, key, missing, Reason::RepeatedKey)))
        };
        match field.verb() {
            Verb::Target => {
                // The EQL value: a passthrough carrying bytes, exactly once.
                // What it opens to is the type's own decryption's to decide.
                let CipherText::Passthrough(payload) = node(EQL_KEY, Reason::NoEqlNode)? else {
                    return Err(misfit(Reason::NotPassthrough));
                };
                let bytes =
                    passthrough_bytes(&payload).ok_or_else(|| misfit(Reason::NotPassthrough))?;
                targets.push(bytes);
            }
            Verb::Passthrough => {
                let CipherText::Passthrough(payload) =
                    node("passthrough", Reason::NoPassthroughNode)?
                else {
                    return Err(misfit(Reason::NotPassthrough));
                };
                let value =
                    passthrough_value(&payload).ok_or_else(|| misfit(Reason::NotPassthrough))?;
                if field
                    .field_type
                    .is_some_and(|kind| !kind.holds(value.frame().kind()))
                {
                    return Err(misfit(Reason::FieldType));
                }
                let _ = values.insert(&field.name, value);
            }
            Verb::Encrypt | Verb::EncryptIndex | Verb::Index => {
                let ciphertext = node("c", Reason::NoCiphertextNode)?;
                check_tree(&ciphertext, &field.name)?;
                let _ = values.insert(&field.name, ciphertext);
            }
        }
    }
    Ok(StoredRow {
        values,
        targets,
        absent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dynamic::test_frame::Tree;
    use std::borrow::Cow;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vitaminc_protected::AsProtectedRef as _;

    use stack_kms::{
        DataKey, DataKeySource, DataKeyWithTag, FakeDataKeySource, GenerateKeyPayload,
        IdentifiedBy, IndexKey, IndexKeySource, RetrieveKeyPayload, UnverifiedContext,
    };
    use uuid::Uuid;
    use vitaminc_aead::frame::MAX_DEPTH;
    use vitaminc_protected::Controlled;

    use crate::dynamic::term;
    use crate::plan::join;
    use crate::sem::EqualityTerm;
    use crate::target::{ciphertext, indexed, AeadContext, Borrowed, DecryptSource, EncryptTarget};
    use crate::{nonempty, DecryptFrom, EncryptInto, Equality, Indexes, PlanError, StackCipher};

    /// `FakeDataKeySource` with call counters, so the batching contract —
    /// one key request per invocation, none for a refused call — is
    /// asserted rather than trusted.
    #[derive(Default)]
    struct Counting {
        inner: FakeDataKeySource,
        generate_calls: AtomicUsize,
        retrieve_calls: AtomicUsize,
    }

    impl stack_kms::KeySourceKind for Counting {
        type Kind = stack_kms::OwnIdentity;
    }

    impl DataKeySource for Counting {
        async fn generate_keys(
            &self,
            payloads: Vec<GenerateKeyPayload<'_>>,
            keyset_id: Option<Uuid>,
            unverified_context: Option<Cow<'_, UnverifiedContext>>,
        ) -> Result<Vec<DataKeyWithTag>, stack_kms::Error> {
            let _ = self.generate_calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .generate_keys(payloads, keyset_id, unverified_context)
                .await
        }

        async fn retrieve_keys(
            &self,
            payloads: Vec<RetrieveKeyPayload<'_>>,
            keyset_id: Option<Uuid>,
            unverified_context: Option<&UnverifiedContext>,
        ) -> Result<Vec<DataKey>, stack_kms::Error> {
            let _ = self.retrieve_calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .retrieve_keys(payloads, keyset_id, unverified_context)
                .await
        }
    }

    impl IndexKeySource for Counting {
        async fn load_index_key(
            &self,
            keyset_id: Option<IdentifiedBy>,
        ) -> Result<(Uuid, IndexKey), stack_kms::Error> {
            self.inner.load_index_key(keyset_id).await
        }
    }

    async fn cipher() -> StackCipher<Counting> {
        StackCipher::builder()
            .kms(Counting::default())
            .init()
            .await
            .expect("build cipher")
    }

    fn generates(cipher: &StackCipher<Counting>) -> usize {
        cipher.kms().generate_calls.load(Ordering::SeqCst)
    }

    fn retrieves(cipher: &StackCipher<Counting>) -> usize {
        cipher.kms().retrieve_calls.load(Ordering::SeqCst)
    }

    // ---- values, as a binding would decode them ----------------------------

    /// A null inside `depth` nested arrays.
    fn nested(depth: usize) -> Tree {
        (0..depth).fold(Tree::Null, |inner, _| Tree::Array(vec![inner]))
    }

    fn s(value: &str) -> Tree {
        Tree::String(value.into())
    }

    /// The context `value` spells, read from its frame as a binding sends it.
    fn context(value: Tree) -> Result<NonEmpty<ContextPiece<'static>>, Error> {
        crate::dynamic::context(
            crate::dynamic::test_frame::frame_of(&value)
                .as_protected_ref()
                .as_deref(),
        )
    }

    /// The plan `value` spells, read from its frame as a binding sends it.
    fn plan(value: Tree) -> Result<Plan, Error> {
        super::plan(
            crate::dynamic::test_frame::frame_of(&value)
                .as_protected_ref()
                .as_deref(),
        )
    }

    /// [`plan`], under `resolver`.
    fn plan_with(value: Tree, resolver: &(impl TargetResolver + ?Sized)) -> Result<Plan, Error> {
        super::plan_with(
            crate::dynamic::test_frame::frame_of(&value)
                .as_protected_ref()
                .as_deref(),
            resolver,
        )
    }

    fn obj(entries: Vec<(&str, Tree)>) -> Tree {
        Tree::Object(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    fn strings(items: &[&str]) -> Tree {
        Tree::Array(items.iter().map(|item| s(item)).collect())
    }

    /// The label `users/<field>`, as a binding spells a column.
    fn label(field: &str) -> Tree {
        strings(&["users", field])
    }

    fn spec(context: Tree, outputs: &[&str]) -> Tree {
        obj(vec![("context", context), ("outputs", strings(outputs))])
    }

    fn typed(context: Tree, outputs: &[&str], ty: &str) -> Tree {
        obj(vec![
            ("context", context),
            ("outputs", strings(outputs)),
            ("type", s(ty)),
        ])
    }

    /// The plan most tests share: `age` sealed and indexed for equality and
    /// order under `users/age`; `email` sealed alone under `users/email`;
    /// `nick` indexed for match only, never sealed; `id` carried through.
    fn plan_value() -> Tree {
        obj(vec![
            ("age", typed(label("age"), &["c", "eq", "ore"], "uint32")),
            ("email", spec(label("email"), &["c"])),
            ("nick", typed(label("nick"), &["match"], "string")),
            ("id", spec(label("id"), &["passthrough"])),
        ])
    }

    fn the_plan() -> Plan {
        plan(plan_value()).expect("the shared plan parses")
    }

    fn row(age: u32) -> Tree {
        obj(vec![
            ("age", Tree::UInt32(age)),
            ("email", s("a@x")),
            ("nick", s("al smith")),
            ("id", Tree::UInt64(7)),
        ])
    }

    // ---- running the lowering ---------------------------------------------

    async fn seal(
        keyset: &KeysetCipher<'_, Counting>,
        source: Tree,
        plan: &Plan,
    ) -> StackCipherText {
        encrypt(keyset, source, plan)
            .expect("the source fits the plan")
            .await
            .expect("encrypt")
    }

    async fn open(cipher: &StackCipher<Counting>, record: StackCipherText, plan: &Plan) -> Tree {
        decrypt(cipher, record, plan, None)
            .expect("the record fits the plan")
            .await
            .expect("decrypt")
            .tree()
    }

    // ---- reading results back -----------------------------------------------

    fn map(tree: StackCipherText) -> Vec<(String, StackCipherText)> {
        match tree {
            CipherText::Map(entries) => entries,
            _ => panic!("expected a map node"),
        }
    }

    fn sequence(tree: StackCipherText) -> Vec<StackCipherText> {
        match tree {
            CipherText::Sequence(items) => items,
            _ => panic!("expected a sequence node"),
        }
    }

    /// A value as a tree to compare: an opened record is a frame, and reads
    /// back as the value it holds.
    trait AsTree {
        fn tree(self) -> Tree;
    }

    impl AsTree for Tree {
        fn tree(self) -> Tree {
            self
        }
    }

    impl AsTree for OwnedFrame {
        fn tree(self) -> Tree {
            Tree::from_frame(self.frame().as_bytes()).expect("a value")
        }
    }

    /// The value a passthrough node carries, as a tree to compare.
    fn passthrough_tree(payload: &PassthroughFrame) -> Option<Tree> {
        Tree::from_frame(&payload.0).ok()
    }

    fn object(value: impl AsTree) -> Vec<(String, Tree)> {
        match value.tree() {
            Tree::Object(entries) => entries,
            _ => panic!("expected an object"),
        }
    }

    fn array(value: impl AsTree) -> Vec<Tree> {
        match value.tree() {
            Tree::Array(items) => items,
            _ => panic!("expected an array"),
        }
    }

    fn keys<T>(entries: &[(String, T)]) -> Vec<&str> {
        entries.iter().map(|(k, _)| k.as_str()).collect()
    }

    fn node(entries: &mut Vec<(String, StackCipherText)>, key: &str) -> StackCipherText {
        take(entries, key)
            .unwrap_or_else(|| panic!("no {key} node"))
            .1
    }

    fn term_bytes(node: &StackCipherText) -> Vec<u8> {
        match node {
            CipherText::Passthrough(payload) => match passthrough_tree(payload) {
                Some(Tree::Bytes(bytes)) => bytes,
                _ => panic!("a term rides as a passthrough byte node"),
            },
            _ => panic!("a term rides as a passthrough"),
        }
    }

    fn u32_of(value: &Tree) -> u32 {
        match value {
            Tree::UInt32(v) => *v,
            _ => panic!("expected a u32"),
        }
    }

    fn u64_of(value: &Tree) -> u64 {
        match value {
            Tree::UInt64(v) => *v,
            _ => panic!("expected a u64"),
        }
    }

    fn text_of(value: &Tree) -> String {
        match value {
            Tree::String(s) => s.clone(),
            _ => panic!("expected text"),
        }
    }

    fn forged(value: Tree) -> StackCipherText {
        CipherText::Passthrough(PassthroughFrame(value.to_frame().unwrap().risky_unwrap()))
    }

    fn plan_error(error: crate::Error) -> PlanError {
        match error {
            crate::Error::Plan(error) => error,
            other => panic!("expected a plan error, got {other:?}"),
        }
    }

    /// A table row: what is refused, the value that must be refused, and
    /// the error it must be refused with. `Error` is not `PartialEq`, so the
    /// expectation is a predicate.
    type Refused = (&'static str, Tree, fn(&Error) -> bool);

    /// The adapters read the record the engine built from the plan. A slot
    /// that is missing or of another type than the plan's verb produces is
    /// the engine's shape disagreeing with the plan's — this module's bug —
    /// and is reported as `ResponseShape`, which a binding maps to its
    /// internal status, never as a plan refusal the caller is told to fix.
    #[test]
    fn a_slot_the_engine_did_not_produce_is_a_response_shape_error() {
        let shape = the_plan().shape();
        let empty = FieldValues::new();
        assert!(
            matches!(
                shape_record(empty, Vec::new(), &shape, &Absent::new()),
                Err(crate::Error::ResponseShape)
            ),
            "a missing slot on the encrypt side"
        );
        let mut wrong = FieldValues::new();
        let _ = wrong.insert("age", 34u32);
        assert!(
            matches!(
                shape_record(wrong, Vec::new(), &shape, &Absent::new()),
                Err(crate::Error::ResponseShape)
            ),
            "a mistyped slot on the encrypt side"
        );
        let mut wrong = FieldValues::new();
        let _ = wrong.insert("age", 34u32);
        assert!(
            matches!(
                open_record(wrong, Vec::new(), &shape, &Absent::new()),
                Err(crate::Error::ResponseShape)
            ),
            "a mistyped slot on the decrypt side"
        );
        assert!(
            matches!(
                open_record(FieldValues::new(), Vec::new(), &shape, &Absent::new()),
                Err(crate::Error::ResponseShape)
            ),
            "a missing slot on the decrypt side"
        );
    }

    mod given_a_plan_value {
        use super::*;

        /// A spec, or its match options, sent as an array is refused as
        /// not an object: the frame reads a struct only from an object,
        /// never by position.
        #[test]
        /// A plan that declares more fields than its frame holds is refused
        /// when they run out, without reserving room for the count it declared:
        /// four billion fields would abort the guest on allocation.
        fn a_plan_that_declares_more_fields_than_it_holds_is_refused() {
            let mut bytes = vec![vitaminc_aead::frame::OBJECT];
            bytes.extend_from_slice(&u32::MAX.to_le_bytes());
            assert!(crate::dynamic::record::plan(
                Protected::new(bytes.to_vec()).as_protected_ref().as_deref()
            )
            .is_err());
        }

        #[test]
        fn a_spec_or_its_options_sent_as_an_array_is_not_an_object() {
            let as_array = Tree::Array(vec![
                Tree::Array(vec![s("users"), s("age")]),
                strings(&["ciphertext"]),
            ]);
            for spec in [as_array, Tree::Array(vec![Tree::Null])] {
                let error = plan(obj(vec![("age", spec)])).expect_err("refused");
                assert_eq!(error.field(), Some("age"), "{error}");
                assert_eq!(error.reason(), Some(Reason::NotAnObject), "{error}");
                assert_eq!(
                    error.found(),
                    Some(Found::Kind(ValueKind::Array)),
                    "{error}"
                );
            }
            let positional = obj(vec![(
                "match",
                Tree::Array(vec![
                    s("standard"),
                    Tree::Bool(true),
                    Tree::UInt32(3),
                    Tree::UInt32(256),
                ]),
            )]);
            let spec = obj(vec![
                ("context", Tree::Array(vec![s("users"), s("nick")])),
                ("outputs", Tree::Array(vec![positional])),
            ]);
            let error = plan(obj(vec![("nick", spec)])).expect_err("refused");
            assert_eq!(error.field(), Some("nick"), "{error}");
            assert_eq!(error.reason(), Some(Reason::UnknownOutput), "{error}");
        }

        #[test]
        fn parses_each_field_in_order_with_its_label_and_outputs() {
            let plan = the_plan();
            assert_eq!(
                plan.fields()
                    .iter()
                    .map(FieldPlan::name)
                    .collect::<Vec<_>>(),
                ["age", "email", "nick", "id"],
                "fields keep the plan's order"
            );
            assert_eq!(
                plan.fields()[0].outputs(),
                [
                    Output::Ciphertext,
                    Output::Term(IndexSpec::Equality),
                    Output::Term(IndexSpec::Ore)
                ],
                "outputs keep their spelled order"
            );
            assert_eq!(
                plan.fields()[1].outputs(),
                [Output::Ciphertext],
                "a field can be sealed alone"
            );
            assert_eq!(
                plan.fields()[2].outputs(),
                [Output::Term(IndexSpec::Match(
                    crate::sem::MatchOptions::default()
                ))],
                "a field can be indexed and never sealed"
            );
            assert_eq!(
                plan.fields()[3].outputs(),
                [Output::Passthrough],
                "a field can be carried through"
            );
            assert!(
                plan.fields()[0].has_ciphertext()
                    && plan.fields()[1].has_ciphertext()
                    && !plan.fields()[2].has_ciphertext()
                    && !plan.fields()[3].has_ciphertext(),
                "has_ciphertext follows the outputs"
            );
            assert_eq!(
                plan.label().expect("a plan context").to_string(),
                "users",
                "the plan's one context"
            );
            assert!(plan.extension().is_empty(), "no extension was spelled");
            assert_eq!(
                plan.fields()[1].label().to_string(),
                "users/email",
                "a field's label is the one its spec spelled"
            );
            assert_eq!(plan.fields()[1].identity(), "email");
            assert_eq!(
                plan.fields()[1].context(),
                &context(label("email")).expect("context"),
                "a field's context is the one its spec spelled, read by `context`"
            );
        }

        /// A field's context is its label, optionally extended, and nothing
        /// else: what a fields plan can give a field. The shapes refused here
        /// are contexts (`dynamic::context` reads them) that no field of a
        /// record can have.
        #[test]
        fn refuses_a_field_context_that_is_not_a_label() {
            // The text, one-segment, malformed-segment and nested-extension
            // shapes are shared declaration cases (`context-bare-label`,
            // `context-one-segment`, `context-segment-slash`,
            // `context-segment-digit`, `context-nested-extension`); these
            // are the shapes the corpus's JSON projection cannot spell.
            let refused = [
                ("an integer", Tree::UInt64(7)),
                ("bytes", Tree::Bytes(b"users".to_vec())),
                (
                    "a one-segment label, extended",
                    Tree::Array(vec![s("users"), Tree::UInt64(7)]),
                ),
            ];
            for (what, context) in refused {
                let result = plan(obj(vec![("age", spec(context, &["c"]))]));
                assert!(
                    matches!(result, Err(Error::Plan { .. })),
                    "{what}: {result:?}"
                );
            }
        }

        /// Every field sits under the plan's one context and carries the one
        /// extension, so two fields that disagree are not one plan.
        #[test]
        fn refuses_fields_under_different_contexts_or_extensions() {
            let parsed = plan(obj(vec![
                ("age", spec(label("age"), &["c"])),
                ("total", spec(strings(&["orders", "total"]), &["c"])),
            ]));
            assert!(
                matches!(parsed, Err(Error::Plan { .. })),
                "two contexts: {parsed:?}"
            );
            let parsed = plan(obj(vec![
                (
                    "age",
                    spec(Tree::Array(vec![label("age"), Tree::UInt64(7)]), &["c"]),
                ),
                ("email", spec(label("email"), &["c"])),
            ]));
            assert!(
                matches!(parsed, Err(Error::Plan { .. })),
                "one field extended, one not: {parsed:?}"
            );
            let parsed = plan(obj(vec![
                (
                    "age",
                    spec(Tree::Array(vec![label("age"), Tree::UInt64(7)]), &["c"]),
                ),
                (
                    "email",
                    spec(Tree::Array(vec![label("email"), Tree::UInt64(8)]), &["c"]),
                ),
            ]));
            assert!(
                matches!(parsed, Err(Error::Plan { .. })),
                "two extensions: {parsed:?}"
            );
            // The same prefix spelled deeper is still one context.
            let parsed = plan(obj(vec![
                ("age", spec(strings(&["app", "users", "age"]), &["c"])),
                ("email", spec(strings(&["app", "users", "email"]), &["c"])),
            ]))
            .expect("one two-segment context");
            assert_eq!(
                parsed.label().expect("a plan context").to_string(),
                "app/users"
            );
        }

        /// Two sealed fields keyed under one identity would have one context
        /// and interchangeable terms, so the plan refuses it.
        #[test]
        fn refuses_two_fields_keyed_under_one_identity() {
            let parsed = plan(obj(vec![
                ("mail", typed(label("email"), &["c", "eq"], "string")),
                ("mail2", typed(label("email"), &["c", "eq"], "string")),
            ]));
            assert!(
                matches!(
                    &parsed,
                    Err(Error::Plan { field: Some(field), reason: Reason::SharedIdentity, .. })
                        if field == "mail2"
                ),
                "the later field is named: {parsed:?}"
            );
            // Two passthrough fields key nothing, so they may share a label,
            // and a passthrough may share a sealed field's: the lowering seals
            // nothing under the passthrough's.
            let parsed = plan(obj(vec![
                ("a", spec(label("meta"), &["passthrough"])),
                ("b", spec(label("meta"), &["passthrough"])),
            ]));
            assert!(parsed.is_ok(), "{parsed:?}");
            let parsed = plan(obj(vec![
                ("mail", typed(label("email"), &["c", "eq"], "string")),
                ("mail_copy", spec(label("email"), &["passthrough"])),
            ]));
            assert!(parsed.is_ok(), "{parsed:?}");
            // An indexed field keys its terms, so it shares with no sealed one.
            let parsed = plan(obj(vec![
                ("mail", typed(label("email"), &["c"], "string")),
                ("mail_eq", typed(label("email"), &["eq"], "string")),
            ]));
            assert!(
                matches!(
                    &parsed,
                    Err(Error::Plan { field: Some(field), reason: Reason::SharedIdentity, .. })
                        if field == "mail_eq"
                ),
                "{parsed:?}"
            );
        }

        /// A field whose label ends in a segment other than its name is keyed
        /// under that segment: the plan pins its identity.
        #[test]
        fn a_label_whose_last_segment_is_not_the_name_pins_the_identity() {
            let parsed = plan(obj(vec![(
                "nickname",
                spec(strings(&["users", "handle"]), &["c"]),
            )]))
            .expect("parses");
            assert_eq!(parsed.fields()[0].identity(), "handle");
            assert_eq!(parsed.fields()[0].label().to_string(), "users/handle");
            // The lowering seals the field under that label.
            assert_eq!(
                parsed.contexts().expect("lowers").to_string(),
                "nickname\n  context: users / handle\n"
            );
        }

        #[test]
        fn a_field_plan_refuses_no_outputs_and_a_repeated_output() {
            let ctx = context(label("age")).expect("context");
            assert!(
                matches!(
                    FieldPlan::new("age", ctx.clone(), vec![]),
                    Err(Error::Plan { .. })
                ),
                "a field must produce something"
            );
            assert!(
                matches!(
                    FieldPlan::new(
                        "age",
                        ctx.clone(),
                        vec![Output::Term(IndexSpec::Ore), Output::Term(IndexSpec::Ore)]
                    ),
                    Err(Error::Plan { .. })
                ),
                "an output cannot be produced twice under one key"
            );
            assert!(
                matches!(
                    FieldPlan::new(
                        "age",
                        ctx.clone(),
                        vec![Output::Passthrough, Output::Ciphertext]
                    ),
                    Err(Error::Plan { .. })
                ),
                "a passthrough field has no other output"
            );
            assert!(
                FieldPlan::new("age", ctx, vec![Output::Ciphertext]).is_ok(),
                "one output is a plan"
            );
        }

        /// A match index with non-default options is spelled in a plan as
        /// an object, parses to the index carrying them, and still rides
        /// under the `"match"` key; the bare key stays the defaults.
        #[test]
        fn a_match_index_with_options_parses_from_its_object_form() {
            let wide = obj(vec![(
                "match",
                obj(vec![
                    ("tokenizer", s("standard")),
                    ("downcase", Tree::Bool(false)),
                    ("k", Tree::UInt32(6)),
                    ("m", Tree::UInt32(1024)),
                ]),
            )]);
            let plan = plan(obj(vec![(
                "nick",
                obj(vec![
                    ("context", label("nick")),
                    ("outputs", Tree::Array(vec![s("c"), wide])),
                    ("type", s("string")),
                ]),
            )]))
            .expect("parses");
            let options = crate::sem::MatchOptions {
                tokenizer: crate::sem::Tokenizer::Standard,
                downcase: false,
                short_words: false,
                k: 6,
                m: 1024,
            };
            assert_eq!(
                plan.fields()[0].outputs(),
                [Output::Ciphertext, Output::Term(IndexSpec::Match(options))]
            );
            assert_eq!(plan.fields()[0].outputs()[1].key(), "match");
        }

        /// Two match indexes in one field would both ride under `"match"`,
        /// so a field names an output key once whatever the options.
        #[test]
        fn a_field_refuses_two_match_indexes_under_different_options() {
            let wide = obj(vec![("match", obj(vec![("k", Tree::UInt32(6))]))]);
            let parsed = plan(obj(vec![(
                "nick",
                obj(vec![
                    ("context", label("nick")),
                    ("outputs", Tree::Array(vec![s("match"), wide])),
                ]),
            )]));
            assert!(
                matches!(parsed, Err(Error::Plan { .. })),
                "two match outputs are one key twice"
            );
            let ctx = context(label("nick")).expect("context");
            let by_hand = FieldPlan::new(
                "nick",
                ctx,
                vec![
                    Output::Term(IndexSpec::Match(crate::sem::MatchOptions::default())),
                    Output::Term(IndexSpec::Match(crate::sem::MatchOptions {
                        k: 6,
                        ..crate::sem::MatchOptions::default()
                    })),
                ],
            );
            assert!(
                matches!(by_hand, Err(Error::Plan { .. })),
                "and by hand alike"
            );
        }

        /// An output list entry is `"c"`, `"passthrough"` or an index in its
        /// wire form, and nothing else; a malformed match object is a plan
        /// error.
        #[test]
        fn an_output_that_is_not_one_is_refused() {
            for (label_, output) in [
                ("an unknown key", s("cc")),
                ("a number", Tree::UInt32(1)),
                (
                    "an object for the ciphertext",
                    obj(vec![("c", obj(vec![]))]),
                ),
                (
                    "match options out of bounds",
                    obj(vec![("match", obj(vec![("k", Tree::UInt32(2))]))]),
                ),
            ] {
                let parsed = plan(obj(vec![(
                    "nick",
                    obj(vec![
                        ("context", label("nick")),
                        ("outputs", Tree::Array(vec![output])),
                    ]),
                )]));
                assert!(matches!(parsed, Err(Error::Plan { .. })), "{label_}");
            }
            assert_eq!(Output::parse("c"), Some(Output::Ciphertext));
            assert_eq!(Output::parse("passthrough"), Some(Output::Passthrough));
            assert_eq!(Output::parse("ore"), Some(Output::Term(IndexSpec::Ore)));
            assert_eq!(Output::parse("cc"), None);
            assert_eq!(Output::Passthrough.key(), "passthrough");
            assert_eq!(Output::Ciphertext.key(), "c");
        }

        /// The whole-plan rules hold for a plan built by hand, not only for
        /// a parsed one: a hand-built plan reaches the same `encrypt` and
        /// `check_source`, which rely on them.
        #[test]
        fn a_hand_built_plan_refuses_no_fields_and_a_repeated_name() {
            let field = |name: &str| {
                FieldPlan::new(
                    name,
                    context(label(name)).expect("context"),
                    vec![Output::Ciphertext],
                )
                .expect("field")
            };
            assert!(
                matches!(Plan::new(vec![]), Err(Error::Plan { .. })),
                "a plan must have a field"
            );
            assert!(
                matches!(
                    Plan::new(vec![field("age"), field("age")]),
                    Err(Error::Plan { .. })
                ),
                "a field cannot be planned twice"
            );
            let plan = Plan::new(vec![field("age"), field("email")]).expect("a plan");
            assert_eq!(
                plan.fields()
                    .iter()
                    .map(FieldPlan::name)
                    .collect::<Vec<_>>(),
                ["age", "email"],
                "the fields keep the order given"
            );
        }
    }

    /// The refusal names the indexed field that has no type. A typed indexed
    /// field, a sealed-only field and a passthrough field beside it are not
    /// what is refused.
    #[test]
    fn untyped_index_names_the_field_that_has_no_type() {
        let parsed = plan(obj(vec![
            ("age", typed(label("age"), &["c", "eq"], "uint32")),
            ("email", spec(label("email"), &["c"])),
            ("id", spec(label("id"), &["passthrough"])),
            ("nick", spec(label("nick"), &["match"])),
        ]));
        assert!(
            matches!(&parsed, Err(Error::UntypedIndex { field }) if field == "nick"),
            "{parsed:?}"
        );
    }

    /// An indexed field declares its type. A plan whose indexed field has
    /// none is refused when it is built, for every index kind, with no key
    /// request; a field that only seals or only carries its value through
    /// still builds without one, seals and opens.
    #[tokio::test]
    async fn an_indexed_field_without_a_type_is_refused_at_build() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        fn wide() -> Tree {
            crate::dynamic::test_frame::value_of(&IndexSpec::Match(crate::sem::MatchOptions {
                k: 6,
                ..crate::sem::MatchOptions::default()
            }))
        }
        // Each case is refused for the missing type and nothing else: the
        // refusal is the variant that names the field, and the same spec
        // parses once a kind that admits its outputs is declared. (An
        // `Tree` does not clone, so each case builds its outputs twice.)
        type Outputs = fn() -> Vec<Tree>;
        let cases: [(&str, Outputs, &str); 7] = [
            ("equality", || vec![s("c"), s("eq")], "uint32"),
            ("match", || vec![s("c"), s("match")], "string"),
            ("match with options", || vec![s("c"), wide()], "string"),
            ("ore", || vec![s("c"), s("ore")], "uint32"),
            ("ope", || vec![s("c"), s("ope")], "uint32"),
            ("an index alone", || vec![s("eq")], "uint32"),
            (
                "several indexes",
                || vec![s("c"), s("eq"), s("ore")],
                "uint32",
            ),
        ];
        for (what, outputs, kind) in cases {
            let parse = |ty: Option<&str>| {
                let mut spec = vec![
                    ("context", label("age")),
                    ("outputs", Tree::Array(outputs())),
                ];
                spec.extend(ty.map(|ty| ("type", s(ty))));
                plan(obj(vec![("age", obj(spec))]))
            };
            let refused = parse(None);
            assert!(
                matches!(&refused, Err(Error::UntypedIndex { field }) if field == "age"),
                "{what} with no type: {refused:?}"
            );
            assert!(
                parse(Some(kind)).is_ok(),
                "{what} typed {kind} is the same spec, accepted"
            );
        }
        // By hand alike: the rule is the plan's, not the parser's.
        let field = FieldPlan::new(
            "age",
            context(label("age")).expect("context"),
            vec![Output::Ciphertext, Output::Term(IndexSpec::Equality)],
        )
        .expect("a field plan");
        assert!(
            matches!(Plan::new(vec![field.clone()]), Err(Error::UntypedIndex { field }) if field == "age"),
            "an indexed field plan with no type does not make a plan"
        );
        let typed_field = field.with_type(ValueKind::UInt32).expect("admits equality");
        assert!(Plan::new(vec![typed_field]).is_ok());

        let untyped = plan(obj(vec![
            ("notes", spec(label("notes"), &["c"])),
            ("id", spec(label("id"), &["passthrough"])),
        ]))
        .expect("a sealed-only and a passthrough field need no type");
        let sealed = seal(
            &keyset,
            obj(vec![("notes", s("hi")), ("id", Tree::UInt64(7))]),
            &untyped,
        )
        .await;
        let opened = object(open(&cipher, sealed, &untyped).await);
        assert_eq!(text_of(&opened[0].1), "hi");
        assert_eq!(u64_of(&opened[1].1), 7);
        assert_eq!(
            generates(&cipher),
            1,
            "one key request, for the one sealed field"
        );
    }

    mod given_a_source_that_does_not_fit_the_plan {
        use super::*;

        /// `check_source` is the conversion `encrypt` runs, so a binding's
        /// boundary rejection and the operation's are the same error — and
        /// neither costs a key request. A missing field, a field the plan
        /// does not name and a value of another kind are shared runtime
        /// cases (`required-missing`, `unknown-field`, `required-wrong-width`
        /// and their late-row forms); the shapes here are the ones the
        /// corpus's host projection cannot build.
        #[tokio::test]
        async fn encrypt_and_check_source_refuse_it_alike_with_no_key_request() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();
            let mut with_passthrough_in_a_list = object(row(1));
            with_passthrough_in_a_list[1].1 =
                Tree::Array(vec![s("a@x"), Tree::Passthrough(Box::new(s("b@x")))]);
            let cases: Vec<Refused> = vec![
                ("a source that is not an object", Tree::UInt32(1), |e| {
                    matches!(e, Error::Source { .. })
                }),
                (
                    "a batch with an item that is not an object",
                    Tree::Array(vec![row(1), Tree::UInt32(2)]),
                    |e| matches!(e, Error::Source { .. }),
                ),
                (
                    "a row with a field the plan does not name in place of one it does",
                    {
                        let mut entries = object(row(1));
                        entries[3].0 = "extra".to_string();
                        Tree::Object(entries)
                    },
                    |e| matches!(e, Error::Source { .. }),
                ),
                (
                    "a passthrough under a sealed field",
                    {
                        let mut entries = object(row(1));
                        entries[1].1 = Tree::Passthrough(Box::new(s("a@x")));
                        Tree::Object(entries)
                    },
                    |e| matches!(e, Error::Source { .. }),
                ),
                (
                    "a passthrough inside a list under a sealed field",
                    Tree::Object(with_passthrough_in_a_list),
                    |e| matches!(e, Error::Source { .. }),
                ),
                (
                    "a plan field given twice",
                    {
                        let mut entries = object(row(1));
                        let _ = take(&mut entries, "nick");
                        entries.push(("age".to_string(), Tree::UInt32(2)));
                        Tree::Object(entries)
                    },
                    |e| matches!(e, Error::Source { .. }),
                ),
                (
                    "a repeated key inside an object under a sealed field",
                    {
                        let mut entries = object(row(1));
                        entries[1].1 = obj(vec![("k", s("a@x")), ("k", s("b@x"))]);
                        Tree::Object(entries)
                    },
                    |e| matches!(e, Error::Source { .. }),
                ),
                (
                    "a container under an indexed field, which declares a scalar kind",
                    {
                        let mut entries = object(row(1));
                        entries[2].1 = Tree::Array(vec![s("al")]);
                        Tree::Object(entries)
                    },
                    |e| matches!(e, Error::Source { .. }),
                ),
            ];
            for (label_, source, expected) in cases {
                let err = check_source(source, &plan).err();
                assert!(
                    err.as_ref().is_some_and(expected),
                    "{label_}: check_source must refuse it as the right error: {err:?}"
                );
            }
            let mut entries = object(row(1));
            entries[1].1 = Tree::Passthrough(Box::new(s("a@x")));
            let err = encrypt(&keyset, Tree::Object(entries), &plan).err();
            assert!(
                matches!(err, Some(Error::Source { .. })),
                "encrypt refuses a passthrough under a sealed field: {err:?}"
            );
            assert_eq!(
                generates(&cipher),
                0,
                "a refused source costs no key request"
            );
        }

        /// A boolean cannot reach an equality or order index through a
        /// plan: a field declared `bool` is refused when the plan is built,
        /// and a field declared an integer refuses the boolean value as the
        /// wrong kind, before any key request. There is no untyped indexed
        /// field for a boolean to slip through. A float can: vitaminc gives
        /// floats an equality domain.
        #[tokio::test]
        async fn a_boolean_asked_for_a_term_is_refused_at_build_or_as_the_wrong_kind() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            for outputs in [&["c", "eq"], &["c", "ore"], &["c", "ope"]] {
                let as_bool = plan(obj(vec![("flag", typed(label("flag"), outputs, "bool"))]));
                assert!(
                    matches!(as_bool, Err(Error::Plan { .. })),
                    "a boolean has no {outputs:?} term: {as_bool:?}"
                );
            }
            let as_u32 = plan(obj(vec![(
                "flag",
                typed(label("flag"), &["c", "eq"], "uint32"),
            )]))
            .expect("plan");
            let source = obj(vec![("flag", Tree::Bool(true))]);
            let err = encrypt(&keyset, source, &as_u32).err();
            assert!(
                matches!(err, Some(Error::Source { .. })),
                "a boolean is not the declared kind: {err:?}"
            );
            assert!(
                plan(obj(vec![(
                    "score",
                    typed(label("score"), &["c", "eq"], "float64"),
                )]))
                .is_ok(),
                "a float has an equality term"
            );
            assert_eq!(generates(&cipher), 0, "refused before any key request");
        }
    }

    mod given_one_record {
        use super::*;

        #[tokio::test]
        async fn seals_it_from_one_key_request_in_the_stored_shape() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();

            let pending = encrypt(&keyset, row(34), &plan).expect("fits");
            assert_eq!(
                generates(&cipher),
                0,
                "nothing is requested before the await"
            );
            let sealed = pending.await.expect("encrypt");
            assert_eq!(
                generates(&cipher),
                1,
                "every ciphertext leaf seals from one batched key request"
            );

            let mut fields = map(sealed);
            assert_eq!(
                keys(&fields),
                ["age", "email", "nick", "id"],
                "the result holds every plan field, in plan order"
            );
            let mut age = map(node(&mut fields, "age"));
            assert_eq!(
                keys(&age),
                ["c", "eq", "ore"],
                "a field's ciphertext rides first, then its terms in index order"
            );
            assert!(
                !matches!(node(&mut age, "c"), CipherText::Passthrough(_)),
                "the ciphertext is never a passthrough"
            );
            assert_eq!(
                term_bytes(&node(&mut age, "eq")).len(),
                32,
                "an equality term is the raw 32 PRF bytes"
            );
            let email = map(node(&mut fields, "email"));
            assert_eq!(
                keys(&email),
                ["c"],
                "a sealed-only field has just its ciphertext"
            );
            let nick = map(node(&mut fields, "nick"));
            assert_eq!(
                keys(&nick),
                ["match"],
                "an indexed-only field has just its term"
            );
            let mut id = map(node(&mut fields, "id"));
            assert_eq!(keys(&id), ["passthrough"]);
            let CipherText::Passthrough(payload) = node(&mut id, "passthrough") else {
                panic!("a passthrough field rides as a passthrough node");
            };
            assert_eq!(
                u64_of(&passthrough_tree(&payload).expect("a value")),
                7,
                "carrying the value as it is"
            );
        }

        /// The terms a plan lists after the ciphertext ride in the order the
        /// plan named them, whichever order the spec spelled `"c"` in.
        #[tokio::test]
        async fn terms_ride_in_index_order_after_the_ciphertext() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan(obj(vec![(
                "age",
                typed(label("age"), &["ore", "c", "eq"], "uint32"),
            )]))
            .expect("plan");
            let sealed = seal(&keyset, obj(vec![("age", Tree::UInt32(1))]), &plan).await;
            let mut fields = map(sealed);
            let age = map(node(&mut fields, "age"));
            assert_eq!(keys(&age), ["c", "ore", "eq"]);
        }

        // ADR-0004's property, pinned: the ciphertext opens under the plan
        // label and under nothing else, and each term is the standalone
        // derivation under that same label.
        #[tokio::test]
        async fn binds_the_ciphertext_and_every_term_under_the_one_field_label() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();
            let age_ctx = plan.fields()[0].context().clone();
            let nick_ctx = plan.fields()[2].context().clone();

            let mut fields = map(seal(&keyset, row(34), &plan).await);
            let mut age = map(node(&mut fields, "age"));
            let mut nick = map(node(&mut fields, "nick"));

            let opened: Tree = cipher
                .decrypt(node(&mut age, "c"), age_ctx.clone())
                .await
                .expect("the ciphertext opens under the field's label");
            assert_eq!(u32_of(&opened), 34, "and to the value that was sealed");
            let mut again = map(seal(&keyset, row(34), &plan).await);
            let mut again_age = map(node(&mut again, "age"));
            let under_label: Tree = cipher
                .decrypt(
                    node(&mut again_age, "c"),
                    Label::parse("users/age").expect("label"),
                )
                .await
                .expect("the field's context is the typed label");
            assert_eq!(u32_of(&under_label), 34);

            let mut email = map(node(&mut fields, "email"));
            let wrong: Result<Tree, _> =
                cipher.decrypt(node(&mut email, "c"), age_ctx.clone()).await;
            assert!(
                wrong.is_err(),
                "a field's ciphertext does not open under another field's context"
            );

            let eq = term(
                &keyset,
                &Tree::UInt32(34),
                &IndexSpec::Equality,
                age_ctx.clone(),
            )
            .await
            .expect("standalone equality term");
            assert_eq!(
                term_bytes(&node(&mut age, "eq")),
                eq,
                "the equality term is the standalone derivation under the field label"
            );
            let ore = term(&keyset, &Tree::UInt32(34), &IndexSpec::Ore, age_ctx)
                .await
                .expect("standalone ore term");
            assert_eq!(
                term_bytes(&node(&mut age, "ore")),
                ore,
                "the ore term is the standalone derivation under the field label"
            );
            let matched = term(
                &keyset,
                &s("al smith"),
                &IndexSpec::Match(crate::sem::MatchOptions::default()),
                nick_ctx,
            )
            .await
            .expect("standalone match term");
            assert_eq!(
                term_bytes(&node(&mut nick, "match")),
                matched,
                "the match term is the standalone derivation under the field label"
            );
        }

        /// A plan's match options reach the term: the stored `"match"`
        /// term is the derivation under those options, not the defaults.
        #[tokio::test]
        async fn a_match_term_derives_under_the_plan_options() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let options = crate::sem::MatchOptions {
                k: 6,
                m: 1024,
                ..crate::sem::MatchOptions::default()
            };
            let plan = plan(obj(vec![(
                "nick",
                obj(vec![
                    ("context", label("nick")),
                    (
                        "outputs",
                        Tree::Array(vec![crate::dynamic::test_frame::value_of(
                            &IndexSpec::Match(options.clone()),
                        )]),
                    ),
                    ("type", s("string")),
                ]),
            )]))
            .expect("parses");
            let ctx = plan.fields()[0].context().clone();
            let row = obj(vec![("nick", s("al smith"))]);
            let mut fields = map(seal(&keyset, row, &plan).await);
            let mut nick = map(node(&mut fields, "nick"));
            let stored = term_bytes(&node(&mut nick, "match"));

            let kind = IndexSpec::Match(options);
            let scalar = s("al smith");
            let expected = term(&keyset, &scalar, &kind, ctx.clone())
                .await
                .expect("standalone");
            assert_eq!(stored, expected, "the term is the plan options' derivation");
            let default = IndexSpec::Match(crate::sem::MatchOptions::default());
            let under_default = term(&keyset, &scalar, &default, ctx)
                .await
                .expect("default");
            assert_ne!(stored, under_default, "and not the defaults'");
        }

        #[tokio::test]
        async fn opens_back_to_the_fields_that_come_back_in_plan_order() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();
            let sealed = seal(&keyset, row(34), &plan).await;

            let pending = decrypt(&cipher, sealed, &plan, None).expect("fits");
            assert_eq!(
                retrieves(&cipher),
                0,
                "nothing is retrieved before the await"
            );
            let opened = pending.await.expect("decrypt");
            assert_eq!(
                retrieves(&cipher),
                1,
                "every ciphertext leaf opens from one batched key request"
            );
            let fields = object(opened);
            assert_eq!(
                keys(&fields),
                ["age", "email", "id"],
                "sealed and passthrough fields come back, in plan order; terms are one-way"
            );
            assert_eq!(u32_of(&fields[0].1), 34, "the age round-trips");
            assert_eq!(text_of(&fields[1].1), "a@x", "the email round-trips");
            assert_eq!(u64_of(&fields[2].1), 7, "the passthrough round-trips");

            // Through the keyset it was sealed under, too.
            let sealed = seal(&keyset, row(35), &plan).await;
            let fields = object(
                decrypt(keyset.clone(), sealed, &plan, None)
                    .expect("fits")
                    .await
                    .expect("decrypt through the keyset"),
            );
            assert_eq!(
                u32_of(&fields[0].1),
                35,
                "the age round-trips through its keyset"
            );
        }

        /// A sealed field can hold a whole object. The walk refuses a key
        /// given *twice*; an object whose keys are all distinct is
        /// well-formed on both sides of the round trip.
        #[tokio::test]
        async fn a_nested_object_with_distinct_keys_round_trips() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();
            let source = || {
                let mut entries = object(row(34));
                entries[1].1 = obj(vec![("home", s("a@x")), ("work", s("b@x"))]);
                Tree::Object(entries)
            };

            check_source(source(), &plan).expect("check_source accepts it");
            let sealed = seal(&keyset, source(), &plan).await;
            check_record(sealed, &plan, None).expect("check_record accepts it");

            let sealed = seal(&keyset, source(), &plan).await;
            let fields = object(open(&cipher, sealed, &plan).await);
            let email = object(fields.into_iter().nth(1).expect("the email field").1);
            assert_eq!(keys(&email), ["home", "work"]);
            assert_eq!(text_of(&email[0].1), "a@x");
            assert_eq!(text_of(&email[1].1), "b@x");
        }

        /// The lowering is the combinators: each field of the record a data
        /// plan seals is what the combinator for its outputs seals over the
        /// same plaintext type, an [`OwnedFrame`], under the field's label.
        /// The terms are the same, and each side opens the other's
        /// ciphertext.
        #[tokio::test]
        async fn seals_what_the_combinators_seal_under_the_same_declaration() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let frame = |value: Tree| OwnedFrame::of(&value).expect("a value");
            let default_match = IndexSpec::Match(crate::sem::MatchOptions::default());
            // `c`, `eq` and `ore`: a ciphertext with its terms beside it.
            let age: Encrypted<(TermBytes, TermBytes)> = keyset
                .run(
                    indexed::<_, _, Borrowed, _>((IndexSpec::Equality, IndexSpec::Ore))
                        .under(nonempty!("users").with("age")),
                    &frame(Tree::UInt32(34)),
                    DeclaredContext::default(),
                )
                .await
                .expect("age");
            // `c` alone: a ciphertext.
            let email: StackCipherText = keyset
                .run(
                    ciphertext::<_, _, Borrowed>().under(nonempty!("users").with("email")),
                    &frame(s("a@x")),
                    DeclaredContext::default(),
                )
                .await
                .expect("email");
            // `match` alone: the terms, with no ciphertext.
            let nick: TermBytes = keyset
                .run(
                    Indexes::<OwnedFrame>::operations::<_, Borrowed>(&default_match)
                        .under(nonempty!("users").with("nick")),
                    &frame(s("al smith")),
                    DeclaredContext::default(),
                )
                .await
                .expect("nick");
            let plan = plan(obj(vec![
                (
                    "age",
                    typed_spec(label("age"), &["c", "eq", "ore"], "uint32"),
                ),
                ("email", typed_spec(label("email"), &["c"], "string")),
                ("nick", typed_spec(label("nick"), &["match"], "string")),
                ("id", spec(label("id"), &["passthrough"])),
            ]))
            .expect("plan");
            let mut fields = map(seal(&keyset, row(34), &plan).await);

            let mut lowered_age = map(node(&mut fields, "age"));
            assert_eq!(
                term_bytes(&node(&mut lowered_age, "eq")),
                age.terms.0.as_bytes(),
                "the same equality term"
            );
            assert_eq!(
                term_bytes(&node(&mut lowered_age, "ore")),
                age.terms.1.as_bytes(),
                "the same ore term"
            );
            let mut lowered_nick = map(node(&mut fields, "nick"));
            assert_eq!(
                term_bytes(&node(&mut lowered_nick, "match")),
                nick.as_bytes(),
                "the same match terms"
            );

            // Each side's ciphertext opens through the other.
            let typed_opened: Tree = cipher
                .decrypt(
                    node(&mut lowered_age, "c"),
                    Label::parse("users/age").expect("label"),
                )
                .await
                .expect("the cipher's reader opens the lowering's leaf");
            assert_eq!(u32_of(&typed_opened), 34);
            let stored = CipherText::Map(vec![
                (
                    "age".to_string(),
                    CipherText::Map(vec![("c".to_string(), age.ciphertext)]),
                ),
                (
                    "email".to_string(),
                    CipherText::Map(vec![("c".to_string(), email)]),
                ),
                (
                    "id".to_string(),
                    CipherText::Map(vec![("passthrough".to_string(), forged(Tree::UInt64(7)))]),
                ),
            ]);
            let opened = object(open(&cipher, stored, &plan).await);
            assert_eq!(keys(&opened), ["age", "email", "id"]);
            assert_eq!(
                u32_of(&opened[0].1),
                34,
                "the lowering opens the combinator's leaf"
            );
            assert_eq!(text_of(&opened[1].1), "a@x", "and its string");
            assert_eq!(u64_of(&opened[2].1), 7);
        }
    }

    fn typed_spec(context: Tree, outputs: &[&str], ty: &str) -> Tree {
        typed(context, outputs, ty)
    }

    mod given_an_extended_context {
        use super::*;

        fn extended(field: &str, parts: &[Tree]) -> Tree {
            parts.iter().fold(label(field), |context, part| {
                Tree::Array(vec![context, duplicate_scalar(part)])
            })
        }

        fn duplicate_scalar(part: &Tree) -> Tree {
            match part {
                Tree::UInt64(v) => Tree::UInt64(*v),
                Tree::String(t) => Tree::String(t.clone()),
                _ => panic!("a scalar part"),
            }
        }

        /// A field's extension extends the field's context: the stored term
        /// is the term the combinator derives under the same extension, and
        /// the probe under the extended context, not the flat one.
        #[tokio::test]
        async fn a_one_part_extension_extends_the_fields_context() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let parts = [Tree::UInt64(7)];
            let plan = plan(obj(vec![(
                "age",
                typed(extended("age", &parts), &["c", "eq"], "uint32"),
            )]))
            .expect("plan");
            assert_eq!(plan.extension().len(), 1);
            let mut fields = map(seal(&keyset, obj(vec![("age", Tree::UInt32(34))]), &plan).await);
            let mut age = map(node(&mut fields, "age"));

            let typed_age: Encrypted<EqualityTerm> = keyset
                .run(
                    indexed::<_, _, Borrowed, _>(Equality).under(nonempty!("users").with("age")),
                    &34u32,
                    DeclaredContext::from(CallerContext::from(7u64)),
                )
                .await
                .expect("the combinator");
            let stored = term_bytes(&node(&mut age, "eq"));
            assert_eq!(
                stored,
                typed_age.terms.to_bytes(),
                "the same term as the combinator extended by the same part"
            );
            let native = nonempty!("users").with("age").with(7u64);
            let probe: EqualityTerm = 34u32
                .encrypt_into_with_context(&keyset, native)
                .await
                .expect("probe");
            assert_eq!(stored, probe.to_bytes());
            let flat: EqualityTerm = 34u32
                .encrypt_into_with_context(&keyset, nonempty!("users").with("age"))
                .await
                .expect("probe");
            assert_ne!(
                stored,
                flat.to_bytes(),
                "the extension domain-separates from the flat label"
            );
            let opened: Tree = cipher
                .decrypt(node(&mut age, "c"), native)
                .await
                .expect("the leaf opens under the extended context");
            assert_eq!(u32_of(&opened), 34);
        }

        /// Several parts nest to the left, one at a time, as a binding
        /// extends them and as `NonEmpty::with` nests: `((label)/7)/eu`,
        /// never `(label)/(7/eu)`.
        #[tokio::test]
        async fn several_parts_nest_to_the_left() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let parts = [Tree::UInt64(7), s("eu")];
            let plan = plan(obj(vec![(
                "age",
                typed(extended("age", &parts), &["c", "eq"], "uint32"),
            )]))
            .expect("plan");
            assert_eq!(plan.extension().len(), 2);
            let mut fields = map(seal(&keyset, obj(vec![("age", Tree::UInt32(34))]), &plan).await);
            let mut age = map(node(&mut fields, "age"));
            let stored = term_bytes(&node(&mut age, "eq"));

            let typed_age: Encrypted<EqualityTerm> = keyset
                .run(
                    indexed::<_, _, Borrowed, _>(Equality).under(nonempty!("users").with("age")),
                    &34u32,
                    DeclaredContext::from(CallerContext::from(7u64))
                        .with(CallerContext::from(nonempty!("eu"))),
                )
                .await
                .expect("the combinator");
            assert_eq!(stored, typed_age.terms.to_bytes());

            let nested = nonempty!("users").with("age").with(7u64).with("eu");
            let probe: EqualityTerm = 34u32
                .encrypt_into_with_context(&keyset, nested)
                .await
                .expect("probe");
            assert_eq!(stored, probe.to_bytes(), "left-nested, part by part");
            let one_piece = nonempty!("users")
                .with("age")
                .with(NonEmpty::from(7u64).with("eu"));
            let probe: EqualityTerm = 34u32
                .encrypt_into_with_context(&keyset, one_piece)
                .await
                .expect("probe");
            assert_ne!(stored, probe.to_bytes(), "not one two-part piece");

            let opened: Tree = cipher
                .decrypt(node(&mut age, "c"), nested)
                .await
                .expect("opens under the nested context");
            assert_eq!(u32_of(&opened), 34);

            // And the record opens through the plan, which carries the parts.
            let sealed = seal(&keyset, obj(vec![("age", Tree::UInt32(35))]), &plan).await;
            let opened = object(open(&cipher, sealed, &plan).await);
            assert_eq!(u32_of(&opened[0].1), 35);
        }

        /// `DeclaredContext::with` is what the lowering builds: one part is
        /// the context a `NonEmpty` extension always gave, and each further
        /// part nests to the left.
        #[test]
        fn declared_context_with_nests_like_nonempty_with() {
            use crate::IntoAad;
            let own = || nonempty!("users").with("age");
            let one = DeclaredContext::from(7u64).under(own());
            let with = DeclaredContext::default()
                .with(CallerContext::from(7u64))
                .under(own());
            assert_eq!(
                one.stored().into_aad().as_bytes(),
                with.stored().into_aad().as_bytes(),
                "one part: `with` is `From<NonEmpty>`"
            );
            assert_eq!(
                one.stored().into_aad().as_bytes(),
                own().with(7u64).into_aad().as_bytes()
            );
            let two = DeclaredContext::default()
                .with(CallerContext::from(7u64))
                .with(CallerContext::from(nonempty!("eu")))
                .under(own());
            assert_eq!(
                two.stored().into_aad().as_bytes(),
                own().with(7u64).with("eu").into_aad().as_bytes(),
                "two parts nest to the left"
            );
            let none = DeclaredContext::default().under(own());
            assert_eq!(
                none.stored().into_aad().as_bytes(),
                own().into_aad().as_bytes()
            );
        }

        /// A field declares at most one index per operator, as the typed
        /// plan refuses with `PlanError::IndexOverlap`: `ore` beside `ope`
        /// is refused by name, before any key, and the refusal maps to the
        /// same reason as the typed one.
        #[test]
        fn two_indexes_for_one_operator_are_refused() {
            for outputs in [
                &["c", "ore", "ope"][..],
                &["ore", "ore_block"][..],
                &["c", "eq", "ope", "ore_block"][..],
            ] {
                let refused =
                    plan(obj(vec![("age", typed(label("age"), outputs, "uint32"))])).unwrap_err();
                assert!(
                    matches!(
                        &refused,
                        Error::Plan { field: Some(field), reason: Reason::OverlappingOutputs, .. } if field == "age"
                    ),
                    "{outputs:?}: {refused:?}"
                );
            }
            assert!(plan(obj(vec![(
                "age",
                typed(label("age"), &["c", "eq", "ore"], "uint32"),
            )]))
            .is_ok());
        }

        /// An empty binding would bind every row to one context: a row ID
        /// not yet assigned. It is refused as the typed path refuses an
        /// empty `Bind`, before any key is requested.
        #[test]
        fn an_empty_binding_is_refused() {
            let plan = the_plan();
            for empty in [
                ContextPiece::Text("".into()),
                ContextPiece::Bytes(Vec::new().into()),
            ] {
                let refused = plan.clone().with_bindings(vec![empty]).unwrap_err();
                assert!(
                    matches!(
                        &refused,
                        Error::Plan {
                            field: None,
                            reason: Reason::EmptyBinding,
                            ..
                        }
                    ),
                    "{refused:?}"
                );
            }
            assert!(plan.with_bindings(vec![ContextPiece::U64(9)]).is_ok());
        }

        /// `"bind"` is a plan-level key, so a field of that name is refused
        /// by name, not read as the bindings and refused for its shape.
        #[test]
        fn a_field_named_bind_is_refused() {
            let refused = plan(obj(vec![
                ("age", typed(label("age"), &["c", "eq"], "uint32")),
                ("bind", typed(label("bind"), &["c"], "string")),
            ]))
            .unwrap_err();
            assert!(
                matches!(
                    &refused,
                    Error::Plan {
                        field: None,
                        reason: Reason::Bind,
                        ..
                    }
                ),
                "{refused:?}"
            );
            // The key itself still reads a list of parts.
            let bound = plan(obj(vec![
                ("age", typed(label("age"), &["c", "eq"], "uint32")),
                ("bind", Tree::Array(vec![Tree::UInt64(9)])),
            ]))
            .expect("a bind key with a list of parts");
            assert_eq!(bound.bindings(), [ContextPiece::U64(9)]);
        }

        /// The grammar's `bind` is a nonempty list: an explicit empty list
        /// is not an absent key, and would seal with no binding where the
        /// plan says there is one.
        #[test]
        fn an_explicit_empty_bind_list_is_refused() {
            let refused = plan(obj(vec![
                ("age", typed(label("age"), &["c", "eq"], "uint32")),
                ("bind", Tree::Array(vec![])),
            ]))
            .unwrap_err();
            assert!(
                matches!(
                    &refused,
                    Error::Plan {
                        field: None,
                        reason: Reason::EmptyBinding,
                        ..
                    }
                ),
                "{refused:?}"
            );
        }

        /// A binding part is a scalar: a grouped part is one Go cannot
        /// supply through `Bind`, so it is refused rather than flattened or
        /// nested.
        #[test]
        fn a_grouped_bind_part_is_refused() {
            let refused = plan(obj(vec![
                ("age", typed(label("age"), &["c", "eq"], "uint32")),
                ("bind", Tree::Array(vec![Tree::Array(vec![s("a"), s("b")])])),
            ]))
            .unwrap_err();
            assert!(
                matches!(
                    &refused,
                    Error::Plan {
                        field: None,
                        reason: Reason::Bind,
                        ..
                    }
                ),
                "{refused:?}"
            );
        }
    }

    mod given_a_batch {
        use super::*;

        #[tokio::test]
        async fn seals_every_row_from_one_key_request_and_opens_as_an_array() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();

            let sealed = seal(&keyset, Tree::Array(vec![row(1), row(2), row(3)]), &plan).await;
            assert_eq!(generates(&cipher), 1, "one key request for the whole batch");

            let rows = sequence(sealed);
            assert_eq!(rows.len(), 3, "a batch seals to a sequence of rows");
            let opened = open(&cipher, CipherText::Sequence(rows), &plan).await;
            assert_eq!(
                retrieves(&cipher),
                1,
                "one key request to open the whole batch"
            );
            let rows = array(opened);
            assert_eq!(
                rows.into_iter()
                    .map(|row| u32_of(&object(row)[0].1))
                    .collect::<Vec<_>>(),
                [1, 2, 3],
                "rows open in the order they were sealed"
            );
        }

        /// What a sealed tree shows in the clear, by path: each passthrough
        /// node (a term, a carried value) as the value it carries. A sealed
        /// leaf is listed with no value: its bytes are random.
        fn in_the_clear(
            tree: &StackCipherText,
            path: String,
            out: &mut Vec<(String, Option<Tree>)>,
        ) {
            match tree {
                CipherText::Map(entries) => {
                    for (key, node) in entries {
                        in_the_clear(node, format!("{path}/{key}"), out);
                    }
                }
                CipherText::Sequence(items) => {
                    for (at, node) in items.iter().enumerate() {
                        in_the_clear(node, format!("{path}/{at}"), out);
                    }
                }
                CipherText::Passthrough(payload) => out.push((path, passthrough_tree(payload))),
                _ => out.push((path, None)),
            }
        }

        fn clear(tree: &StackCipherText) -> Vec<(String, Option<Tree>)> {
            let mut out = Vec::new();
            in_the_clear(tree, String::new(), &mut out);
            out
        }

        /// The shared plan with a `"null": "sql"` field, so that a batch
        /// whose rows leave it out in places runs as more than one group.
        fn nullable_plan() -> Plan {
            let Tree::Object(mut fields) = plan_value() else {
                unreachable!("the shared plan is an object")
            };
            fields.push((
                "score".to_owned(),
                obj(vec![
                    ("context", label("score")),
                    ("outputs", strings(&["c", "eq"])),
                    ("type", s("uint32")),
                    ("null", s("sql")),
                ]),
            ));
            plan(Tree::Object(fields)).expect("parses")
        }

        fn scored(age: u32, nick: &str, score: Option<u32>) -> Tree {
            let Tree::Object(mut entries) = row(age) else {
                unreachable!("a row is an object")
            };
            for (key, value) in &mut entries {
                if key == "nick" {
                    *value = s(nick);
                }
            }
            if let Some(score) = score {
                entries.push(("score".to_owned(), Tree::UInt32(score)));
            }
            Tree::Object(entries)
        }

        proptest::proptest! {
            #![proptest_config(proptest::prelude::ProptestConfig::with_cases(12))]

            /// Each row of a batch seals to what it seals to alone, its
            /// terms and carried values byte for byte, and the batch opens
            /// to the rows that each open alone. This runs the native build,
            /// which builds every row before it returns the pending. The
            /// wasm build's steps are run natively by `planned`'s
            /// `a_batch_built_in_steps_yields_between_chunks_and_settles_in_row_order`.
            #[test]
            fn a_batch_seals_and_opens_each_row_as_it_would_alone(
                rows in proptest::collection::vec(
                    (
                        proptest::prelude::any::<u32>(),
                        proptest::sample::select(vec!["al smith", "bo", "carol ann", ""]),
                        proptest::option::of(proptest::prelude::any::<u32>()),
                    ),
                    1..150,
                )
            ) {
                let rows: Vec<Tree> = rows
                    .into_iter()
                    .map(|(age, nick, score)| scored(age, nick, score))
                    .collect();
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime")
                    .block_on(async {
                        let cipher = cipher().await;
                        let keyset = cipher.default_keyset();
                        let plan = nullable_plan();
                        let batch = sequence(seal(&keyset, Tree::Array(rows.clone()), &plan).await);
                        assert_eq!(batch.len(), rows.len());
                        let mut alone = Vec::with_capacity(rows.len());
                        for (sealed, row) in batch.iter().zip(&rows) {
                            let single = seal(&keyset, row.clone(), &plan).await;
                            assert_eq!(clear(sealed), clear(&single));
                            alone.push(open(&cipher, single, &plan).await);
                        }
                        let opened = open(&cipher, CipherText::Sequence(batch), &plan).await;
                        assert_eq!(opened, Tree::Array(alone));
                    });
            }
        }

        #[tokio::test]
        async fn an_empty_batch_is_an_empty_batch() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();
            let sealed = seal(&keyset, Tree::Array(vec![]), &plan).await;
            assert!(
                matches!(&sealed, CipherText::Sequence(rows) if rows.is_empty()),
                "an empty batch seals to an empty sequence"
            );
            let opened = open(&cipher, sealed, &plan).await;
            assert!(
                array(opened).is_empty(),
                "an empty sequence opens to an empty array"
            );
            assert_eq!(
                (generates(&cipher), retrieves(&cipher)),
                (0, 0),
                "nothing to seal or open costs no key request"
            );
        }
    }

    mod given_a_stored_record_that_does_not_fit_the_plan {
        use super::*;

        async fn sealed(keyset: &KeysetCipher<'_, Counting>) -> Vec<(String, StackCipherText)> {
            map(seal(keyset, row(34), &the_plan()).await)
        }

        /// The forged-plaintext case the module docs call load-bearing is
        /// in here: a passthrough under `"c"` must be refused, because
        /// opening it would hand its payload back as if opened.
        #[tokio::test]
        async fn decrypt_and_check_record_refuse_it_before_any_key_is_retrieved() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();

            let mut cases: Vec<(&str, StackCipherText)> = Vec::new();

            let mut fields = sealed(&keyset).await;
            let mut age = map(node(&mut fields, "age"));
            cases.push(("a record that is not a map", node(&mut age, "c")));

            let mut fields = sealed(&keyset).await;
            let mut age = map(node(&mut fields, "age"));
            cases.push((
                "a batch with a row that is not a map",
                CipherText::Sequence(vec![node(&mut age, "c")]),
            ));

            let mut fields = sealed(&keyset).await;
            let _ = node(&mut fields, "email");
            cases.push(("a record missing a sealed field", CipherText::Map(fields)));

            let mut fields = sealed(&keyset).await;
            let _ = node(&mut fields, "id");
            cases.push((
                "a record missing a passthrough field",
                CipherText::Map(fields),
            ));

            let mut fields = sealed(&keyset).await;
            let mut age = map(node(&mut fields, "age"));
            fields.push(("age".to_string(), node(&mut age, "c")));
            cases.push((
                "a sealed field that is not an output map",
                CipherText::Map(fields),
            ));

            let mut fields = sealed(&keyset).await;
            let mut age = map(node(&mut fields, "age"));
            let _ = node(&mut age, "c");
            fields.push(("age".to_string(), CipherText::Map(age)));
            cases.push((
                "a sealed field with no ciphertext output",
                CipherText::Map(fields),
            ));

            let mut fields = sealed(&keyset).await;
            let mut age = map(node(&mut fields, "age"));
            let _ = node(&mut age, "c");
            age.push(("c".to_string(), forged(Tree::UInt32(99))));
            fields.push(("age".to_string(), CipherText::Map(age)));
            cases.push((
                "a passthrough where the ciphertext should be",
                CipherText::Map(fields),
            ));

            let mut fields = sealed(&keyset).await;
            let mut age = map(node(&mut fields, "age"));
            let _ = node(&mut age, "c");
            age.push((
                "c".to_string(),
                CipherText::Map(vec![("v".to_string(), forged(Tree::UInt32(99)))]),
            ));
            fields.push(("age".to_string(), CipherText::Map(age)));
            cases.push((
                "a passthrough inside the ciphertext subtree",
                CipherText::Map(fields),
            ));

            let mut fields = sealed(&keyset).await;
            let mut id = map(node(&mut fields, "id"));
            let _ = node(&mut id, "passthrough");
            fields.push(("id".to_string(), CipherText::Map(id)));
            cases.push((
                "a passthrough field with no passthrough output",
                CipherText::Map(fields),
            ));

            let mut fields = sealed(&keyset).await;
            let mut id = map(node(&mut fields, "id"));
            let _ = node(&mut id, "passthrough");
            let mut stale = sealed(&keyset).await;
            let mut stale_age = map(node(&mut stale, "age"));
            id.push(("passthrough".to_string(), node(&mut stale_age, "c")));
            fields.push(("id".to_string(), CipherText::Map(id)));
            cases.push((
                "a passthrough field carrying a ciphertext",
                CipherText::Map(fields),
            ));

            // The three shapes where a first-match take would have picked
            // one of two valid ciphertexts: a second, stale-but-valid copy
            // of a field, of its `"c"` output, or of a key inside it.
            let mut fields = sealed(&keyset).await;
            let mut stale = sealed(&keyset).await;
            fields.push(("age".to_string(), node(&mut stale, "age")));
            cases.push(("a sealed field given twice", CipherText::Map(fields)));

            let mut fields = sealed(&keyset).await;
            let mut stale = sealed(&keyset).await;
            let mut age = map(node(&mut fields, "age"));
            let mut stale_age = map(node(&mut stale, "age"));
            age.push(("c".to_string(), node(&mut stale_age, "c")));
            fields.push(("age".to_string(), CipherText::Map(age)));
            cases.push(("a ciphertext output given twice", CipherText::Map(fields)));

            let mut fields = sealed(&keyset).await;
            let mut stale = sealed(&keyset).await;
            let mut age = map(node(&mut fields, "age"));
            let mut stale_age = map(node(&mut stale, "age"));
            let (current, older) = (node(&mut age, "c"), node(&mut stale_age, "c"));
            age.push((
                "c".to_string(),
                CipherText::Map(vec![("v".to_string(), current), ("v".to_string(), older)]),
            ));
            fields.push(("age".to_string(), CipherText::Map(age)));
            cases.push((
                "a repeated key inside the ciphertext subtree",
                CipherText::Map(fields),
            ));

            let before = retrieves(&cipher);
            for (label_, record) in cases {
                let err = decrypt(&cipher, record, &plan, None).err();
                assert!(
                    matches!(err, Some(Error::Record { .. })),
                    "{label_}: decrypt must refuse it as a misfit record: {err:?}"
                );
            }
            assert_eq!(
                retrieves(&cipher),
                before,
                "a misfit record is refused before any key is retrieved"
            );

            // And the boundary parser agrees, on the load-bearing shape.
            let mut fields = sealed(&keyset).await;
            let mut age = map(node(&mut fields, "age"));
            let _ = node(&mut age, "c");
            age.push(("c".to_string(), forged(Tree::UInt32(99))));
            fields.push(("age".to_string(), CipherText::Map(age)));
            let err = check_record(CipherText::Map(fields), &plan, None).err();
            assert!(
                matches!(err, Some(Error::Record { .. })),
                "check_record refuses a forged ciphertext the same way: {err:?}"
            );
            let mut fields = sealed(&keyset).await;
            let mut stale = sealed(&keyset).await;
            let mut age = map(node(&mut fields, "age"));
            let mut stale_age = map(node(&mut stale, "age"));
            age.push(("c".to_string(), node(&mut stale_age, "c")));
            fields.push(("age".to_string(), CipherText::Map(age)));
            let err = check_record(CipherText::Map(fields), &plan, None).err();
            assert!(
                matches!(err, Some(Error::Record { .. })),
                "check_record refuses a twice-given ciphertext the same way: {err:?}"
            );
        }

        #[tokio::test]
        async fn ignores_terms_and_entries_the_plan_does_not_open() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();

            let mut fields = sealed(&keyset).await;
            // The indexed-only field can be absent, a term can be anything,
            // and an entry the plan does not name is not looked at.
            let _ = node(&mut fields, "nick");
            let mut age = map(node(&mut fields, "age"));
            let _ = node(&mut age, "eq");
            age.push(("eq".to_string(), forged(s("not a term"))));
            age.push(("zzz".to_string(), forged(s("not an output"))));
            fields.push(("age".to_string(), CipherText::Map(age)));
            fields.push(("extra".to_string(), forged(s("not a field"))));

            let opened = object(open(&cipher, CipherText::Map(fields), &plan).await);
            assert_eq!(
                keys(&opened),
                ["age", "email", "id"],
                "the fields that come back open"
            );
            assert_eq!(u32_of(&opened[0].1), 34, "to what was sealed");
        }
    }

    mod given_a_context_field {
        use super::*;

        /// A one-segment label: the field's identity alone, which is what a
        /// field's context is under a context field.
        fn identity(field: &str) -> Tree {
            strings(&[field])
        }

        /// The plan most of these tests share: the record's `tenant` field is
        /// its context, `age` is sealed and indexed for equality under
        /// `<tenant>/age`, and `id` is carried through.
        fn plan_value() -> Tree {
            obj(vec![
                ("context_field", s("tenant")),
                (
                    "tenant",
                    typed(identity("tenant"), &["passthrough"], "string"),
                ),
                ("age", typed(identity("age"), &["c", "eq"], "uint32")),
                ("id", typed(identity("id"), &["passthrough"], "uint64")),
            ])
        }

        fn the_plan() -> Plan {
            plan(plan_value()).expect("the context-field plan parses")
        }

        fn row(tenant: &str, age: u32) -> Tree {
            obj(vec![
                ("tenant", s(tenant)),
                ("age", Tree::UInt32(age)),
                ("id", Tree::UInt64(7)),
            ])
        }

        fn expected(label: &str) -> Option<Label> {
            Some(Label::parse(label).expect("a label"))
        }

        /// The error a pending failed with. `Tree` has no `Debug`, so
        /// `expect_err` cannot be used on an opened value.
        fn refused<T>(result: Result<T, crate::Error>) -> crate::Error {
            match result {
                Err(error) => error,
                Ok(_) => panic!("the operation was not refused"),
            }
        }

        fn keys_of(plan: &Plan) -> Vec<&str> {
            plan.fields().iter().map(FieldPlan::name).collect()
        }

        /// The equality term the combinator stores for `age` under
        /// `<context>/age`, extended by `parts`: what the lowering must
        /// derive when the context comes from the record.
        async fn typed_term(
            cipher: &StackCipher<Counting>,
            context: &str,
            age: u32,
            parts: &[u64],
        ) -> Vec<u8> {
            let label = join(&Label::parse(context).expect("a label"), "age").expect("a label");
            let extension = match parts {
                [] => DeclaredContext::default(),
                [part] => DeclaredContext::from(CallerContext::from(*part)),
                _ => panic!("one part at most"),
            };
            let typed: Encrypted<EqualityTerm> = cipher
                .default_keyset()
                .run(
                    indexed::<_, _, Borrowed, _>(Equality).under(NonEmpty::from(label)),
                    &age,
                    extension,
                )
                .await
                .expect("the combinator");
            typed.terms.to_bytes()
        }

        /// The stored record with its context field replaced by `tenant`,
        /// as an attacker with write access to the row would leave it.
        fn with_stored_context(sealed: StackCipherText, tenant: &str) -> StackCipherText {
            let mut fields = map(sealed);
            let _ = take(&mut fields, "tenant").expect("the tenant node");
            fields.push((
                "tenant".to_string(),
                CipherText::Map(vec![("passthrough".to_string(), forged(s(tenant)))]),
            ));
            CipherText::Map(fields)
        }

        #[test]
        fn parses_as_the_builders_context_field() {
            let plan = the_plan();
            assert_eq!(plan.context_field(), Some("tenant"));
            assert_eq!(plan.label(), None, "the plan has no context of its own");
            assert_eq!(
                keys_of(&plan),
                ["tenant", "age", "id"],
                "the context field is a field"
            );
            let tenant = &plan.fields()[0];
            assert_eq!(tenant.outputs(), [Output::Passthrough]);
            assert_eq!(tenant.field_type(), Some(ValueKind::String));
            assert_eq!(
                tenant.label().to_string(),
                "tenant",
                "its label is its identity"
            );
            assert_eq!(plan.fields()[1].label().to_string(), "age");
        }

        /// The context field needs no `"type"`: it is a string either way.
        #[test]
        fn an_untyped_context_field_is_a_string() {
            let plan = plan(obj(vec![
                ("context_field", s("tenant")),
                ("tenant", spec(identity("tenant"), &["passthrough"])),
                ("age", spec(identity("age"), &["c"])),
            ]))
            .expect("parses");
            assert_eq!(plan.fields()[0].field_type(), Some(ValueKind::String));
        }

        #[test]
        fn refuses_what_the_builder_and_the_grammar_refuse() {
            let refused = [
                (
                    "a context field the plan does not name",
                    obj(vec![
                        ("context_field", s("tenant")),
                        ("age", typed(identity("age"), &["c"], "uint32")),
                    ]),
                ),
                (
                    "a context_field key that is not a string",
                    obj(vec![
                        ("context_field", Tree::UInt64(7)),
                        ("age", typed(identity("age"), &["c"], "uint32")),
                    ]),
                ),
                (
                    "a context_field key given twice",
                    obj(vec![
                        ("context_field", s("tenant")),
                        ("context_field", s("tenant")),
                        ("tenant", spec(identity("tenant"), &["passthrough"])),
                        ("age", typed(identity("age"), &["c"], "uint32")),
                    ]),
                ),
                (
                    "a field named context_field",
                    obj(vec![(
                        "context_field",
                        spec(label("context_field"), &["passthrough"]),
                    )]),
                ),
                (
                    "a context field that is sealed",
                    obj(vec![
                        ("context_field", s("tenant")),
                        ("tenant", typed(identity("tenant"), &["c"], "string")),
                        ("age", typed(identity("age"), &["c"], "uint32")),
                    ]),
                ),
                (
                    "a context field that is indexed",
                    obj(vec![
                        ("context_field", s("tenant")),
                        ("tenant", typed(identity("tenant"), &["eq"], "string")),
                        ("age", typed(identity("age"), &["c"], "uint32")),
                    ]),
                ),
                (
                    "a context field typed as something other than a string",
                    obj(vec![
                        ("context_field", s("tenant")),
                        (
                            "tenant",
                            typed(identity("tenant"), &["passthrough"], "int64"),
                        ),
                        ("age", typed(identity("age"), &["c"], "uint32")),
                    ]),
                ),
                (
                    "a field under a context of its own beside the context field",
                    obj(vec![
                        ("context_field", s("tenant")),
                        ("tenant", spec(identity("tenant"), &["passthrough"])),
                        ("age", typed(label("age"), &["c"], "uint32")),
                    ]),
                ),
                (
                    "the context field itself under a two-segment label",
                    obj(vec![
                        ("context_field", s("tenant")),
                        ("tenant", spec(label("tenant"), &["passthrough"])),
                        ("age", typed(identity("age"), &["c"], "uint32")),
                    ]),
                ),
            ];
            for (what, value) in refused {
                let result = plan(value);
                assert!(
                    matches!(result, Err(Error::Plan { .. })),
                    "{what}: {result:?}"
                );
            }
        }

        /// The manual constructor holds the same rules, so a plan in hand
        /// holds them whichever way it was built.
        #[test]
        fn the_manual_constructor_refuses_the_same() {
            let field = |name: &str, ctx: Tree, outputs: &[&str]| {
                FieldPlan::new(
                    name,
                    context(ctx).expect("context"),
                    outputs
                        .iter()
                        .map(|o| Output::parse(o).expect("output"))
                        .collect(),
                )
                .expect("field")
            };
            let tenant = || field("tenant", identity("tenant"), &["passthrough"]);
            let age = || field("age", identity("age"), &["c"]);
            assert!(Plan::with_context_field("tenant", vec![tenant(), age()]).is_ok());
            assert!(
                matches!(
                    Plan::with_context_field("nope", vec![tenant(), age()]),
                    Err(Error::Plan { .. })
                ),
                "a field the plan does not name"
            );
            assert!(
                matches!(
                    Plan::with_context_field("age", vec![tenant(), age()]),
                    Err(Error::Plan { .. })
                ),
                "a sealed field as the context"
            );
            assert!(
                matches!(Plan::new(vec![tenant(), age()]), Err(Error::Plan { .. })),
                "one-segment labels need a context field"
            );
        }

        /// A plan with a context field holds the type rule too: an untyped
        /// indexed field beside the context field is refused, parsed or
        /// built by hand, and the refusal names it.
        #[test]
        fn an_untyped_indexed_field_beside_the_context_field_is_refused() {
            let parsed = plan(obj(vec![
                ("context_field", s("tenant")),
                ("tenant", spec(identity("tenant"), &["passthrough"])),
                ("age", spec(identity("age"), &["c", "eq"])),
            ]));
            assert!(
                matches!(&parsed, Err(Error::UntypedIndex { field }) if field == "age"),
                "{parsed:?}"
            );

            let field = |name: &str, outputs: &[&str]| {
                FieldPlan::new(
                    name,
                    context(identity(name)).expect("context"),
                    outputs
                        .iter()
                        .map(|o| Output::parse(o).expect("output"))
                        .collect(),
                )
                .expect("field")
            };
            let built = Plan::with_context_field(
                "tenant",
                vec![
                    field("tenant", &["passthrough"]),
                    field("age", &["c", "eq"]),
                ],
            );
            assert!(
                matches!(&built, Err(Error::UntypedIndex { field }) if field == "age"),
                "{built:?}"
            );
        }

        /// Two tenants in one batch: each record is sealed under the context
        /// its own field names, in one key request, and each opens back
        /// under the context it stores.
        #[tokio::test]
        async fn each_record_in_a_batch_is_sealed_under_its_own_context() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();
            let batch = Tree::Array(vec![row("tenants/acme", 34), row("tenants/globex", 34)]);

            let sealed = seal(&keyset, batch, &plan).await;
            assert_eq!(generates(&cipher), 1, "one key request for both tenants");

            // The stored term is the one derived under <tenant>/age: the
            // context came from the record, not from the plan.
            let mut rows = sequence(sealed);
            let mut acme = map(rows.remove(0));
            let mut globex = map(rows.remove(0));
            let acme_term = term_bytes(&node(&mut map(node(&mut acme, "age")), "eq"));
            let globex_term = term_bytes(&node(&mut map(node(&mut globex, "age")), "eq"));
            assert_eq!(
                acme_term,
                typed_term(&cipher, "tenants/acme", 34, &[]).await,
                "the typed term under tenants/acme"
            );
            assert_eq!(
                globex_term,
                typed_term(&cipher, "tenants/globex", 34, &[]).await,
                "the typed term under tenants/globex"
            );
            assert_ne!(
                acme_term, globex_term,
                "the same age, two tenants, two terms"
            );

            // The context field rides as a passthrough, so the record stores
            // its own context.
            let mut tenant = map(node(&mut acme, "tenant"));
            let CipherText::Passthrough(payload) = node(&mut tenant, "passthrough") else {
                panic!("the context field rides as a passthrough");
            };
            let Tree::String(stored) = passthrough_tree(&payload).expect("a value") else {
                panic!("the stored context is text");
            };
            assert_eq!(stored, "tenants/acme");

            // Each opens under what it stores, with no context named.
            let sealed = seal(
                &keyset,
                Tree::Array(vec![row("tenants/acme", 34), row("tenants/globex", 35)]),
                &plan,
            )
            .await;
            let mut opened = array(open(&cipher, sealed, &plan).await);
            let globex = object(opened.remove(1));
            let acme = object(opened.remove(0));
            assert_eq!(
                text_of(&acme[0].1),
                "tenants/acme",
                "the context field comes back"
            );
            assert_eq!(u32_of(&acme[1].1), 34);
            assert_eq!(text_of(&globex[0].1), "tenants/globex");
            assert_eq!(u32_of(&globex[1].1), 35);
        }

        /// The caller's expected context is checked against each record's
        /// stored one before any key is requested.
        #[tokio::test]
        async fn an_expected_context_refuses_a_record_stored_under_another() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();
            let retrieved = retrieves(&cipher);

            let sealed = seal(&keyset, row("tenants/acme", 34), &plan).await;
            let refused = decrypt(&cipher, sealed, &plan, expected("tenants/globex"))
                .expect("the shape fits")
                .await;
            match refused {
                Err(crate::Error::ContextMismatch { stored }) => {
                    assert_eq!(stored.to_string(), "tenants/acme")
                }
                Err(other) => panic!("expected ContextMismatch, got {other:?}"),
                Ok(_) => panic!("a record stored under another context opened"),
            }
            assert_eq!(
                retrieves(&cipher),
                retrieved,
                "refused before any key is retrieved"
            );

            // The preflight says the same, as the error the pending would
            // fail with.
            let sealed = seal(&keyset, row("tenants/acme", 34), &plan).await;
            let preflight = check_record(sealed, &plan, expected("tenants/globex").as_ref());
            assert!(
                matches!(
                    preflight,
                    Err(Error::Cipher(crate::Error::ContextMismatch { .. }))
                ),
                "{preflight:?}"
            );
            let sealed = seal(&keyset, row("tenants/acme", 34), &plan).await;
            check_record(sealed, &plan, expected("tenants/acme").as_ref())
                .expect("the expected context");
            let sealed = seal(&keyset, row("tenants/acme", 34), &plan).await;
            check_record(sealed, &plan, None).expect("no expectation");

            let sealed = seal(&keyset, row("tenants/acme", 34), &plan).await;
            let opened = object(
                decrypt(&cipher, sealed, &plan, expected("tenants/acme"))
                    .expect("fits")
                    .await
                    .expect("the expected context opens"),
            );
            assert_eq!(u32_of(&opened[1].1), 34);

            // One wrong record refuses the whole batch, before any key.
            let batch = seal(
                &keyset,
                Tree::Array(vec![row("tenants/acme", 1), row("tenants/globex", 2)]),
                &plan,
            )
            .await;
            let retrieved = retrieves(&cipher);
            let refused = decrypt(&cipher, batch, &plan, expected("tenants/acme"))
                .expect("fits")
                .await;
            assert!(matches!(refused, Err(crate::Error::ContextMismatch { .. })));
            assert_eq!(retrieves(&cipher), retrieved);
        }

        /// A stored context changed in storage opens nothing: every field was
        /// sealed under the original, so the key source (or the AEAD) refuses
        /// it even with no expectation.
        #[tokio::test]
        async fn a_context_changed_in_storage_opens_nothing() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();
            let sealed = seal(&keyset, row("tenants/acme", 34), &plan).await;
            let result = decrypt(
                &cipher,
                with_stored_context(sealed, "tenants/globex"),
                &plan,
                None,
            )
            .expect("the shape fits")
            .await;
            assert!(result.is_err(), "sealed under acme, opened under globex");
        }

        /// The context field's value is read as a label when the plan runs:
        /// a value that is not text is refused by the field's type, and text
        /// that is not a plain label by the label rules, both before any
        /// key request.
        #[tokio::test]
        async fn a_context_value_that_is_not_a_label_is_refused_before_any_key() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();
            let not_text = || {
                obj(vec![
                    ("tenant", Tree::UInt64(7)),
                    ("age", Tree::UInt32(34)),
                    ("id", Tree::UInt64(7)),
                ])
            };
            assert!(matches!(
                check_source(not_text(), &plan),
                Err(Error::Source { .. })
            ));
            assert!(matches!(
                encrypt(&keyset, not_text(), &plan),
                Err(Error::Source { .. })
            ));

            let not_a_label = || row("tenants/(acme)", 34);
            assert!(matches!(
                check_source(not_a_label(), &plan),
                Err(Error::Source { .. })
            ));
            let failed = encrypt(&keyset, not_a_label(), &plan)
                .expect("the source fits the plan's shape")
                .await;
            assert!(
                matches!(plan_error(refused(failed)), PlanError::ContextLabel(_)),
                "the label rule, when the plan runs"
            );
            assert_eq!(generates(&cipher), 0, "nothing was requested");

            // Stored text that is not a label is refused the same way on
            // open.
            let sealed = seal(&keyset, row("tenants/acme", 34), &plan).await;
            assert!(matches!(
                check_record(with_stored_context(sealed, "tenants/(acme)"), &plan, None),
                Err(Error::Record { .. })
            ));
            let sealed = seal(&keyset, row("tenants/acme", 34), &plan).await;
            let retrieved = retrieves(&cipher);
            let failed = decrypt(
                &cipher,
                with_stored_context(sealed, "tenants/(acme)"),
                &plan,
                None,
            )
            .expect("the shape fits")
            .await;
            assert!(matches!(
                plan_error(refused(failed)),
                PlanError::ContextLabel(_)
            ));
            assert_eq!(retrieves(&cipher), retrieved);
        }

        /// An expected context is for a plan that takes its context from a
        /// field. For one with a context of its own it is a second source,
        /// and it is refused.
        #[tokio::test]
        async fn an_expected_context_on_a_plan_with_its_own_is_two_sources() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = super::the_plan();
            let sealed = seal(&keyset, super::row(34), &plan).await;
            assert!(matches!(
                check_record(sealed, &plan, expected("users").as_ref()),
                Err(Error::Record { .. })
            ));
            let sealed = seal(&keyset, super::row(34), &plan).await;
            let failed = decrypt(&cipher, sealed, &plan, expected("users"))
                .expect("the shape fits")
                .await;
            assert!(matches!(
                plan_error(refused(failed)),
                PlanError::TwoContextSources { .. }
            ));
        }

        /// An extension extends the context the field supplies, as it
        /// extends a plan's own: the term is the probe under
        /// `<tenant>/age` then the part.
        #[tokio::test]
        async fn an_extension_extends_the_fields_context() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let extended = |field: &str| Tree::Array(vec![identity(field), Tree::UInt64(7)]);
            let plan = plan(obj(vec![
                ("context_field", s("tenant")),
                (
                    "tenant",
                    typed(extended("tenant"), &["passthrough"], "string"),
                ),
                ("age", typed(extended("age"), &["c", "eq"], "uint32")),
            ]))
            .expect("parses");
            assert_eq!(plan.extension().len(), 1);
            let source = || {
                obj(vec![
                    ("tenant", s("tenants/acme")),
                    ("age", Tree::UInt32(34)),
                ])
            };
            let mut fields = map(seal(&keyset, source(), &plan).await);
            let stored = term_bytes(&node(&mut map(node(&mut fields, "age")), "eq"));
            assert_eq!(
                stored,
                typed_term(&cipher, "tenants/acme", 34, &[7]).await,
                "the typed term under tenants/acme, extended by 7"
            );
            let sealed = seal(&keyset, source(), &plan).await;
            let opened = object(open(&cipher, sealed, &plan).await);
            assert_eq!(
                u32_of(&opened[1].1),
                34,
                "and it opens under the extended context"
            );
        }

        /// The context field may be declared after the fields it keys: the
        /// lowering reads it by name wherever the plan puts it, the terms
        /// are the typed terms, and the record comes back in plan order.
        #[tokio::test]
        async fn the_context_field_may_be_declared_last() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan(obj(vec![
                ("age", typed(identity("age"), &["c", "eq"], "uint32")),
                ("id", typed(identity("id"), &["passthrough"], "uint64")),
                (
                    "tenant",
                    typed(identity("tenant"), &["passthrough"], "string"),
                ),
                ("context_field", s("tenant")),
            ]))
            .expect("parses");
            assert_eq!(keys_of(&plan), ["age", "id", "tenant"]);
            let shown = plan.contexts().expect("composes").to_string();
            assert!(shown.contains("tenant"), "{shown}");

            let source = || {
                obj(vec![
                    ("id", Tree::UInt64(7)),
                    ("age", Tree::UInt32(34)),
                    ("tenant", s("tenants/acme")),
                ])
            };
            let mut fields = map(seal(&keyset, source(), &plan).await);
            let stored = term_bytes(&node(&mut map(node(&mut fields, "age")), "eq"));
            assert_eq!(
                stored,
                typed_term(&cipher, "tenants/acme", 34, &[]).await,
                "the typed term under tenants/acme"
            );

            let sealed = seal(&keyset, source(), &plan).await;
            let opened = object(
                decrypt(&cipher, sealed, &plan, expected("tenants/acme"))
                    .expect("fits")
                    .await
                    .expect("opens under the expected context"),
            );
            assert_eq!(opened[0].0, "age");
            assert_eq!(u32_of(&opened[0].1), 34);
            assert_eq!(opened[2].0, "tenant");
            assert_eq!(text_of(&opened[2].1), "tenants/acme");

            let sealed = seal(&keyset, source(), &plan).await;
            let retrieved = retrieves(&cipher);
            let refused = decrypt(&cipher, sealed, &plan, expected("tenants/globex"))
                .expect("fits")
                .await;
            assert!(matches!(refused, Err(crate::Error::ContextMismatch { .. })));
            assert_eq!(retrieves(&cipher), retrieved, "before any key");
        }

        /// A batch whose rows leave a `"null": "sql"` field out in different
        /// places, under a context field: each group is composed without
        /// its absent fields, every row's stored context is checked against
        /// the expected one, and one row stored under another tenant
        /// refuses the batch before any key is retrieved.
        #[tokio::test]
        async fn a_batch_with_absent_fields_checks_every_rows_context() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan(obj(vec![
                ("context_field", s("tenant")),
                (
                    "tenant",
                    typed(identity("tenant"), &["passthrough"], "string"),
                ),
                ("age", typed(identity("age"), &["c", "eq"], "uint32")),
                (
                    "score",
                    obj(vec![
                        ("context", identity("score")),
                        ("outputs", strings(&["c"])),
                        ("type", s("uint32")),
                        ("null", s("sql")),
                    ]),
                ),
            ]))
            .expect("parses");
            let row = |tenant: &str, age: u32, score: Option<u32>| {
                let mut entries = vec![("tenant", s(tenant)), ("age", Tree::UInt32(age))];
                if let Some(score) = score {
                    entries.push(("score", Tree::UInt32(score)));
                }
                obj(entries)
            };

            let batch = Tree::Array(vec![
                row("tenants/acme", 1, Some(10)),
                row("tenants/acme", 2, None),
                row("tenants/acme", 3, Some(30)),
            ]);
            let sealed = seal(&keyset, batch, &plan).await;
            let opened = decrypt(&cipher, sealed, &plan, expected("tenants/acme"))
                .expect("fits")
                .await
                .expect("every row is acme's")
                .tree();
            assert_eq!(
                opened,
                Tree::Array(vec![
                    obj(vec![
                        ("tenant", s("tenants/acme")),
                        ("age", Tree::UInt32(1)),
                        ("score", Tree::UInt32(10)),
                    ]),
                    obj(vec![
                        ("tenant", s("tenants/acme")),
                        ("age", Tree::UInt32(2)),
                        ("score", Tree::Null),
                    ]),
                    obj(vec![
                        ("tenant", s("tenants/acme")),
                        ("age", Tree::UInt32(3)),
                        ("score", Tree::UInt32(30)),
                    ]),
                ])
            );

            let batch = Tree::Array(vec![
                row("tenants/acme", 1, Some(10)),
                row("tenants/globex", 2, None),
                row("tenants/acme", 3, None),
            ]);
            let sealed = seal(&keyset, batch, &plan).await;
            let retrieved = retrieves(&cipher);
            let refused = decrypt(&cipher, sealed, &plan, expected("tenants/acme"))
                .expect("fits")
                .await;
            match refused {
                Err(crate::Error::ContextMismatch { stored }) => {
                    assert_eq!(stored.to_string(), "tenants/globex")
                }
                Err(other) => panic!("expected ContextMismatch, got {other:?}"),
                Ok(_) => panic!("a row stored under another tenant opened"),
            }
            assert_eq!(retrieves(&cipher), retrieved, "before any key");
        }
    }

    mod given_a_keyset {
        use super::*;

        fn named(name: &str) -> IdentifiedBy {
            IdentifiedBy::Name(name.to_string().into())
        }

        #[tokio::test]
        async fn refuses_a_leaf_from_another_keyset_before_any_key_is_retrieved() {
            let cipher = cipher().await;
            let acme = cipher
                .keyset(named("acme"))
                .loaded(&crate::OwnIdentity)
                .await
                .expect("acme");
            let globex = cipher
                .keyset(named("globex"))
                .loaded(&crate::OwnIdentity)
                .await
                .expect("globex");
            let plan = the_plan();

            let sealed = seal(&acme, row(34), &plan).await;
            let err = decrypt(globex.clone(), sealed, &plan, None)
                .expect("the record fits")
                .await
                .err();
            assert!(
                matches!(
                    err,
                    Some(crate::Error::ForeignKeyset { expected, found })
                        if expected == globex.keyset_id().await.unwrap() && found == acme.keyset_id().await.unwrap()
                ),
                "another tenant's keyset refuses the leaf, naming both keysets: {err:?}"
            );
            assert_eq!(
                retrieves(&cipher),
                0,
                "refused before any key was retrieved"
            );

            let sealed = seal(&acme, row(34), &plan).await;
            let opened = object(
                decrypt(acme.clone(), sealed, &plan, None)
                    .expect("fits")
                    .await
                    .expect("its own keyset opens it"),
            );
            assert_eq!(u32_of(&opened[0].1), 34, "to what was sealed");

            let sealed = seal(&acme, row(34), &plan).await;
            let opened = object(open(&cipher, sealed, &plan).await);
            assert_eq!(
                u32_of(&opened[0].1),
                34,
                "the client opens a leaf from any of its keysets"
            );
        }

        #[tokio::test]
        async fn debug_names_the_keyset_a_reference_is_confined_to() {
            let cipher = cipher().await;
            let any = format!("{:?}", CipherRef::from(&cipher));
            assert!(any.contains("keyset_id: None"), "{any}");
            let keyset = cipher.default_keyset();
            let one = format!("{:?}", CipherRef::from(&keyset));
            assert!(
                one.contains(&format!("{:?}", keyset.keyset_id().await.unwrap())),
                "{one}"
            );
        }
    }

    /// The typed helper the tests lean on, pinned in passing: a field's
    /// list context and the typed label agree, so a test written against
    /// either is the same test.
    #[test]
    fn the_field_context_is_the_typed_label() {
        use crate::IntoAad;
        assert_eq!(
            the_plan().fields()[0]
                .context()
                .clone()
                .into_inner()
                .into_aad()
                .as_bytes(),
            Label::parse("users/age")
                .expect("label")
                .into_aad()
                .as_bytes(),
            "a field's list context is the label"
        );
    }

    /// A field that says how to store a value that is not there (`"null"`,
    /// #1298): sealed, as long as a value, or left out of the record.
    mod given_a_field_that_stores_a_null {
        use super::*;

        fn nullable(context: Tree, outputs: &[&str], ty: Option<&str>, null: &str) -> Tree {
            let mut entries = vec![("context", context), ("outputs", strings(outputs))];
            if let Some(ty) = ty {
                entries.push(("type", s(ty)));
            }
            entries.push(("null", s(null)));
            obj(entries)
        }

        fn date(days: i32) -> Tree {
            Tree::Typed(Logical::Date, Box::new(Tree::Int32(days)))
        }

        /// The length of the sealed leaf under a stored field's `"c"`.
        fn sealed_len(record: &StackCipherText, field: &str) -> usize {
            let CipherText::Map(fields) = record else {
                panic!("a record is a map");
            };
            let Some((_, CipherText::Map(outputs))) = fields.iter().find(|(name, _)| name == field)
            else {
                panic!("{field} is stored");
            };
            match outputs.iter().find(|(key, _)| key == "c") {
                Some((_, CipherText::Single(leaf))) => leaf.to_bytes().len(),
                other => panic!("{field}'s \"c\" is one leaf: {other:?}"),
            }
        }

        fn field_names(record: &StackCipherText) -> Vec<&str> {
            match record {
                CipherText::Map(fields) => fields.iter().map(|(name, _)| name.as_str()).collect(),
                _ => panic!("a record is a map"),
            }
        }

        #[test]
        fn the_plan_reads_how_each_field_stores_a_null() {
            let parsed = plan(obj(vec![
                (
                    "dob",
                    nullable(label("dob"), &["c"], Some("date"), "sealed"),
                ),
                (
                    "age",
                    nullable(label("age"), &["c", "eq"], Some("uint32"), "sql"),
                ),
                ("nick", spec(label("nick"), &["c"])),
            ]))
            .expect("parses");
            let nulls: Vec<_> = parsed.fields().iter().map(FieldPlan::null).collect();
            assert_eq!(nulls, [Some(NullMode::Sealed), Some(NullMode::Sql), None]);
            assert_eq!(NullMode::Sealed.name(), "sealed");
            assert_eq!(NullMode::Sql.name(), "sql");
        }

        /// Each field a null cannot be stored in as its `"null"` says is
        /// refused when the plan is built, naming the field.
        #[test]
        fn a_field_that_cannot_store_its_null_so_is_refused() {
            let cases = [
                (
                    "an unknown mode",
                    nullable(label("f"), &["c"], Some("date"), "absent"),
                    Reason::UnknownNull,
                ),
                (
                    "a null mode that is not text",
                    obj(vec![
                        ("context", label("f")),
                        ("outputs", strings(&["c"])),
                        ("null", Tree::Bool(true)),
                    ]),
                    Reason::UnknownNull,
                ),
                (
                    "a passthrough",
                    nullable(label("f"), &["passthrough"], None, "sql"),
                    Reason::NullPassthrough,
                ),
                (
                    "a sealed null of text",
                    nullable(label("f"), &["c"], Some("string"), "sealed"),
                    Reason::SealedNullType,
                ),
                (
                    "a sealed null of bytes",
                    nullable(label("f"), &["c"], Some("bytes"), "sealed"),
                    Reason::SealedNullType,
                ),
                (
                    "a sealed null of no declared type",
                    nullable(label("f"), &["c"], None, "sealed"),
                    Reason::SealedNullType,
                ),
                (
                    "a sealed null beside an order term",
                    nullable(label("f"), &["c", "ore"], Some("int64"), "sealed"),
                    Reason::SealedNullIndex,
                ),
                (
                    "a sealed null beside equality and an order term",
                    nullable(label("f"), &["c", "eq", "ore"], Some("int64"), "sealed"),
                    Reason::SealedNullIndex,
                ),
                (
                    "a sealed null of an order term alone",
                    nullable(label("f"), &["ore"], Some("int64"), "sealed"),
                    Reason::SealedNullIndex,
                ),
            ];
            for (what, field, reason) in cases {
                let refused = plan(obj(vec![("f", field)])).err();
                assert!(
                    matches!(
                        &refused,
                        Some(Error::Plan { field: Some(f), reason: r, .. }) if f == "f" && *r == reason
                    ),
                    "{what}: {refused:?}"
                );
            }
        }

        /// A null sealed under `"sealed"` is a leaf as long as a value of
        /// the field's type, opens as a null, and costs a data key as a
        /// value does, for every kind of fixed width. A boolean's null is
        /// the plain null, already as long. A decimal held in 64 bits is
        /// sealed in 128, as its null is, and opens in 128.
        #[tokio::test]
        async fn a_sealed_null_is_as_long_as_a_value_and_opens_as_a_null() {
            use vitaminc_aead::plaintext::TimeUnit;
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let typed = |logical, value| Tree::Typed(logical, Box::new(value));
            let fields = [
                ("flag", "bool", Tree::Bool(true)),
                ("i8", "int8", Tree::Int8(-8)),
                ("i16", "int16", Tree::Int16(-16)),
                ("i32", "int32", Tree::Int32(-32)),
                ("i64", "int64", Tree::Int64(-64)),
                ("i128", "int128", Tree::Int128(-128)),
                ("u8", "uint8", Tree::UInt8(8)),
                ("u16", "uint16", Tree::UInt16(16)),
                ("u32", "uint32", Tree::UInt32(32)),
                ("u64", "uint64", Tree::UInt64(64)),
                ("u128", "uint128", Tree::UInt128(128)),
                ("f32", "float32", Tree::Float32(1.5)),
                ("score", "float64", Tree::Float64(1.5)),
                (
                    "price",
                    "decimal",
                    typed(Logical::Decimal { scale: 2 }, Tree::Int128(150)),
                ),
                (
                    "price64",
                    "decimal",
                    typed(Logical::Decimal { scale: 2 }, Tree::Int64(150)),
                ),
                ("dob", "date", date(19_000)),
                (
                    "seen",
                    "timestamp",
                    typed(Logical::Timestamp(TimeUnit::Nanos), Tree::Int128(1)),
                ),
                ("id", "uuid", typed(Logical::Uuid, Tree::Bytes(vec![7; 16]))),
            ];
            let plan = plan(obj(fields
                .iter()
                .map(|(name, kind, _)| (*name, nullable(label(name), &["c"], Some(kind), "sealed")))
                .collect()))
            .expect("parses");
            let present = obj(fields
                .iter()
                .map(|(name, _, value)| (*name, value.clone()))
                .collect());
            let absent = obj(fields
                .iter()
                .map(|(name, _, _)| (*name, Tree::Null))
                .collect());
            check_source(absent.clone(), &plan).expect("a null fits a field that seals one");
            let with = seal(&keyset, present.clone(), &plan).await;
            let without = seal(&keyset, absent.clone(), &plan).await;
            for (field, kind, _) in &fields {
                assert_eq!(
                    sealed_len(&without, field),
                    sealed_len(&with, field),
                    "{kind}: an absent value is as long as a present one"
                );
            }
            let again = seal(&keyset, absent.clone(), &plan).await;
            check_record(again, &plan, None).expect("the stored nulls fit the plan");
            let widened = obj(fields
                .iter()
                .map(|(name, _, value)| match *name {
                    "price64" => (
                        *name,
                        typed(Logical::Decimal { scale: 2 }, Tree::Int128(150)),
                    ),
                    _ => (*name, value.clone()),
                })
                .collect());
            assert_eq!(open(&cipher, without, &plan).await, absent);
            assert_eq!(open(&cipher, with, &plan).await, widened);
        }

        /// The term under a stored field's output key, as its bytes.
        fn stored_term(record: &StackCipherText, field: &str, key: &str) -> Vec<u8> {
            let CipherText::Map(fields) = record else {
                panic!("a record is a map");
            };
            let Some((_, CipherText::Map(outputs))) = fields.iter().find(|(name, _)| name == field)
            else {
                panic!("{field} is stored");
            };
            match outputs.iter().find(|(k, _)| k == key) {
                Some((_, CipherText::Passthrough(payload))) => {
                    passthrough_bytes(payload).expect("a term is bytes")
                }
                other => panic!("{field}'s {key} is a term: {other:?}"),
            }
        }

        /// A null sealed beside an equality index stores the term every null
        /// of the field shares (#1298): the absent rows are one equality
        /// group, as any repeated value is, and an `eq` query of a null finds
        /// them. The ciphertext still does not show which they are.
        #[tokio::test]
        async fn a_sealed_null_stores_its_equality_term_and_a_query_finds_it() {
            use crate::dynamic::{query_term, NoTargets, Op, Operand};
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan(obj(vec![
                (
                    "age",
                    nullable(label("age"), &["c", "eq"], Some("uint32"), "sealed"),
                ),
                (
                    "rank",
                    nullable(label("rank"), &["c", "eq", "ore"], Some("uint32"), "sql"),
                ),
            ]))
            .expect("parses");
            let row = |age: Tree| obj(vec![("age", age), ("rank", Tree::UInt32(1))]);
            let sealed = seal(
                &keyset,
                Tree::Array(vec![
                    row(Tree::UInt32(34)),
                    row(Tree::Null),
                    row(Tree::Null),
                ]),
                &plan,
            )
            .await;
            let CipherText::Sequence(rows) = &sealed else {
                panic!("a batch is a sequence");
            };
            let terms: Vec<Vec<u8>> = rows
                .iter()
                .map(|row| stored_term(row, "age", "eq"))
                .collect();
            assert_eq!(terms[1], terms[2], "every null shares one term");
            assert_ne!(terms[0], terms[1], "and no value has it");
            assert_eq!(
                sealed_len(&rows[1], "age"),
                sealed_len(&rows[0], "age"),
                "the ciphertext is as long as a value's"
            );

            let query = |field: &str, op: Op| {
                query_term(&keyset, &plan, field, op, &Tree::Null, &NoTargets)
            };
            let null = query("age", Op::Eq)
                .expect("eq takes a null")
                .await
                .expect("a term");
            assert_eq!(null.operand(), &Operand::One(terms[1].clone()));
            let value = query_term(&keyset, &plan, "age", Op::Eq, Tree::UInt32(34), &NoTargets)
                .expect("eq takes a value")
                .await
                .expect("a term");
            assert_eq!(value.operand(), &Operand::One(terms[0].clone()));

            // A null has no order term, and a `"sql"` field stores none for
            // its nulls, which are SQL NULL.
            for (field, op) in [("rank", Op::Eq), ("rank", Op::Lt)] {
                let refused = query(field, op).err();
                assert!(
                    matches!(&refused, Some(Error::Source { field: Some(f), reason: Reason::NullQuery, .. }) if f == field),
                    "{field} {op}: {refused:?}"
                );
            }
            let opened = open(&cipher, sealed, &plan).await;
            assert_eq!(
                opened,
                Tree::Array(vec![
                    row(Tree::UInt32(34)),
                    row(Tree::Null),
                    row(Tree::Null)
                ])
            );
        }

        /// Under `"sql"` a null, or a row with no entry for the field, is
        /// left out of the stored record: no ciphertext, no term, no key.
        /// The rest of the batch is one call, and every row opens with a
        /// null for the field it left out.
        #[tokio::test]
        async fn a_sql_null_leaves_the_field_out_and_opens_as_a_null() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan(obj(vec![
                (
                    "age",
                    nullable(label("age"), &["c", "eq", "ore"], Some("uint32"), "sql"),
                ),
                ("email", spec(label("email"), &["c"])),
            ]))
            .expect("parses");
            let rows = Tree::Array(vec![
                obj(vec![("age", Tree::UInt32(34)), ("email", s("a@x"))]),
                obj(vec![("age", Tree::Null), ("email", s("b@x"))]),
                obj(vec![("email", s("c@x"))]),
                obj(vec![("age", Tree::UInt32(35)), ("email", s("d@x"))]),
            ]);
            check_source(rows.clone(), &plan).expect("an absent field fits");
            let before = generates(&cipher);
            let sealed = seal(&keyset, rows.clone(), &plan).await;
            assert_eq!(generates(&cipher) - before, 1, "one call for every group");
            let CipherText::Sequence(stored) = &sealed else {
                panic!("a batch is a sequence");
            };
            let names: Vec<Vec<&str>> = stored.iter().map(field_names).collect();
            assert_eq!(
                names,
                [
                    vec!["age", "email"],
                    vec!["email"],
                    vec!["email"],
                    vec!["age", "email"],
                ]
            );
            let again = seal(&keyset, rows, &plan).await;
            check_record(again, &plan, None).expect("the stored rows fit the plan");
            let opened = open(&cipher, sealed, &plan).await;
            assert_eq!(
                opened,
                Tree::Array(vec![
                    obj(vec![("age", Tree::UInt32(34)), ("email", s("a@x"))]),
                    obj(vec![("age", Tree::Null), ("email", s("b@x"))]),
                    obj(vec![("age", Tree::Null), ("email", s("c@x"))]),
                    obj(vec![("age", Tree::UInt32(35)), ("email", s("d@x"))]),
                ])
            );
        }
    }

    mod given_a_typed_field {
        use super::*;

        fn age_plan(ty: &str) -> Plan {
            plan(obj(vec![(
                "age",
                typed(label("age"), &["c", "eq", "ore"], ty),
            )]))
            .expect("a typed plan parses")
        }

        #[test]
        fn the_plan_parses_the_type_and_an_untyped_field_has_none() {
            let parsed = plan(obj(vec![
                ("age", typed(label("age"), &["c", "ore"], "uint64")),
                ("bio", typed(label("bio"), &["c", "match"], "string")),
                ("notes", spec(label("notes"), &["c"])),
            ]))
            .expect("parses");
            let types: Vec<_> = parsed.fields().iter().map(FieldPlan::field_type).collect();
            assert_eq!(
                types,
                [Some(ValueKind::UInt64), Some(ValueKind::String), None]
            );
        }

        /// The parser applies `"type"` after it has read every key, so a
        /// spec that declares its type before its outputs is checked the
        /// same way: admitted when the type admits the indexes, refused
        /// when it does not.
        #[test]
        fn the_plan_reads_a_type_given_before_the_outputs() {
            let early = |ty: &str| {
                obj(vec![
                    ("type", s(ty)),
                    ("outputs", strings(&["c", "eq"])),
                    ("context", label("age")),
                ])
            };
            let parsed = plan(obj(vec![("age", early("uint64"))])).expect("parses");
            assert_eq!(parsed.fields()[0].field_type(), Some(ValueKind::UInt64));
            assert_eq!(
                parsed.fields()[0].outputs(),
                [Output::Ciphertext, Output::Term(IndexSpec::Equality)]
            );
            let refused = plan(obj(vec![("age", early("bool"))]));
            assert!(
                matches!(refused, Err(Error::Plan { .. })),
                "equality on a boolean is refused whatever the key order: {refused:?}"
            );
        }

        #[test]
        fn the_plan_refuses_an_unresolvable_type_or_one_that_does_not_admit_an_index() {
            let refused: [(&str, Tree); 9] = [
                ("an unknown type", typed(label("x"), &["c"], "u64")),
                (
                    "a type in the wrong case",
                    typed(label("x"), &["c"], "UInt64"),
                ),
                (
                    "a type that is not a string",
                    obj(vec![
                        ("context", label("x")),
                        ("outputs", strings(&["c"])),
                        ("type", Tree::UInt32(6)),
                    ]),
                ),
                (
                    "a type given twice",
                    obj(vec![
                        ("context", label("x")),
                        ("outputs", strings(&["c"])),
                        ("type", s("string")),
                        ("type", s("string")),
                    ]),
                ),
                (
                    "match on an integer",
                    typed(label("x"), &["c", "match"], "int64"),
                ),
                ("equality on a bool", typed(label("x"), &["eq"], "bool")),
                ("order on a bool", typed(label("x"), &["c", "ore"], "bool")),
                ("ope on a bool", typed(label("x"), &["ope"], "bool")),
                (
                    "order on a composite",
                    typed(label("x"), &["c", "ore"], "object"),
                ),
            ];
            for (label_, field) in refused {
                let result = plan(obj(vec![("x", field)]));
                assert!(
                    matches!(result, Err(Error::Plan { .. })),
                    "{label_}: {result:?}"
                );
            }
        }

        #[test]
        fn a_hand_built_field_takes_a_type_its_indexes_admit_and_refuses_one_they_do_not() {
            let field = FieldPlan::new(
                "age",
                context(label("age")).expect("context"),
                vec![Output::Ciphertext, Output::Term(IndexSpec::Equality)],
            )
            .expect("field");
            assert_eq!(field.field_type(), None, "untyped until declared");
            let typed = field
                .clone()
                .with_type(ValueKind::UInt32)
                .expect("equality admits a u32");
            assert_eq!(typed.field_type(), Some(ValueKind::UInt32));
            assert!(matches!(
                field.with_type(ValueKind::Bool),
                Err(Error::Plan { .. })
            ));
            let sealed_only = FieldPlan::new(
                "doc",
                context(label("doc")).expect("context"),
                vec![Output::Ciphertext],
            )
            .expect("field")
            .with_type(ValueKind::Object)
            .expect("a composite with no index is a plain sealed field");
            assert_eq!(sealed_only.field_type(), Some(ValueKind::Object));
        }

        /// The engine reads the tag rather than trusting the binding: a
        /// value that is not of the field's type and does not convert to it
        /// exactly is refused, before any key is minted, by `check_source`
        /// alike.
        #[tokio::test]
        async fn encrypt_refuses_a_value_that_does_not_convert_with_no_key_request() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let u64_plan = age_plan("uint64");
            let check = check_source(obj(vec![("age", Tree::Float64(34.5))]), &u64_plan);
            assert!(
                matches!(&check, Err(error) if error.reason() == Some(Reason::FieldType)),
                "check_source refuses it too: {check:?}"
            );
            for (label_, value) in [
                ("a fraction for a uint64 field", Tree::Float64(34.5)),
                ("a negative for a uint64 field", Tree::Int64(-1)),
                ("text for a uint64 field", s("34")),
                ("a bool for a uint64 field", Tree::Bool(true)),
                ("null for a uint64 field", Tree::Null),
            ] {
                let result = encrypt(&keyset, obj(vec![("age", value)]), &u64_plan).err();
                assert!(
                    matches!(&result, Some(Error::Source { field: Some(field), reason: Reason::FieldType, .. }) if field == "age"),
                    "{label_}: {result:?}"
                );
            }
            let as_u32 = age_plan("uint32");
            let result = encrypt(
                &keyset,
                obj(vec![("age", Tree::UInt64(u64::from(u32::MAX) + 1))]),
                &as_u32,
            )
            .err();
            assert!(
                matches!(result, Some(Error::Source { .. })),
                "a u64 past a uint32: {result:?}"
            );
            let as_string =
                plan(obj(vec![("age", typed(label("age"), &["c"], "string"))])).expect("plan");
            let result = encrypt(&keyset, obj(vec![("age", Tree::UInt32(34))]), &as_string).err();
            assert!(
                matches!(result, Some(Error::Source { .. })),
                "a u32 for a string field: {result:?}"
            );
            assert_eq!(generates(&cipher), 0, "refused before any key request");
        }

        #[tokio::test]
        async fn a_value_of_the_type_round_trips_and_its_terms_are_the_typed_terms() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = age_plan("uint64");
            let sealed = seal(&keyset, obj(vec![("age", Tree::UInt64(34))]), &plan).await;
            let mut row = map(sealed);
            let mut age = map(node(&mut row, "age"));
            let eq = term_bytes(&node(&mut age, "eq"));
            let typed: EqualityTerm = 34u64
                .encrypt_into_with_context(&keyset, nonempty!("users").with("age"))
                .await
                .expect("typed");
            assert_eq!(eq, typed.into_bytes().to_vec(), "the u64 term");

            let sealed = seal(&keyset, obj(vec![("age", Tree::UInt64(34))]), &plan).await;
            let opened = open(&cipher, sealed, &plan).await;
            let fields = object(opened);
            assert!(matches!(&fields[..], [(name, Tree::UInt64(34))] if name == "age"));
        }

        /// A row sealed as one type and read under a plan declaring another
        /// is refused, not handed back as the wrong type. The tag is inside
        /// the AEAD envelope, so this is a plan disagreeing with its data,
        /// never tampering, and it is caught once the leaf is open — which
        /// is the pending's failure, not the preflight's.
        #[tokio::test]
        async fn decrypt_refuses_a_value_that_opens_to_another_type() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let untyped = plan(obj(vec![("age", spec(label("age"), &["c"]))])).expect("plan");
            let sealed = seal(&keyset, obj(vec![("age", Tree::UInt64(34))]), &untyped).await;
            let as_int64 =
                plan(obj(vec![("age", typed(label("age"), &["c"], "int64"))])).expect("plan");
            let result = decrypt(&cipher, sealed, &as_int64, None)
                .expect("the shape fits")
                .await;
            let refused = plan_error(result.expect_err("refused"));
            assert_eq!(
                refused,
                PlanError::FieldType {
                    field: "age".into(),
                    expected: "int64",
                },
                "the field and the declared type"
            );
            assert_eq!(
                refused.to_string(),
                r#"field "age" is not an int64"#,
                "the message names no kind the value opened as"
            );

            let sealed = seal(&keyset, obj(vec![("age", Tree::UInt64(34))]), &untyped).await;
            let as_uint64 =
                plan(obj(vec![("age", typed(label("age"), &["c"], "uint64"))])).expect("plan");
            let opened = open(&cipher, sealed, &as_uint64).await;
            assert_eq!(u64_of(&object(opened)[0].1), 34, "the declared type opens");
        }

        /// One row stored as another kind fails the whole batch, as the
        /// CHANGELOG says. The other rows are not returned.
        #[tokio::test]
        async fn decrypt_fails_a_batch_when_one_row_opens_to_another_type() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let untyped = plan(obj(vec![("age", spec(label("age"), &["c"]))])).expect("plan");
            let rows = Tree::Array(vec![
                obj(vec![("age", Tree::UInt64(34))]),
                obj(vec![("age", Tree::Float64(34.0))]),
            ]);
            let sealed = seal(&keyset, rows, &untyped).await;
            let as_uint64 =
                plan(obj(vec![("age", typed(label("age"), &["c"], "uint64"))])).expect("plan");
            let result = decrypt(&cipher, sealed, &as_uint64, None)
                .expect("the shape fits")
                .await;
            assert_eq!(
                plan_error(result.expect_err("the batch is refused")),
                PlanError::FieldType {
                    field: "age".into(),
                    expected: "uint64",
                },
                "the field and the declared type"
            );
        }

        /// A field is declared as an object, and its stored value decrypts
        /// to a list, a scalar, or a null. The error names the field and the
        /// declared type. The error never names the kind that the value
        /// decrypted to. That kind was inside the ciphertext, so it is part
        /// of the plaintext. The payload has no `found`, and the message
        /// names no kind.
        #[tokio::test]
        async fn decrypt_never_says_what_a_field_opened_as() {
            use crate::ErrorPayload;
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let untyped = plan(obj(vec![("doc", spec(label("doc"), &["c"]))])).expect("plan");
            let as_object =
                plan(obj(vec![("doc", typed(label("doc"), &["c"], "object"))])).expect("plan");
            for (what, stored) in [
                ("a list", Tree::Array(vec![s("secret")])),
                ("a string", s("secret")),
                ("a null", Tree::Null),
                ("a uint32", Tree::UInt32(7)),
            ] {
                let sealed = seal(&keyset, obj(vec![("doc", stored)]), &untyped).await;
                let result = decrypt(&cipher, sealed, &as_object, None)
                    .expect("the shape fits")
                    .await;
                let refused = plan_error(result.expect_err("refused"));
                assert_eq!(
                    refused,
                    PlanError::FieldType {
                        field: "doc".into(),
                        expected: "object",
                    },
                    "{what}"
                );
                let payload = refused.payload();
                assert_eq!(
                    serde_json::Value::Object(payload.clone()),
                    serde_json::json!({ "field": "doc", "expected": "object" }),
                    "{what}: the payload has no found"
                );
                let message = refused.to_string();
                assert_eq!(
                    message, r#"field "doc" is not an object"#,
                    "{what}: the message names no kind"
                );
                for kind in ["list", "array", "string", "null", "uint32", "secret"] {
                    assert!(!message.contains(kind), "{what}: {kind} in {message}");
                }
            }
        }

        /// The migration path the CHANGELOG gives for rows stored as
        /// another kind: a plan that gives the field only `"c"` and no
        /// `"type"` opens a row of any kind, whatever indexes it was sealed
        /// with, and the value, converted to the declared kind, seals again
        /// under the typed plan and opens there.
        #[tokio::test]
        async fn a_ciphertext_only_untyped_plan_reads_rows_of_any_kind() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let as_uint32 = seal(
                &keyset,
                obj(vec![("age", Tree::UInt32(34))]),
                &age_plan("uint32"),
            )
            .await;
            let as_int64 = seal(
                &keyset,
                obj(vec![("age", Tree::Int64(34))]),
                &age_plan("int64"),
            )
            .await;
            let read = plan(obj(vec![("age", spec(label("age"), &["c"]))])).expect("plan");

            let opened = object(open(&cipher, as_uint32, &read).await);
            assert!(
                matches!(opened[0].1, Tree::UInt32(34)),
                "a uint32 row opens as one"
            );
            let opened = object(open(&cipher, as_int64, &read).await);
            let Tree::Int64(value) = opened[0].1 else {
                panic!("an int64 row opens as one")
            };

            let converted = u32::try_from(value).expect("fits");
            let resealed = seal(
                &keyset,
                obj(vec![("age", Tree::UInt32(converted))]),
                &age_plan("uint32"),
            )
            .await;
            let reopened = object(open(&cipher, resealed, &age_plan("uint32")).await);
            assert_eq!(u32_of(&reopened[0].1), 34);
        }

        /// In a batch, each opened value is checked against its own field,
        /// not the first field's.
        #[tokio::test]
        async fn decrypt_checks_each_field_against_its_own_type() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan(obj(vec![
                ("age", typed(label("age"), &["c"], "uint64")),
                ("name", typed(label("name"), &["c"], "string")),
            ]))
            .expect("plan");
            let rows = Tree::Array(vec![
                obj(vec![("age", Tree::UInt64(1)), ("name", s("a"))]),
                obj(vec![("age", Tree::UInt64(2)), ("name", s("b"))]),
            ]);
            let sealed = seal(&keyset, rows, &plan).await;
            let opened = array(open(&cipher, sealed, &plan).await);
            assert_eq!(opened.len(), 2);
            let second = object(opened.into_iter().nth(1).expect("row"));
            assert_eq!(keys(&second), ["age", "name"]);
            assert_eq!(u64_of(&second[0].1), 2);
            assert_eq!(text_of(&second[1].1), "b");
        }

        /// The query side: a host's `34` (a float, from JavaScript) read as
        /// the field's type derives the term the field stores.
        #[tokio::test]
        async fn a_query_value_read_as_the_field_type_finds_the_stored_term() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = age_plan("uint64");
            let field = &plan.fields()[0];
            let sealed = seal(&keyset, obj(vec![("age", Tree::UInt64(34))]), &plan).await;
            let mut row = map(sealed);
            let mut age = map(node(&mut row, "age"));
            let stored = term_bytes(&node(&mut age, "eq"));

            let declared = field.field_type().expect("typed");
            let value = crate::dynamic::read(declared, Tree::Float64(34.0)).expect("an exact 34");
            let query = term(
                &keyset,
                &value,
                &IndexSpec::Equality,
                field.context().clone(),
            )
            .await
            .expect("query term");
            assert_eq!(query, stored);
        }

        /// An index-only field has no ciphertext, so it is not among the
        /// opened values. The typed field after it is checked against its
        /// own type, not against the index-only field's.
        #[tokio::test]
        async fn decrypt_skips_an_index_only_field_when_it_checks_types() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan(obj(vec![
                ("age", typed(label("age"), &["eq"], "uint64")),
                ("name", typed(label("name"), &["c"], "string")),
            ]))
            .expect("plan");
            let sealed = seal(
                &keyset,
                obj(vec![("age", Tree::UInt64(34)), ("name", s("bob"))]),
                &plan,
            )
            .await;
            let opened = object(open(&cipher, sealed, &plan).await);
            assert_eq!(keys(&opened), ["name"]);
            assert_eq!(text_of(&opened[0].1), "bob");
        }

        /// A typed composite field opens as its declared kind, with its
        /// entries, including when it is empty: an empty `[]` that opened
        /// as `{}` would fail every read of an `"array"` field.
        #[tokio::test]
        async fn a_typed_composite_field_round_trips_even_when_empty() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            for (ty, value, len) in [
                ("object", obj(vec![("home", s("a@x"))]), 1),
                ("object", Tree::Object(vec![]), 0),
                ("array", Tree::Array(vec![s("a"), Tree::UInt32(1)]), 2),
                ("array", Tree::Array(vec![]), 0),
            ] {
                let plan = plan(obj(vec![("doc", typed(label("doc"), &["c"], ty))])).expect("plan");
                let sealed = seal(&keyset, obj(vec![("doc", value)]), &plan).await;
                let opened = open(&cipher, sealed, &plan).await;
                let (_, doc) = object(opened).into_iter().next().expect("doc");
                match (ty, doc) {
                    ("object", Tree::Object(entries)) => assert_eq!(entries.len(), len),
                    ("array", Tree::Array(items)) => assert_eq!(items.len(), len),
                    (ty, _) => panic!("a {ty} field opened as another kind"),
                }
            }
        }

        /// `check_record` does not open anything, so it cannot see a
        /// typed field's type: the tag is inside the AEAD envelope. A
        /// record sealed as another type passes it, and only awaiting
        /// `decrypt` refuses it.
        #[tokio::test]
        async fn check_record_accepts_a_record_sealed_as_another_type() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let untyped = plan(obj(vec![("age", spec(label("age"), &["c"]))])).expect("plan");
            let as_uint64 =
                plan(obj(vec![("age", typed(label("age"), &["c"], "uint64"))])).expect("plan");

            let sealed = seal(&keyset, obj(vec![("age", Tree::UInt32(34))]), &untyped).await;
            check_record(sealed, &as_uint64, None)
                .expect("the type is not visible without opening");

            let sealed = seal(&keyset, obj(vec![("age", Tree::UInt32(34))]), &untyped).await;
            let result = decrypt(&cipher, sealed, &as_uint64, None)
                .expect("the shape fits")
                .await;
            assert!(
                matches!(result, Err(crate::Error::Plan(PlanError::FieldType { .. }))),
                "decrypt is where the type is checked: {:?}",
                result.err()
            );
        }

        /// Every index a typed field can declare stores the term a binding's
        /// probe derives under the field's context: ORE and OPE over a
        /// `uint32` and a `string`, and a match index under non-default
        /// options over a `string`, through the output key each rides under.
        #[tokio::test]
        async fn a_typed_field_stores_the_term_the_dynamic_probe_derives() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let wide = IndexSpec::Match(crate::sem::MatchOptions {
                k: 6,
                m: 1024,
                ..crate::sem::MatchOptions::default()
            });
            for (ty, kind) in [
                ("uint32", IndexSpec::Equality),
                ("uint32", IndexSpec::Ore),
                ("uint32", IndexSpec::Ope),
                ("string", IndexSpec::Equality),
                ("string", IndexSpec::Ore),
                ("string", IndexSpec::Ope),
                (
                    "string",
                    IndexSpec::Match(crate::sem::MatchOptions::default()),
                ),
                ("string", wide),
            ] {
                let value = || match ty {
                    "uint32" => Tree::UInt32(34),
                    _ => s("al smith"),
                };
                let plan = plan(obj(vec![(
                    "f",
                    obj(vec![
                        ("context", label("f")),
                        (
                            "outputs",
                            Tree::Array(vec![s("c"), crate::dynamic::test_frame::value_of(&kind)]),
                        ),
                        ("type", s(ty)),
                    ]),
                )]))
                .expect("plan");
                let mut fields = map(seal(&keyset, obj(vec![("f", value())]), &plan).await);
                let mut f = map(node(&mut fields, "f"));
                let stored = term_bytes(&node(&mut f, kind.key()));
                let probe = term(&keyset, &value(), &kind, plan.fields()[0].context().clone())
                    .await
                    .expect("probe");
                assert_eq!(stored, probe, "{ty} {kind}");
                assert!(!stored.is_empty(), "{ty} {kind}");
            }
        }

        /// A passthrough field with a declared type carries only values of
        /// that type, in and out.
        #[tokio::test]
        async fn a_typed_passthrough_field_is_checked_both_ways() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan(obj(vec![
                ("age", typed(label("age"), &["c"], "uint32")),
                ("id", typed(label("id"), &["passthrough"], "uint64")),
            ]))
            .expect("plan");
            let refused = encrypt(
                &keyset,
                obj(vec![("age", Tree::UInt32(1)), ("id", s("7"))]),
                &plan,
            )
            .err();
            assert!(matches!(refused, Some(Error::Source { .. })), "{refused:?}");
            // A value that converts exactly is carried at the declared type.
            let sealed = seal(
                &keyset,
                obj(vec![("age", Tree::UInt32(1)), ("id", Tree::UInt32(7))]),
                &plan,
            )
            .await;
            let mut fields = map(sealed);
            let CipherText::Map(mut id) = node(&mut fields, "id") else {
                panic!("outputs")
            };
            let CipherText::Passthrough(carried) = node(&mut id, "passthrough") else {
                panic!("a passthrough")
            };
            assert_eq!(
                passthrough_tree(&carried),
                Some(Tree::UInt64(7)),
                "a passthrough is carried as it came"
            );
            let sealed = seal(
                &keyset,
                obj(vec![("age", Tree::UInt32(1)), ("id", Tree::UInt64(7))]),
                &plan,
            )
            .await;
            let mut fields = map(sealed);
            let age = node(&mut fields, "age");
            fields.push(("age".to_string(), age));
            let _ = node(&mut fields, "id");
            fields.push((
                "id".to_string(),
                CipherText::Map(vec![("passthrough".to_string(), forged(Tree::UInt32(7)))]),
            ));
            let refused = decrypt(&cipher, CipherText::Map(fields), &plan, None).err();
            assert!(matches!(refused, Some(Error::Record { .. })), "{refused:?}");
        }
    }

    /// A write reads each typed field's value as the field's type, by the
    /// rules a query reads its input by: a number converts when the
    /// conversion is exact, and nothing else converts.
    mod given_a_value_of_another_type {
        use super::*;

        /// A plan of one field, `v`, of type `ty`, sealed and indexed by
        /// `outputs`.
        fn plan_of(ty: &str, outputs: &[&str]) -> Plan {
            plan(obj(vec![("v", typed(label("v"), outputs, ty))])).expect("plan")
        }

        /// The one field's ciphertext length and its terms, by index key.
        fn outputs_of(sealed: &StackCipherText) -> (usize, Vec<(String, Vec<u8>)>) {
            let CipherText::Map(fields) = sealed else {
                panic!("a record")
            };
            let [(_, CipherText::Map(outputs))] = &fields[..] else {
                panic!("one field of outputs")
            };
            let mut length = 0;
            let mut terms = Vec::new();
            for (key, output) in outputs {
                match output {
                    CipherText::Single(leaf) => length = leaf.to_bytes().len(),
                    CipherText::Passthrough(_) => terms.push((key.clone(), term_bytes(output))),
                    _ => panic!("{key}: not a leaf or a term"),
                }
            }
            (length, terms)
        }

        fn decimal(mantissa: i128) -> Tree {
            Tree::Typed(
                Logical::Decimal { scale: 0 },
                Box::new(Tree::Int128(mantissa)),
            )
        }

        /// The value a write converts, as `(type, outputs, sent, at the
        /// declared width)`.
        fn converted() -> Vec<(&'static str, &'static [&'static str], Tree, Tree)> {
            vec![
                ("int8", &["c", "eq"], Tree::Int16(1), Tree::Int8(1)),
                ("uint8", &["c", "eq"], Tree::Int8(1), Tree::UInt8(1)),
                (
                    "int16",
                    &["c", "eq", "ore"],
                    Tree::UInt8(200),
                    Tree::Int16(200),
                ),
                (
                    "uint16",
                    &["c", "eq", "ope"],
                    Tree::UInt64(65_535),
                    Tree::UInt16(65_535),
                ),
                (
                    "int32",
                    &["c", "eq", "ore"],
                    Tree::Int64(34),
                    Tree::Int32(34),
                ),
                (
                    "int64",
                    &["c", "eq", "ore"],
                    Tree::Int8(34),
                    Tree::Int64(34),
                ),
                (
                    "int128",
                    &["c", "eq", "ore"],
                    Tree::Int64(1),
                    Tree::Int128(1),
                ),
                (
                    "uint128",
                    &["c", "eq", "ore"],
                    Tree::UInt64(1),
                    Tree::UInt128(1),
                ),
                // A JavaScript number is a float, and a `bigint` arrives at
                // the narrowest width that holds it.
                (
                    "uint64",
                    &["c", "eq", "ore"],
                    Tree::Float64(34.0),
                    Tree::UInt64(34),
                ),
                ("uint32", &["c", "eq"], Tree::UInt8(34), Tree::UInt32(34)),
                ("int64", &["c", "eq"], Tree::Float64(-0.0), Tree::Int64(0)),
                (
                    "float32",
                    &["c", "eq", "ore"],
                    Tree::Float64(1.5),
                    Tree::Float32(1.5),
                ),
                (
                    "float64",
                    &["c", "eq", "ore"],
                    Tree::Int32(-5),
                    Tree::Float64(-5.0),
                ),
                (
                    "float64",
                    &["c", "eq"],
                    Tree::Float32(0.5),
                    Tree::Float64(0.5),
                ),
                (
                    "decimal",
                    &["c", "eq", "ore"],
                    Tree::Int64(-34),
                    decimal(-34),
                ),
            ]
        }

        /// A value of another type that converts exactly seals to what the
        /// same value sent at the declared width seals to: the same terms,
        /// a ciphertext of the same length, and the same value opened. The
        /// ciphertext's own bytes are random, so they are not compared.
        #[tokio::test]
        async fn a_converted_write_seals_as_the_value_at_the_declared_width() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            for (ty, outputs, sent, want) in converted() {
                let plan = plan_of(ty, outputs);
                let as_sent = seal(&keyset, obj(vec![("v", sent.clone())]), &plan).await;
                let at_width = seal(&keyset, obj(vec![("v", want.clone())]), &plan).await;
                let (sent_c, sent_terms) = outputs_of(&as_sent);
                let (want_c, want_terms) = outputs_of(&at_width);
                assert_eq!(sent_terms, want_terms, "{ty} from {sent:?}: the terms");
                assert_eq!(sent_c, want_c, "{ty} from {sent:?}: the ciphertext length");
                let opened = object(open(&cipher, as_sent, &plan).await);
                assert_eq!(
                    opened,
                    [("v".to_owned(), want.clone())],
                    "{ty} from {sent:?}"
                );
            }
        }

        /// A record's slot holds the converted value, byte for byte the
        /// frame of the value at the declared width: what is sealed is
        /// that frame, so no stored byte changes.
        mod the_converted_slot {
            use super::*;
            use proptest::prelude::*;

            /// The frame a record's slot holds for `sent` under a field of
            /// type `ty`.
            fn slot(ty: &str, sent: Tree) -> Vec<u8> {
                let rows = source_rows(obj(vec![("v", sent)]), &plan_of(ty, &["c"]))
                    .expect("the value converts");
                let Rows::One(mut row) = rows else {
                    panic!("one row")
                };
                let value: OwnedFrame = row.values.take("v").expect("a slot");
                value.frame().as_bytes().to_vec()
            }

            fn frame_of(value: Tree) -> Vec<u8> {
                OwnedFrame::of(&value)
                    .expect("in the value model")
                    .frame()
                    .as_bytes()
                    .to_vec()
            }

            proptest! {
                #[test]
                fn an_integer_seals_at_the_declared_width(v in any::<i32>()) {
                    let wide = i64::from(v);
                    prop_assert_eq!(slot("int32", Tree::Int64(wide)), frame_of(Tree::Int32(v)), "int32 from Tree::Int64");
                    prop_assert_eq!(slot("int32", Tree::Float64(f64::from(v))), frame_of(Tree::Int32(v)), "int32 from Tree::Float64");
                    prop_assert_eq!(slot("int64", Tree::Int32(v)), frame_of(Tree::Int64(wide)), "int64 from Tree::Int32");
                    prop_assert_eq!(slot("int128", Tree::Int32(v)), frame_of(Tree::Int128(i128::from(v))), "int128 from Tree::Int32");
                    prop_assert_eq!(slot("float64", Tree::Int32(v)), frame_of(Tree::Float64(f64::from(v))), "float64 from Tree::Int32");
                    prop_assert_eq!(slot("decimal", Tree::Int32(v)), frame_of(decimal(i128::from(v))), "decimal from Tree::Int32");
                }

                #[test]
                fn an_unsigned_integer_seals_at_the_declared_width(v in any::<u32>()) {
                    let wide = u64::from(v);
                    prop_assert_eq!(slot("uint32", Tree::UInt64(wide)), frame_of(Tree::UInt32(v)), "uint32 from Tree::UInt64");
                    prop_assert_eq!(slot("uint32", Tree::Float64(f64::from(v))), frame_of(Tree::UInt32(v)), "uint32 from Tree::Float64");
                    prop_assert_eq!(slot("uint64", Tree::UInt32(v)), frame_of(Tree::UInt64(wide)), "uint64 from Tree::UInt32");
                    prop_assert_eq!(slot("uint128", Tree::Int64(i64::from(v))), frame_of(Tree::UInt128(u128::from(v))), "uint128 from Tree::Int64");
                }

                #[test]
                fn a_float_seals_at_the_declared_width(
                    v in any::<f32>().prop_filter("a NaN converts to nothing", |v: &f32| !v.is_nan())
                ) {
                    prop_assert_eq!(slot("float32", Tree::Float64(f64::from(v))), frame_of(Tree::Float32(v)), "float32 from Tree::Float64");
                    prop_assert_eq!(slot("float64", Tree::Float32(v)), frame_of(Tree::Float64(f64::from(v))), "float64 from Tree::Float32");
                }

                /// A value already of the declared type is the slot as it
                /// came.
                #[test]
                fn a_value_of_the_type_is_kept_as_it_came(v in any::<i64>()) {
                    prop_assert_eq!(slot("int64", Tree::Int64(v)), frame_of(Tree::Int64(v)), "int64 from Tree::Int64");
                }
            }
        }

        /// What stays refused: a conversion that would lose something, one
        /// between a number and a value that is not one, a float to a
        /// decimal, anything to or from a date, timestamp or UUID, text to
        /// a number, and a container to anything else. Refused before any
        /// key request, naming the field, with `field_type`.
        #[tokio::test]
        async fn a_value_that_does_not_convert_exactly_is_refused() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let uuid = Tree::Typed(Logical::Uuid, Box::new(Tree::Bytes(vec![7; 16])));
            let date = Tree::Typed(Logical::Date, Box::new(Tree::Int32(0)));
            let refused = [
                ("int8", Tree::Int16(300)),
                ("uint64", Tree::Int64(-1)),
                ("int32", Tree::Float64(34.5)),
                ("int64", Tree::Float64(f64::INFINITY)),
                ("float64", Tree::UInt64((1 << 53) + 1)),
                ("float32", Tree::Float64(0.1)),
                ("float32", Tree::Float64(f64::NAN)),
                ("decimal", Tree::Float64(1.5)),
                ("date", Tree::Int32(0)),
                ("timestamp", Tree::Int64(0)),
                ("int32", date),
                ("uuid", Tree::Bytes(vec![7; 16])),
                ("bytes", uuid),
                ("string", Tree::UInt32(34)),
                ("uint64", s("34")),
                ("bool", Tree::UInt32(1)),
                ("uint32", Tree::Bool(true)),
                ("bytes", s("ab")),
                ("string", Tree::Bytes(b"ab".to_vec())),
                ("array", obj(vec![])),
                ("object", Tree::Array(vec![])),
                ("int64", Tree::Array(vec![Tree::Int64(1)])),
                ("int32", Tree::Null),
            ];
            for (ty, sent) in refused {
                let plan = plan_of(ty, &["c"]);
                let result = encrypt(&keyset, obj(vec![("v", sent.clone())]), &plan).err();
                assert!(
                    matches!(&result, Some(Error::Source { field: Some(field), reason: Reason::FieldType, .. }) if field == "v"),
                    "{ty} from {sent:?}: {result:?}"
                );
                let checked = check_source(obj(vec![("v", sent.clone())]), &plan);
                assert_eq!(
                    checked.err().and_then(|e| e.reason()),
                    Some(Reason::FieldType),
                    "{ty} from {sent:?}"
                );
            }
            assert_eq!(generates(&cipher), 0, "refused before any key request");
        }

        /// A container field's value is not converted, and nor is anything
        /// in it: its elements are kept as they came, since the field
        /// declares no type for them.
        #[tokio::test]
        async fn a_container_is_kept_as_it_came() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let elements = Tree::Array(vec![
                Tree::Int8(1),
                Tree::Float64(2.0),
                s("3"),
                Tree::Undefined,
            ]);
            let plan = plan_of("array", &["c"]);
            let sealed = seal(&keyset, obj(vec![("v", elements.clone())]), &plan).await;
            assert_eq!(
                object(open(&cipher, sealed, &plan).await),
                [("v".to_owned(), elements)],
                "an array's elements are kept as they came"
            );
            let members = obj(vec![("a", Tree::UInt8(1)), ("b", Tree::Undefined)]);
            let plan = plan_of("object", &["c"]);
            let sealed = seal(&keyset, obj(vec![("v", members.clone())]), &plan).await;
            assert_eq!(
                object(open(&cipher, sealed, &plan).await),
                [("v".to_owned(), members)],
                "an object's members are kept as they came"
            );
        }

        /// JavaScript's `undefined` is refused on a typed field with a
        /// reason of its own, whatever the type and null policy: it is not
        /// a null, and storing it as one would hide a property name spelt
        /// wrong.
        #[tokio::test]
        async fn undefined_on_a_typed_field_is_refused_as_undefined() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            for kind in ValueKind::ALL.into_iter().filter(|k| *k != ValueKind::Json) {
                let plan = plan_of(kind.name(), &["c"]);
                let result = encrypt(&keyset, obj(vec![("v", Tree::Undefined)]), &plan).err();
                assert!(
                    matches!(&result, Some(Error::Source { field: Some(field), reason: Reason::Undefined, .. }) if field == "v"),
                    "{kind}: {result:?}"
                );
                let checked = check_source(obj(vec![("v", Tree::Undefined)]), &plan);
                assert_eq!(
                    checked.err().and_then(|e| e.reason()),
                    Some(Reason::Undefined),
                    "{kind}"
                );
            }
            for null in ["sql", "sealed"] {
                let plan = plan(obj(vec![(
                    "v",
                    obj(vec![
                        ("context", label("v")),
                        ("outputs", strings(&["c", "eq"])),
                        ("type", s("int64")),
                        ("null", s(null)),
                    ]),
                )]))
                .expect("plan");
                let result = encrypt(&keyset, obj(vec![("v", Tree::Undefined)]), &plan).err();
                assert_eq!(
                    result.and_then(|e| e.reason()),
                    Some(Reason::Undefined),
                    "{null}"
                );
            }
            assert_eq!(generates(&cipher), 0, "refused before any key request");
        }

        /// In a field that declares no type, `undefined` is sealed, carried
        /// and opened as it is.
        #[tokio::test]
        async fn undefined_in_an_untyped_field_is_kept() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            for outputs in [&["c"][..], &["passthrough"][..]] {
                let plan = plan(obj(vec![("v", spec(label("v"), outputs))])).expect("plan");
                for value in [
                    Tree::Undefined,
                    Tree::Array(vec![Tree::Undefined, Tree::Null]),
                ] {
                    let sealed = seal(&keyset, obj(vec![("v", value.clone())]), &plan).await;
                    assert_eq!(
                        object(open(&cipher, sealed, &plan).await),
                        [("v".to_owned(), value.clone())],
                        "{outputs:?}"
                    );
                }
            }
        }

        /// A query reads its input by the same rules: `undefined` is
        /// refused with the same reason a write is, naming the field. The
        /// field seals its nulls beside an equality index, so a null query
        /// is accepted there: `undefined` is not read as that null.
        #[tokio::test]
        async fn a_query_refuses_undefined_as_a_write_does() {
            use crate::dynamic::{query_term, NoTargets, Op};
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let field = obj(vec![
                ("context", label("v")),
                ("outputs", strings(&["c", "eq"])),
                ("type", s("int64")),
                ("null", s("sealed")),
            ]);
            let plan = plan(obj(vec![("v", field)])).expect("parses");
            let query =
                |input: &Tree| query_term(&keyset, &plan, "v", Op::Eq, input, &NoTargets).err();

            assert!(query(&Tree::Null).is_none(), "a null query is accepted");
            let error = query(&Tree::Undefined).expect("undefined is refused");
            assert_eq!(error.field(), Some("v"), "the field is named");
            assert_eq!(error.reason(), Some(Reason::Undefined), "{error}");
        }
    }

    /// A resolver shaped like the EQL one, over this engine: it seals a
    /// string as one leaf under the field's label, then the plan's parts,
    /// and writes it into a JSON envelope with the label alone as its `i`,
    /// opens it back checking that `i`, and derives an equality term for a
    /// query under the label and the scopes. What it proves is the
    /// lowering's half — the target field rides in the record's request,
    /// is stored under `"eql"`, opens through the resolver, and every
    /// refusal is decided before a key is touched — not EQL's envelope,
    /// which is `eql-bindings`' to prove.
    mod given_a_target_field {
        use super::*;
        use crate::dynamic::{NoTargets, TargetDescriptor, TargetError, TargetResolver};
        use crate::target::{CallerContext, Decryption};
        use crate::SealedValue;

        struct FakeEql;

        const TEXT_EQ: &str = "TextEq";

        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }

        fn unhex(text: &str) -> Option<Vec<u8>> {
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
                .collect()
        }

        fn text_of_value(name: &str, value: Frame<'_>) -> Result<String, TargetError> {
            match Tree::from_frame(value.as_bytes()) {
                Ok(Tree::String(text)) => Ok(text),
                _ => Err(TargetError::Plaintext {
                    name: String::new(),
                    target: name.to_owned(),
                    expected: Some(ValueKind::String),
                    found: value.kind(),
                }),
            }
        }

        fn column(name: &str, label: &Label) -> Result<NonEmpty<Label>, TargetError> {
            if label.segments().len() != 2 {
                return Err(TargetError::Column {
                    name: String::new(),
                    label: label.to_string(),
                    reason: format!("{name} is stored under a table and a column"),
                });
            }
            Ok(NonEmpty::from(label.clone()))
        }

        impl TargetResolver for FakeEql {
            fn targets(&self) -> Vec<TargetDescriptor> {
                vec![
                    TargetDescriptor::new(
                        TEXT_EQ,
                        "text",
                        "Eq",
                        Some(ValueKind::String),
                        "public.eql_v4_text_eq",
                        vec!["eq".to_string()],
                        Some("TextEqQuery".to_string()),
                        Some("eql_v4.query_text_eq".to_string()),
                        true,
                        None,
                    ),
                    TargetDescriptor::new(
                        "IntegerEq",
                        "integer",
                        "Eq",
                        Some(ValueKind::Int32),
                        "public.eql_v4_integer_eq",
                        vec!["eq".to_string()],
                        Some("IntegerEqQuery".to_string()),
                        Some("eql_v4.query_integer_eq".to_string()),
                        true,
                        None,
                    ),
                    TargetDescriptor::new(
                        "IntegerOrd",
                        "integer",
                        "Ord",
                        Some(ValueKind::Int32),
                        "public.eql_v4_integer_ord",
                        vec!["eq".to_string(), "ope".to_string()],
                        Some("IntegerOrdQuery".to_string()),
                        Some("eql_v4.query_integer_ord".to_string()),
                        true,
                        None,
                    ),
                    TargetDescriptor::new(
                        "JsonSearch",
                        "json_tree",
                        "",
                        Some(ValueKind::Json),
                        "public.eql_v4_json_search",
                        vec!["json".to_string()],
                        Some("JsonSearchQuery".to_string()),
                        Some("eql_v4.query_json".to_string()),
                        true,
                        None,
                    ),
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
                    ),
                ]
            }

            fn encrypt<'a, K: 'static>(
                &self,
                name: &str,
                _: Option<&crate::dynamic::TargetOptions>,
                keyset: &'a KeysetCipher<'_, K>,
                label: &Label,
                parts: &crate::target::DeclaredContext,
                plaintext: Frame<'_>,
            ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
                let _ = self.resolve(name)?;
                let text = text_of_value(name, plaintext)?;
                let column = column(name, label)?;
                let stored_label = label.to_string();
                let context = AeadContext::from(parts.clone().under(column));
                Ok(text
                    .encrypt_into_with_context::<StackCipherText, K>(keyset, context)
                    .try_map(move |sealed| {
                        let CipherText::Single(leaf) = sealed else {
                            return Err(crate::Error::UnsupportedShape);
                        };
                        serde_json::to_vec(&serde_json::json!({
                            "v": 3,
                            "i": stored_label,
                            "c": hex(&leaf.to_bytes()),
                        }))
                        .map_err(|e| crate::Error::Other(Box::new(e)))
                    }))
            }

            fn decrypt<'a, K: 'static>(
                &self,
                name: &str,
                cipher: &'a StackCipher<K>,
                label: &Label,
                parts: &crate::target::DeclaredContext,
                stored: &[u8],
            ) -> Result<Pending<'a, OwnedFrame, K>, TargetError> {
                let _ = self.resolve(name)?;
                let column = column(name, label)?;
                let stored: serde_json::Value =
                    serde_json::from_slice(stored).map_err(|e| TargetError::Stored {
                        name: String::new(),
                        target: name.to_owned(),
                        reason: crate::diagnostic::describe_json_error(&e),
                    })?;
                let leaf = stored["c"]
                    .as_str()
                    .and_then(unhex)
                    .and_then(|bytes| SealedValue::from_bytes(&bytes).ok())
                    .ok_or_else(|| TargetError::Stored {
                        name: String::new(),
                        target: name.to_owned(),
                        reason: "no ciphertext".to_owned(),
                    })?;
                if stored["i"].as_str() != Some(&label.to_string()) {
                    return Ok(Pending::failed(
                        cipher,
                        crate::Error::Other("stored under another column".into()),
                    ));
                }
                let context = AeadContext::from(parts.clone().under(column));
                let opening: Decryption<String, K> =
                    crate::target::open(CipherText::Single(leaf), context);
                Ok(cipher.run_decryption(opening).try_map(|text| {
                    OwnedFrame::of(text.as_str()).map_err(|e| crate::Error::Other(Box::new(e)))
                }))
            }

            fn query<'a, K: 'static>(
                &self,
                name: &str,
                _: &IndexSpec,
                keyset: &'a KeysetCipher<'_, K>,
                label: &Label,
                scopes: &crate::target::DeclaredContext,
                plaintext: Frame<'_>,
            ) -> Result<Pending<'a, Vec<u8>, K>, TargetError> {
                let _ = self.resolve(name)?;
                let text = text_of_value(name, plaintext)?;
                let column = column(name, label)?;
                let stored_label = label.to_string();
                Ok(text
                    .encrypt_into_with_context::<EqualityTerm, K>(
                        keyset,
                        scopes.clone().under(column),
                    )
                    .try_map(move |term| {
                        serde_json::to_vec(&serde_json::json!({
                            "v": 3,
                            "i": stored_label,
                            "hm": hex(term.as_bytes()),
                        }))
                        .map_err(|e| crate::Error::Other(Box::new(e)))
                    }))
            }
        }

        fn target_spec(context: Tree, target: &str) -> Tree {
            obj(vec![("context", context), ("target", s(target))])
        }

        /// `age` sealed and indexed by the lowered plan, `email` a target.
        fn mixed_plan_value() -> Tree {
            obj(vec![
                ("age", typed(label("age"), &["c", "eq"], "uint32")),
                ("email", target_spec(label("email"), TEXT_EQ)),
            ])
        }

        fn mixed_plan() -> Plan {
            plan_with(mixed_plan_value(), &FakeEql).expect("a plan with a target parses")
        }

        fn mixed_row(age: u32, email: &str) -> Tree {
            obj(vec![("age", Tree::UInt32(age)), ("email", s(email))])
        }

        /// A binding binds a target field as it binds any other: the
        /// resolver seals the value under the label, then the binding. The
        /// EQL value stores the label alone, so it opens only under the
        /// same binding.
        #[tokio::test]
        async fn a_target_field_takes_a_binding() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let bound = |row: u64| {
                mixed_plan()
                    .with_bindings(vec![ContextPiece::U64(row)])
                    .expect("a plan with a target field takes a binding")
            };
            // `StackCipherText` is not `Clone`, so each check seals a row.
            let seal = || async {
                encrypt_with(
                    &keyset,
                    mixed_row(34, "ada@example.com"),
                    &bound(9),
                    &FakeEql,
                )
                .unwrap()
                .await
                .unwrap()
            };
            let mut record = map(seal().await);
            assert_eq!(
                eql_json(&mut record, "email")["i"],
                "users/email",
                "the value stores its column, and not the binding"
            );

            let opened = decrypt_with(&cipher, seal().await, &bound(9), None, &FakeEql)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(
                Tree::from_frame(opened.frame().as_bytes()).unwrap(),
                mixed_row(34, "ada@example.com")
            );
            // Another row, and no binding at all, do not open it.
            for plan in [bound(10), mixed_plan()] {
                let refused = decrypt_with(&cipher, seal().await, &plan, None, &FakeEql)
                    .unwrap()
                    .await;
                assert!(refused.is_err());
            }

            // The plan's own `"bind"` key is the same binding.
            let wired = plan_with(
                obj(vec![
                    ("age", typed(label("age"), &["c", "eq"], "uint32")),
                    ("email", target_spec(label("email"), TEXT_EQ)),
                    ("bind", Tree::Array(vec![Tree::UInt64(9)])),
                ]),
                &FakeEql,
            )
            .expect("a bound plan with a target field parses");
            let opened = decrypt_with(&cipher, seal().await, &wired, None, &FakeEql)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(
                Tree::from_frame(opened.frame().as_bytes()).unwrap(),
                mixed_row(34, "ada@example.com")
            );
        }

        /// The context view shows a target field in plan order among the
        /// lowered fields, under its label and the same parts as they are:
        /// the plan's extension, then its bindings.
        #[test]
        fn the_contexts_show_a_target_field_in_plan_order() {
            let extended = |field: &str| Tree::Array(vec![label(field), Tree::UInt32(7)]);
            let plan = plan_with(
                obj(vec![
                    ("age", typed(extended("age"), &["c", "eq"], "uint32")),
                    ("email", target_spec(extended("email"), TEXT_EQ)),
                ]),
                &FakeEql,
            )
            .expect("an extended plan with a target parses")
            .with_bindings(vec![ContextPiece::U64(9)])
            .unwrap();
            let contexts = plan.contexts().unwrap();
            let (age, email) = (contexts.get("age").unwrap(), contexts.get("email").unwrap());
            assert_eq!(
                email.to_string().replace("email", "age"),
                age.to_string().replace("email", "age"),
                "a target field shows the parts a field with outputs shows"
            );
            assert_eq!(
                contexts.to_string(),
                "age\n  query context:  (users / age) / 7u32\n  stored context: ((users / age) / 7u32) / 9u64\nemail\n  query context:  (users / email) / 7u32\n  stored context: ((users / email) / 7u32) / 9u64\n"
            );

            let plan = plan_with(
                obj(vec![
                    ("age", typed(label("age"), &["c", "eq"], "uint32")),
                    ("email", target_spec(label("email"), TEXT_EQ)),
                    ("nick", spec(label("nick"), &["c"])),
                ]),
                &FakeEql,
            )
            .expect("a plan with a target parses");
            assert_eq!(
                plan.contexts().unwrap().to_string(),
                "age\n  context: users / age\nemail\n  context: users / email\nnick\n  context: users / nick\n"
            );
        }

        fn eql_json(record: &mut Vec<(String, StackCipherText)>, field: &str) -> serde_json::Value {
            let CipherText::Map(mut outputs) = node(record, field) else {
                panic!("{field} is a map of outputs");
            };
            assert_eq!(keys(&outputs), [EQL_KEY], "{field}: one node, under eql");
            let CipherText::Passthrough(payload) = node(&mut outputs, EQL_KEY) else {
                panic!("the eql node is a passthrough");
            };
            let Tree::Bytes(bytes) = passthrough_tree(&payload).unwrap() else {
                panic!("the eql node carries bytes");
            };
            serde_json::from_slice(&bytes).expect("the eql node is JSON")
        }

        fn target_error(error: Error) -> TargetError {
            match error {
                Error::Target(error) => error,
                other => panic!("expected a target refusal, got {other:?}"),
            }
        }

        /// The refusal a call returned; a `Pending` has no `Debug`, so this
        /// stands in for `unwrap_err`.
        fn refused<T>(result: Result<T, Error>) -> Error {
            match result {
                Err(error) => error,
                Ok(_) => panic!("the call accepted what it should have refused"),
            }
        }

        async fn seal_mixed(
            keyset: &KeysetCipher<'_, Counting>,
            plan: &Plan,
        ) -> Vec<(String, StackCipherText)> {
            map(encrypt_with(keyset, mixed_row(1, "a@x"), plan, &FakeEql)
                .expect("fits")
                .await
                .expect("seals"))
        }

        /// A target that stores a JSON document takes the JSON index's
        /// options, in a `{"name", "options"}` target; given none, it runs
        /// under the index's defaults, resolved when the plan is built.
        #[test]
        fn a_json_target_takes_the_index_options_and_defaults_them() {
            use crate::dynamic::TargetOptions;
            use crate::json::{JsonOptions, JsonPath};
            let bare = plan_with(
                obj(vec![(
                    "profile",
                    target_spec(label("profile"), "JsonSearch"),
                )]),
                &FakeEql,
            )
            .expect("a bare JSON target");
            let field = &bare.fields()[0];
            assert_eq!(
                field.field_type(),
                Some(ValueKind::Json),
                "the target's kind"
            );
            assert_eq!(
                field.target_options(),
                Some(&TargetOptions::Json(JsonOptions::default()))
            );
            let configured = |options: Tree| {
                plan_with(
                    obj(vec![(
                        "profile",
                        obj(vec![
                            ("context", label("profile")),
                            (
                                "target",
                                obj(vec![("name", s("JsonSearch")), ("options", options)]),
                            ),
                        ]),
                    )]),
                    &FakeEql,
                )
            };
            let plan = configured(obj(vec![
                ("sealed_root", Tree::Bool(false)),
                (
                    "ordered",
                    Tree::Array(vec![s("$.salary"), s("$.visits[*].at")]),
                ),
            ]))
            .expect("configured");
            let Some(TargetOptions::Json(options)) = plan.fields()[0].target_options() else {
                panic!("JSON options");
            };
            assert!(!options.sealed_root);
            assert!(options.orders(&JsonPath::parse("$.salary").unwrap()));
            assert!(options.orders(&JsonPath::parse("$.visits[3].at").unwrap()));
            for (options, reason) in [
                (
                    obj(vec![("sealed", Tree::Bool(true))]),
                    Reason::InvalidTarget,
                ),
                (
                    obj(vec![("ordered", Tree::Array(vec![s("$.scores[2]")]))]),
                    Reason::InvalidTarget,
                ),
                (
                    obj(vec![("ordered", Tree::Array(vec![s("not a path")]))]),
                    Reason::InvalidTarget,
                ),
            ] {
                let error = refused(configured(options));
                assert_eq!(error.reason(), Some(reason), "{error}");
                assert_eq!(error.field(), Some("profile"));
            }
        }

        #[test]
        fn options_on_a_target_that_takes_none_are_refused() {
            let error = refused(plan_with(
                obj(vec![(
                    "email",
                    obj(vec![
                        ("context", label("email")),
                        (
                            "target",
                            obj(vec![("name", s(TEXT_EQ)), ("options", obj(vec![]))]),
                        ),
                    ]),
                )]),
                &FakeEql,
            ));
            assert_eq!(error.reason(), Some(Reason::TargetOptions), "{error}");
            // A present `"options"` holds an object: a null is refused,
            // never read as no options.
            for target in [TEXT_EQ, "JsonSearch"] {
                let error = refused(plan_with(
                    obj(vec![(
                        "email",
                        obj(vec![
                            ("context", label("email")),
                            (
                                "target",
                                obj(vec![("name", s(target)), ("options", Tree::Null)]),
                            ),
                        ]),
                    )]),
                    &FakeEql,
                ));
                assert_eq!(
                    error.reason(),
                    Some(Reason::InvalidTarget),
                    "{target}: {error}"
                );
            }
            let error = refused(plan_with(
                obj(vec![(
                    "email",
                    obj(vec![
                        ("context", label("email")),
                        (
                            "target",
                            obj(vec![("name", s(TEXT_EQ)), ("version", Tree::UInt32(1))]),
                        ),
                    ]),
                )]),
                &FakeEql,
            ));
            assert_eq!(
                error.reason(),
                Some(Reason::InvalidTarget),
                "an unknown key: {error}"
            );
        }

        /// A `json` field names a target that stores the document; a JSON
        /// document has no length to pad, so it stores a null as SQL NULL.
        #[test]
        fn a_json_field_needs_a_document_target_and_sql_nulls() {
            let error = refused(plan_with(
                obj(vec![("profile", typed(label("profile"), &["c"], "json"))]),
                &FakeEql,
            ));
            assert_eq!(error.reason(), Some(Reason::JsonNeedsTarget), "{error}");
            let mut spec = target_spec(label("profile"), "JsonSearch");
            if let Tree::Object(entries) = &mut spec {
                entries.push(("null".to_string(), s("sealed")));
            }
            let error = refused(plan_with(obj(vec![("profile", spec.clone())]), &FakeEql));
            assert_eq!(error.reason(), Some(Reason::SealedNullIndex), "{error}");
            if let Tree::Object(entries) = &mut spec {
                entries.last_mut().unwrap().1 = s("sql");
            }
            assert!(plan_with(obj(vec![("profile", spec)]), &FakeEql).is_ok());
        }

        /// A document that is not one by the engine's rules is refused by
        /// the check, before any key, with the code encrypt gives it.
        #[test]
        fn the_check_reads_a_document_by_the_engines_rules() {
            let mut spec = target_spec(label("profile"), "JsonSearch");
            if let Tree::Object(entries) = &mut spec {
                entries.push(("null".to_string(), s("sql")));
            }
            let plan = plan_with(obj(vec![("profile", spec)]), &FakeEql).unwrap();
            for (text, code) in [
                (r#"{"secret": 1, "secret": 2}"#, "json_duplicate_key"),
                (r#"{"secret""#, "json_syntax"),
                ("18446744073709551616", "json_integer_range"),
            ] {
                let error = check_source(obj(vec![("profile", s(text))]), &plan).unwrap_err();
                let Error::Target(TargetError::Json {
                    name,
                    target,
                    reason,
                }) = &error
                else {
                    panic!("{text}: {error}");
                };
                assert_eq!(
                    (name.as_str(), target.as_str(), *reason),
                    ("profile", "JsonSearch", code)
                );
                assert!(!error.to_string().contains("secret"), "{error}");
            }
            assert!(check_source(obj(vec![("profile", s(r#"{"a": [1, null]}"#))]), &plan).is_ok());
        }

        #[tokio::test]
        async fn is_sealed_by_the_resolver_in_the_records_one_request() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = mixed_plan();
            assert_eq!(plan.fields()[1].target(), Some(TEXT_EQ));
            assert!(
                plan.fields()[1].outputs().is_empty(),
                "a target's outputs are the type's"
            );
            assert_eq!(
                plan.fields()[1].field_type(),
                Some(ValueKind::String),
                "an undeclared type is the target's plaintext kind"
            );

            let sealed = encrypt_with(&keyset, mixed_row(34, "a@x"), &plan, &FakeEql)
                .expect("the row fits")
                .await
                .expect("seals");
            assert_eq!(
                generates(&cipher),
                1,
                "the target leaf minted in the record's one request"
            );
            let mut record = map(sealed);
            assert_eq!(keys(&record), ["age", "email"], "plan order");
            let eql = eql_json(&mut record, "email");
            assert_eq!(eql["v"], 3);
            assert_eq!(
                eql["i"], "users/email",
                "the field's label is the stored column"
            );
            assert!(eql["c"].is_string());

            // `node` took the inspected entry out; a fresh record opens.
            let record = seal_mixed(&keyset, &plan).await;
            let opened = decrypt_with(&cipher, CipherText::Map(record), &plan, None, &FakeEql)
                .expect("the record fits")
                .await
                .expect("opens");
            assert_eq!(
                retrieves(&cipher),
                1,
                "the target leaf retrieved in the record's one request"
            );
            let fields = object(opened);
            assert_eq!(keys(&fields), ["age", "email"]);
            assert_eq!(u32_of(&fields[0].1), 1, "seal_mixed's age");
            assert_eq!(text_of(&fields[1].1), "a@x");

            // Through a keyset, the target's pending is confined to it
            // like every other leaf's.
            let record = seal_mixed(&keyset, &plan).await;
            let opened = decrypt_with(
                cipher.default_keyset(),
                CipherText::Map(record),
                &plan,
                None,
                &FakeEql,
            )
            .expect("the record fits")
            .await
            .expect("opens under its own keyset");
            assert_eq!(text_of(&object(opened)[1].1), "a@x");
        }

        #[tokio::test]
        async fn a_batch_keeps_every_rows_target_in_order() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = mixed_plan();
            let rows = Tree::Array(vec![
                mixed_row(1, "one"),
                mixed_row(2, "two"),
                mixed_row(3, "three"),
            ]);
            let sealed = encrypt_with(&keyset, rows, &plan, &FakeEql)
                .expect("the rows fit")
                .await
                .expect("seals");
            assert_eq!(
                generates(&cipher),
                1,
                "three rows, two leaves each, one request"
            );
            let opened = decrypt_with(&cipher, sealed, &plan, None, &FakeEql)
                .expect("the batch fits")
                .await
                .expect("opens");
            assert_eq!(retrieves(&cipher), 1);
            let rows = array(opened);
            let emails: Vec<String> = rows
                .into_iter()
                .map(|row| text_of(&object(row)[1].1))
                .collect();
            assert_eq!(
                emails,
                ["one", "two", "three"],
                "each row's target is its own"
            );
        }

        #[tokio::test]
        async fn a_plan_of_targets_alone_runs_with_no_lowered_field() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with(
                obj(vec![("email", target_spec(label("email"), TEXT_EQ))]),
                &FakeEql,
            )
            .expect("parses");
            let sealed = encrypt_with(&keyset, obj(vec![("email", s("a@x"))]), &plan, &FakeEql)
                .expect("fits")
                .await
                .expect("seals");
            assert_eq!(generates(&cipher), 1);
            let opened = decrypt_with(&cipher, sealed, &plan, None, &FakeEql)
                .expect("fits")
                .await
                .expect("opens");
            assert_eq!(text_of(&object(opened)[0].1), "a@x");
        }

        #[test]
        fn is_refused_when_the_plan_is_built_without_a_resolver() {
            // The bare entry points are the build without EQL types.
            let error = target_error(plan(mixed_plan_value()).unwrap_err());
            assert!(
                matches!(&error, TargetError::NoTargets { name } if name == TEXT_EQ),
                "{error}"
            );
            let fields = vec![
                FieldPlan::new(
                    "age",
                    context(label("age")).unwrap(),
                    vec![Output::Ciphertext],
                )
                .unwrap(),
                FieldPlan::with_target("email", context(label("email")).unwrap(), TEXT_EQ).unwrap(),
            ];
            assert!(matches!(
                Plan::new(fields).unwrap_err(),
                Error::Target(TargetError::NoTargets { .. })
            ));
        }

        #[tokio::test]
        async fn a_plan_built_with_a_resolver_is_refused_by_the_bare_entry_points() {
            // Fail closed: a plan from the build with EQL types handed to the
            // build without them is refused, never half-sealed.
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = mixed_plan();
            let error = target_error(refused(encrypt(&keyset, mixed_row(1, "a@x"), &plan)));
            assert!(matches!(error, TargetError::NoTargets { .. }), "{error}");
            assert_eq!(generates(&cipher), 0, "nothing minted");
            let sealed = CipherText::Map(seal_mixed(&keyset, &plan).await);
            let error = target_error(refused(decrypt(&cipher, sealed, &plan, None)));
            assert!(matches!(error, TargetError::NoTargets { .. }), "{error}");
            assert_eq!(retrieves(&cipher), 0, "nothing retrieved");
        }

        #[test]
        fn a_name_the_build_cannot_run_is_refused_when_the_plan_is_built() {
            let refused = |target: &str| {
                target_error(
                    plan_with(
                        obj(vec![("email", target_spec(label("email"), target))]),
                        &FakeEql,
                    )
                    .unwrap_err(),
                )
            };
            assert!(matches!(refused("Nope"), TargetError::Unknown { name } if name == "Nope"));
            assert!(matches!(
                refused("TextOrdOre"),
                TargetError::Unproducible { name, reason } if name == "TextOrdOre" && reason.contains("CLLW")
            ));
            assert!(
                matches!(refused("texteq"), TargetError::Unknown { .. }),
                "exact names"
            );
        }

        /// The constructor's one bound on the label is "a label", the same
        /// as every field constructor's: how many segments it needs is the
        /// plan's rule, where the plan is built. A one-segment label is a
        /// field's identity under a context field, and under a plan with a
        /// context of its own it has nothing to sit under; the column rule
        /// — exactly two — is `Plan::new_with`'s (the test after this one).
        /// Pinned from both sides so the constructor's bound cannot drift:
        /// one segment accepted and then refused by the plan, two accepted,
        /// and three accepted intact.
        #[test]
        fn with_target_takes_any_label_and_the_plan_holds_the_segment_rules() {
            let ctx = |segments: &[&str]| context(strings(segments)).expect("a context value");
            let one = FieldPlan::with_target("email", ctx(&["users"]), TEXT_EQ)
                .expect("one segment is a label; the plan decides");
            assert!(
                matches!(Plan::new_with(vec![one], &FakeEql), Err(Error::Plan { .. })),
                "under a plan with a context of its own, one segment has nothing to sit under"
            );
            let two = FieldPlan::with_target("email", ctx(&["users", "email"]), TEXT_EQ)
                .expect("two segments: table and column");
            assert_eq!(two.label().to_string(), "users/email");
            let three =
                FieldPlan::with_target("email", ctx(&["tenant", "users", "email"]), TEXT_EQ)
                    .expect("three segments are a label; the column rule is the resolver's");
            assert_eq!(three.label().segments().count(), 3);
            assert_eq!(three.identity(), "email");
            assert_eq!(three.target(), Some(TEXT_EQ));
        }

        /// `context=app/users` with `email,encrypt_into=TextEq` in Go gives
        /// the label `app/users/email`: no column for it. Refused when the
        /// plan is built, so `se_plan_check` tells the generator before it
        /// writes the code, and no value ever reaches the resolver.
        #[tokio::test]
        async fn a_target_label_that_is_not_table_and_column_is_refused_when_the_plan_is_built() {
            let cipher = cipher().await;
            let value = obj(vec![(
                "email",
                target_spec(strings(&["app", "users", "email"]), TEXT_EQ),
            )]);
            let error = target_error(plan_with(value, &FakeEql).unwrap_err());
            assert!(
                matches!(&error, TargetError::Column { name, label, .. } if name == "email" && label == "app/users/email"),
                "{error}"
            );
            assert_eq!(
                error.to_string(),
                "email: the label app/users/email is not an EQL column: an EQL column is a \
                 two-segment label: table and column"
            );
            // A sealed field under the same three-segment label is fine: the
            // rule is the EQL column's, not the plan's.
            let value = obj(vec![(
                "email",
                spec(strings(&["app", "users", "email"]), &["c"]),
            )]);
            assert!(plan_with(value, &FakeEql).is_ok());
            assert_eq!(generates(&cipher), 0, "nothing minted");
        }

        /// A null is queried by its equality term, which only a field that
        /// seals its nulls stores (#1298): through such a field's equality
        /// index the null reaches the resolver; through any other index, or
        /// a `"sql"` field, it is refused before. (The fake resolver reads
        /// text, so it refuses the null it is handed with an error of its
        /// own: what matters is that the lowering let it through.)
        #[tokio::test]
        async fn a_target_query_of_a_null_needs_a_sealed_field_and_equality() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let with_null = |target: &str, null: &str| {
                let mut spec = target_spec(label("f"), target);
                if let Tree::Object(entries) = &mut spec {
                    entries.push(("null".to_string(), s(null)));
                }
                obj(vec![("f", spec)])
            };
            let sealed = plan_with(with_null("IntegerEq", "sealed"), &FakeEql).expect("parses");
            let sql = plan_with(with_null(TEXT_EQ, "sql"), &FakeEql).expect("parses");
            let null_query = |plan: &Plan, index: IndexSpec| {
                query(&keyset, plan, "f", &index, &Tree::Null, &FakeEql).err()
            };
            let refused = |error: &Option<Error>| matches!(error, Some(Error::Source { field: Some(f), reason: Reason::NullQuery, .. }) if f == "f");
            let through = null_query(&sealed, IndexSpec::Equality);
            assert!(
                !refused(&through),
                "a sealed field's equality takes a null: {through:?}"
            );
            for (what, error) in [
                ("another index", null_query(&sealed, IndexSpec::Ore)),
                ("a sql field", null_query(&sql, IndexSpec::Equality)),
            ] {
                assert!(refused(&error), "{what}: {error:?}");
            }
        }

        /// A target field's value is read as the type's kind before the
        /// resolver sees it, on a write and on a query, by the rules a
        /// lowered field's is. This resolver seals text alone, so its
        /// refusal names the kind it was handed: the `int32` the `int64`
        /// converted to.
        #[tokio::test]
        async fn a_target_field_reads_its_value_as_the_types_kind() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with(
                obj(vec![("f", target_spec(label("f"), "IntegerEq"))]),
                &FakeEql,
            )
            .expect("parses");
            let handed_an_int32 = |error: Option<Error>| {
                matches!(
                    error,
                    Some(Error::Target(TargetError::Plaintext {
                        found: Some(ValueKind::Int32),
                        ..
                    }))
                )
            };
            let queried = |value: Tree| {
                query(&keyset, &plan, "f", &IndexSpec::Equality, value, &FakeEql).err()
            };
            let written =
                |value: Tree| encrypt_with(&keyset, obj(vec![("f", value)]), &plan, &FakeEql).err();
            assert!(handed_an_int32(queried(Tree::Int64(34))), "a query");
            assert!(handed_an_int32(written(Tree::Int64(34))), "a write");
            for (reason, value) in [
                (Reason::FieldType, Tree::Float64(34.5)),
                (Reason::Undefined, Tree::Undefined),
            ] {
                for error in [queried(value.clone()), written(value.clone())] {
                    assert!(
                        matches!(&error, Some(Error::Source { field: Some(f), reason: r, .. }) if f == "f" && *r == reason),
                        "{value:?}: {error:?}"
                    );
                }
            }
            assert_eq!(generates(&cipher), 0, "refused before any key request");
        }

        /// A target field stores a null as its plan says (#1298): under
        /// `"sql"` in any type; sealed only in a type of fixed width whose
        /// terms are equality's alone, since a null has an equality term and
        /// no other. Refused when the plan is built, naming the field,
        /// before any value crosses.
        #[test]
        fn a_target_field_seals_a_null_only_in_a_type_of_equality_alone() {
            let with_null = |target: &str, null: &str| {
                let mut spec = target_spec(label("f"), target);
                if let Tree::Object(entries) = &mut spec {
                    entries.push(("null".to_string(), s(null)));
                }
                obj(vec![("f", spec)])
            };
            let refused = |target: &str| plan_with(with_null(target, "sealed"), &FakeEql).err();
            assert!(
                matches!(
                    &refused("IntegerOrd"),
                    Some(Error::Plan { field: Some(f), reason: Reason::SealedNullIndex, .. }) if f == "f"
                ),
                "an order term has no null: {:?}",
                refused("IntegerOrd")
            );
            assert!(
                matches!(
                    &refused(TEXT_EQ),
                    Some(Error::Plan { field: Some(f), reason: Reason::SealedNullType, .. }) if f == "f"
                ),
                "text has no fixed width: {:?}",
                refused(TEXT_EQ)
            );
            let sealed = plan_with(with_null("IntegerEq", "sealed"), &FakeEql)
                .expect("an equality type seals a null");
            assert_eq!(sealed.fields()[0].null(), Some(NullMode::Sealed));
            for target in [TEXT_EQ, "IntegerOrd"] {
                let parsed = plan_with(with_null(target, "sql"), &FakeEql)
                    .expect("any type stores a SQL null");
                assert_eq!(parsed.fields()[0].null(), Some(NullMode::Sql));
            }
        }

        /// The resolver opens a target value through the client, which opens
        /// every keyset's values; `confine` is what holds it to the caller's
        /// keyset. A plan of one target field, so no lowered leaf can cause
        /// the refusal instead: this fails if `confine` stops calling
        /// `confined_to`, and one tenant's cipher opens another's column.
        #[tokio::test]
        async fn a_keyset_scope_refuses_a_target_value_from_another_keyset() {
            let cipher = cipher().await;
            let named = |n: &str| IdentifiedBy::Name(n.to_string().into());
            let acme = cipher
                .keyset(named("acme"))
                .loaded(&crate::OwnIdentity)
                .await
                .expect("acme");
            let globex = cipher
                .keyset(named("globex"))
                .loaded(&crate::OwnIdentity)
                .await
                .expect("globex");
            let plan = plan_with(
                obj(vec![("email", target_spec(label("email"), TEXT_EQ))]),
                &FakeEql,
            )
            .unwrap();
            let sealed = encrypt_with(&acme, obj(vec![("email", s("a@x"))]), &plan, &FakeEql)
                .unwrap()
                .await
                .unwrap();
            let result = decrypt_with(globex, sealed, &plan, None, &FakeEql)
                .expect("the record fits")
                .await;
            match result {
                Err(crate::Error::ForeignKeyset { .. }) => {}
                Err(other) => panic!("refused, but not as a foreign keyset: {other}"),
                Ok(_) => panic!("globex opened acme's target value"),
            }
            assert_eq!(
                retrieves(&cipher),
                0,
                "refused before any key was retrieved"
            );
            // acme's own keyset, and the client, still open it.
            let sealed = encrypt_with(&acme, obj(vec![("email", s("a@x"))]), &plan, &FakeEql)
                .unwrap()
                .await
                .unwrap();
            let opened = decrypt_with(acme, sealed, &plan, None, &FakeEql)
                .unwrap()
                .await
                .expect("its own keyset opens it");
            assert_eq!(text_of(&object(opened)[0].1), "a@x");
        }

        /// The node under `"eql"` must be a passthrough: a ciphertext leaf
        /// there is a record the plan did not produce, refused before any
        /// key is retrieved. (The "misplaced" case in the test below puts
        /// the leaf under `"c"`, where `take` of `"eql"` fails first; this
        /// one reaches the node-shape refusal itself.)
        #[tokio::test]
        async fn a_non_passthrough_node_under_eql_is_refused() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = mixed_plan();
            let mut row = seal_mixed(&keyset, &plan).await;
            row.retain(|(k, _)| k != "email");
            row.push((
                "email".to_string(),
                CipherText::Map(vec![(EQL_KEY.to_string(), forged(s("x")))]),
            ));
            let error = check_record(CipherText::Map(row), &plan, None).expect_err("refused");
            assert!(matches!(error, Error::Record { .. }), "{error:?}");
            assert_eq!(error.field(), Some("email"));
            assert_eq!(error.reason(), Some(Reason::NotPassthrough));
            let mut row = seal_mixed(&keyset, &plan).await;
            row.retain(|(k, _)| k != "email");
            row.push((
                "email".to_string(),
                CipherText::Map(vec![(EQL_KEY.to_string(), forged(s("x")))]),
            ));
            let error = refused(decrypt_with(
                &cipher,
                CipherText::Map(row),
                &plan,
                None,
                &FakeEql,
            ));
            assert!(matches!(error, Error::Record { .. }), "{error:?}");
            assert_eq!(retrieves(&cipher), 0);
        }

        /// The adapters trust the resolver to answer one value per target
        /// field; fewer is the engine's shape disagreeing with the plan's,
        /// reported as `ResponseShape` (a binding's internal status), never
        /// as a refusal the caller is told to fix.
        #[test]
        fn a_target_slot_the_resolver_did_not_answer_is_a_response_shape_error() {
            let plan = plan_with(
                obj(vec![("email", target_spec(label("email"), TEXT_EQ))]),
                &FakeEql,
            )
            .unwrap();
            let shape = plan.shape();
            assert!(
                matches!(
                    shape_record(FieldValues::new(), Vec::new(), &shape, &Absent::new()),
                    Err(crate::Error::ResponseShape)
                ),
                "a missing target value on the encrypt side"
            );
            assert!(
                matches!(
                    open_record(FieldValues::new(), Vec::new(), &shape, &Absent::new()),
                    Err(crate::Error::ResponseShape)
                ),
                "a missing target value on the decrypt side"
            );
        }

        #[test]
        fn the_target_and_output_forms_are_exclusive() {
            let both = obj(vec![
                ("context", label("email")),
                ("outputs", strings(&["c"])),
                ("target", s(TEXT_EQ)),
            ]);
            assert!(matches!(
                plan_with(obj(vec![("email", both)]), &FakeEql),
                Err(Error::Plan { .. })
            ));
            let neither = obj(vec![("context", label("email"))]);
            assert!(matches!(
                plan_with(obj(vec![("email", neither)]), &FakeEql),
                Err(Error::Plan { .. })
            ));
            let not_text = obj(vec![
                ("context", label("email")),
                ("target", Tree::UInt32(1)),
            ]);
            assert!(matches!(
                plan_with(obj(vec![("email", not_text)]), &FakeEql),
                Err(Error::Plan { .. })
            ));
            let empty = obj(vec![("context", label("email")), ("target", s(""))]);
            assert!(matches!(
                plan_with(obj(vec![("email", empty)]), &FakeEql),
                Err(Error::Plan { .. })
            ));
            let twice = obj(vec![
                ("context", label("email")),
                ("target", s(TEXT_EQ)),
                ("target", s(TEXT_EQ)),
            ]);
            assert!(matches!(
                plan_with(obj(vec![("email", twice)]), &FakeEql),
                Err(Error::Plan { .. })
            ));
        }

        #[tokio::test]
        async fn the_fields_type_is_the_targets_plaintext_kind() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            // Declared and agreeing: fine.
            let declared = obj(vec![
                ("context", label("email")),
                ("target", s(TEXT_EQ)),
                ("type", s("string")),
            ]);
            let plan = plan_with(obj(vec![("email", declared)]), &FakeEql).expect("agrees");
            assert_eq!(plan.fields()[0].field_type(), Some(ValueKind::String));
            // Declared and disagreeing: refused when the plan is built.
            let other = obj(vec![
                ("context", label("email")),
                ("target", s(TEXT_EQ)),
                ("type", s("uint64")),
            ]);
            let error = target_error(plan_with(obj(vec![("email", other)]), &FakeEql).unwrap_err());
            assert!(
                matches!(&error, TargetError::Kind { name, target, expected: Some(ValueKind::String), declared: ValueKind::UInt64 } if name == "email" && target == TEXT_EQ),
                "{error}"
            );
            // A value of another kind is refused before the resolver runs.
            let wrong = obj(vec![("email", Tree::UInt32(7))]);
            assert!(matches!(
                check_source(wrong, &plan),
                Err(Error::Source { .. })
            ));
            let wrong = obj(vec![("email", Tree::UInt32(7))]);
            assert!(matches!(
                refused(encrypt_with(&keyset, wrong, &plan, &FakeEql)),
                Error::Source { .. }
            ));
            // A passthrough is refused as it is for any sealed field.
            let forged = obj(vec![("email", Tree::Passthrough(Box::new(s("a@x"))))]);
            assert!(matches!(
                refused(encrypt_with(&keyset, forged, &plan, &FakeEql)),
                Error::Source { .. }
            ));
            assert_eq!(generates(&cipher), 0);
        }

        /// An extended plan runs a target field under its label, then the
        /// extension, as it runs a field with outputs. The EQL value stores
        /// the label alone. A query under the same extension derives the
        /// term of the label and the extension.
        #[tokio::test]
        async fn an_extended_plan_runs_a_target_field_under_the_extension() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let extended =
                |field: &str, part: u32| Tree::Array(vec![label(field), Tree::UInt32(part)]);
            let plan = |part: u32| {
                plan_with(
                    obj(vec![
                        ("age", spec(extended("age", part), &["c"])),
                        ("email", target_spec(extended("email", part), TEXT_EQ)),
                    ]),
                    &FakeEql,
                )
                .expect("an extended plan with a target field parses")
            };
            let row = || {
                obj(vec![
                    ("age", Tree::UInt32(34)),
                    ("email", s("ada@example.com")),
                ])
            };
            // `StackCipherText` is not `Clone`, so each check seals a row.
            let seal = || async {
                encrypt_with(&keyset, row(), &plan(7), &FakeEql)
                    .unwrap()
                    .await
                    .unwrap()
            };
            let mut record = map(seal().await);
            assert_eq!(eql_json(&mut record, "email")["i"], "users/email");

            let opened = decrypt_with(&cipher, seal().await, &plan(7), None, &FakeEql)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(Tree::from_frame(opened.frame().as_bytes()).unwrap(), row());
            // Under another extension the value does not open.
            let refused = decrypt_with(&cipher, seal().await, &plan(8), None, &FakeEql)
                .unwrap()
                .await;
            assert!(refused.is_err());

            // The query term is the equality term under the label, then the
            // extension, and names the label alone.
            let term = |part: u32| {
                let (keyset, plan) = (&keyset, plan(part));
                async move {
                    let json = query(
                        keyset,
                        &plan,
                        "email",
                        &IndexSpec::Equality,
                        "ada@example.com",
                        &FakeEql,
                    )
                    .unwrap()
                    .await
                    .unwrap();
                    serde_json::from_slice::<serde_json::Value>(&json).unwrap()
                }
            };
            let under = |part: u32| {
                CallerContext::from(crate::target::Scope::new(part))
                    .extend(NonEmpty::from(Label::parse("users/email").unwrap()))
            };
            let direct: EqualityTerm = "ada@example.com"
                .to_owned()
                .encrypt_into_with_context(&keyset, under(7))
                .await
                .unwrap();
            let seven = term(7).await;
            assert_eq!(seven["i"], "users/email");
            assert_eq!(seven["hm"], hex(direct.as_bytes()));
            assert_ne!(seven["hm"], term(8).await["hm"]);
        }

        /// A plan with a context field has no table of its own: each
        /// record names one. An EQL value stores a table the declaration
        /// fixes, so a target field is refused there, before the resolver is
        /// asked.
        #[test]
        fn a_context_field_plan_refuses_a_target_field() {
            let identity = |field: &str| strings(&[field]);
            let value = obj(vec![
                ("context_field", s("tenant")),
                ("tenant", spec(identity("tenant"), &["passthrough"])),
                ("age", spec(identity("age"), &["c"])),
                ("email", target_spec(identity("email"), TEXT_EQ)),
            ]);
            let error = target_error(plan_with(value, &FakeEql).unwrap_err());
            assert!(
                matches!(&error, TargetError::ContextField { name, context_field } if name == "email" && context_field == "tenant"),
                "{error}"
            );
            // Refused by the plan, whatever the build holds: a build with
            // no EQL types says the same.
            let value = obj(vec![
                ("context_field", s("tenant")),
                ("tenant", spec(identity("tenant"), &["passthrough"])),
                ("email", target_spec(identity("email"), TEXT_EQ)),
            ]);
            assert!(matches!(
                target_error(plan(value).unwrap_err()),
                TargetError::ContextField { .. }
            ));
            // The same plan without the target field takes its context
            // from the field as before.
            let value = obj(vec![
                ("context_field", s("tenant")),
                ("tenant", spec(identity("tenant"), &["passthrough"])),
                ("age", spec(identity("age"), &["c"])),
            ]);
            assert_eq!(
                plan_with(value, &FakeEql).expect("parses").context_field(),
                Some("tenant")
            );
        }

        #[test]
        fn a_target_field_is_keyed_under_its_identity_like_a_sealed_one() {
            // Two fields under one label, one of them a target: the terms
            // and the EQL value would be interchangeable, so refused as two
            // sealed fields under one identity are.
            let fields = vec![
                FieldPlan::new(
                    "mail",
                    context(label("email")).unwrap(),
                    vec![Output::Ciphertext],
                )
                .unwrap(),
                FieldPlan::with_target("email", context(label("email")).unwrap(), TEXT_EQ).unwrap(),
            ];
            assert!(matches!(
                Plan::new_with(fields, &FakeEql),
                Err(Error::Plan { .. })
            ));
            let fields = vec![
                FieldPlan::with_target("email", context(label("email")).unwrap(), TEXT_EQ).unwrap(),
                FieldPlan::new(
                    "mail",
                    context(label("email")).unwrap(),
                    vec![Output::Ciphertext],
                )
                .unwrap(),
            ];
            assert!(matches!(
                Plan::new_with(fields, &FakeEql),
                Err(Error::Plan { .. })
            ));
            let fields = vec![
                FieldPlan::with_target("a", context(label("email")).unwrap(), TEXT_EQ).unwrap(),
                FieldPlan::with_target("b", context(label("email")).unwrap(), TEXT_EQ).unwrap(),
            ];
            assert!(matches!(
                Plan::new_with(fields, &FakeEql),
                Err(Error::Plan { .. })
            ));
            // A target shares its identity with nothing, a passthrough
            // included, in either order; a sealed field may share with one.
            let passthrough = || {
                FieldPlan::new(
                    "copy",
                    context(label("email")).unwrap(),
                    vec![Output::Passthrough],
                )
                .unwrap()
            };
            let target = || {
                FieldPlan::with_target("email", context(label("email")).unwrap(), TEXT_EQ).unwrap()
            };
            assert!(matches!(
                Plan::new_with(vec![target(), passthrough()], &FakeEql),
                Err(Error::Plan { .. })
            ));
            assert!(matches!(
                Plan::new_with(vec![passthrough(), target()], &FakeEql),
                Err(Error::Plan { .. })
            ));
        }

        #[tokio::test]
        async fn a_stored_eql_node_is_passthrough_bytes_exactly_once() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = mixed_plan();
            // A fresh record each time: a ciphertext tree is not `Clone`.
            let with_email = |mut row: Vec<(String, StackCipherText)>, node: StackCipherText| {
                row.retain(|(k, _)| k != "email");
                row.push(("email".to_string(), node));
                CipherText::Map(row)
            };
            let eql_node = |bytes: &[u8]| {
                CipherText::Map(vec![(
                    EQL_KEY.to_string(),
                    bytes_node(bytes.to_vec()).unwrap(),
                )])
            };
            // Each misfit is refused naming the field and the reason a
            // binding reports for that shape.
            let refusal = |result: Result<(), Error>| {
                let error = result.expect_err("the record is refused");
                assert!(matches!(error, Error::Record { .. }), "{error:?}");
                assert_eq!(error.field(), Some("email"), "{error}");
                error.reason()
            };
            // A ciphertext leaf where the EQL value should be.
            let misplaced = CipherText::Map(vec![("c".to_string(), forged(s("x")))]);
            let record = with_email(seal_mixed(&keyset, &plan).await, misplaced);
            assert_eq!(
                refusal(check_record(record, &plan, None)),
                Some(Reason::NoEqlNode)
            );
            // The node twice.
            let mut row = seal_mixed(&keyset, &plan).await;
            let CipherText::Map(mut outputs) = node(&mut row, "email") else {
                panic!("a map")
            };
            let CipherText::Map(again) = node(&mut seal_mixed(&keyset, &plan).await, "email")
            else {
                panic!("a map")
            };
            outputs.extend(again);
            row.push(("email".to_string(), CipherText::Map(outputs)));
            assert_eq!(
                refusal(check_record(CipherText::Map(row), &plan, None)),
                Some(Reason::RepeatedKey)
            );
            // A payload that is not bytes.
            let null = CipherText::Map(vec![(EQL_KEY.to_string(), forged(Tree::Null))]);
            let record = with_email(seal_mixed(&keyset, &plan).await, null);
            assert_eq!(
                refusal(check_record(record, &plan, None)),
                Some(Reason::NotPassthrough)
            );
            // Bytes that are not the type: the shape fits, and the resolver
            // refuses them before any key is retrieved.
            let record = with_email(seal_mixed(&keyset, &plan).await, eql_node(b"not json"));
            assert!(check_record(record, &plan, None).is_ok(), "the shape fits");
            let retrieved = retrieves(&cipher);
            let record = with_email(seal_mixed(&keyset, &plan).await, eql_node(b"not json"));
            let error = target_error(refused(decrypt_with(
                &cipher, record, &plan, None, &FakeEql,
            )));
            assert!(
                matches!(&error, TargetError::Stored { name, target, .. } if name == "email" && target == TEXT_EQ),
                "{error}"
            );
            assert_eq!(retrieves(&cipher), retrieved, "nothing retrieved");
            // An untouched record still opens.
            let record = CipherText::Map(seal_mixed(&keyset, &plan).await);
            let opened = decrypt_with(&cipher, record, &plan, None, &FakeEql)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(text_of(&object(opened)[1].1), "a@x");
        }

        #[tokio::test]
        async fn a_query_runs_the_targets_query_through_the_resolver() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = mixed_plan();
            let probe = query(
                &keyset,
                &plan,
                "email",
                &IndexSpec::Equality,
                s("a@x"),
                &FakeEql,
            )
            .expect("a target field")
            .await
            .expect("derives");
            let probe: serde_json::Value = serde_json::from_slice(&probe).unwrap();
            assert_eq!(probe["i"], "users/email");
            let again = query(
                &keyset,
                &plan,
                "email",
                &IndexSpec::Equality,
                s("a@x"),
                &FakeEql,
            )
            .unwrap()
            .await
            .unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&again).unwrap()["hm"],
                probe["hm"],
                "deterministic"
            );
            assert_eq!(generates(&cipher), 0, "a query mints nothing");
            // Not a target field, no such field, the wrong kind, and the
            // bare build: each refused before the resolver runs. The first
            // two name the field asked for and why.
            for (field, reason) in [("age", Reason::NotATarget), ("nope", Reason::NoSuchField)] {
                let error = refused(query(
                    &keyset,
                    &plan,
                    field,
                    &IndexSpec::Equality,
                    s("x"),
                    &FakeEql,
                ));
                assert!(matches!(error, Error::Plan { .. }), "{error:?}");
                assert_eq!(error.field(), Some(field), "{error}");
                assert_eq!(error.reason(), Some(reason), "{error}");
            }
            assert!(matches!(
                refused(query(
                    &keyset,
                    &plan,
                    "email",
                    &IndexSpec::Equality,
                    Tree::UInt32(1),
                    &FakeEql
                )),
                Error::Source { .. }
            ));
            assert!(matches!(
                refused(query(
                    &keyset,
                    &plan,
                    "email",
                    &IndexSpec::Equality,
                    s("x"),
                    &NoTargets
                )),
                Error::Target(TargetError::NoTargets { .. })
            ));
        }

        #[tokio::test]
        async fn a_resolver_refusal_names_the_field() {
            // The resolver sees a type and a label; the lowering names the
            // field the refusal was about.
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with(
                obj(vec![("email", target_spec(label("email"), TEXT_EQ))]),
                &FakeEql,
            )
            .unwrap();
            // A resolver that refuses the value as not its plaintext: the
            // lowering's own kind check runs first, so reach the resolver
            // with a kind it does not refuse here but the resolver does —
            // there is none for a string target, so use the stored side.
            let junk = CipherText::Map(vec![(
                "email".to_string(),
                CipherText::Map(vec![(
                    EQL_KEY.to_string(),
                    bytes_node(b"{}".to_vec()).unwrap(),
                )]),
            )]);
            let error = target_error(refused(decrypt_with(&cipher, junk, &plan, None, &FakeEql)));
            match error {
                TargetError::Stored { name, .. } => assert_eq!(name, "email"),
                other => panic!("{other}"),
            }
            let _ = keyset;
        }

        /// The record functions and the owned entry point on a [`Planned`]
        /// are one lowering, so a row either one seals, the target field's
        /// included, opens through the other.
        mod given_a_row_sealed_by_one_entry_and_opened_by_the_other {
            use super::*;

            const AGE: u32 = 34;
            const EMAIL: &str = "ada@example.com";

            /// The plan with a target field, and the cipher it runs under.
            async fn scenario() -> (StackCipher<Counting>, Plan) {
                (cipher().await, mixed_plan())
            }

            /// The row as a binding hands it to the owned entry point.
            fn row_frame() -> OwnedFrame {
                crate::dynamic::test_frame::owned_frame_of(&mixed_row(AGE, EMAIL))
            }

            #[tokio::test]
            async fn a_row_sealed_by_encrypt_with_opens_through_planned() {
                let (cipher, plan) = scenario().await;
                let keyset = cipher.default_keyset();
                let sealed = encrypt_with(&keyset, mixed_row(AGE, EMAIL), &plan, &FakeEql)
                    .expect("the row fits the plan")
                    .await
                    .expect("encrypt_with seals the row");

                let opened = OwnedFrame::decrypt_from(
                    Planned::with_resolver(&plan, sealed, FakeEql),
                    &keyset,
                )
                .await
                .expect("Planned opens what encrypt_with sealed");

                assertions::opens_to_the_row(&opened, mixed_row(AGE, EMAIL));
            }

            #[tokio::test]
            async fn a_row_sealed_through_planned_opens_with_decrypt_with() {
                let (cipher, plan) = scenario().await;
                let keyset = cipher.default_keyset();
                let sealed: StackCipherText = Planned::with_resolver(&plan, row_frame(), FakeEql)
                    .encrypt_into(&keyset)
                    .await
                    .expect("Planned seals the row");

                let opened = decrypt_with(&cipher, sealed, &plan, None, &FakeEql)
                    .expect("the stored row fits the plan")
                    .await
                    .expect("decrypt_with opens what Planned sealed");

                assertions::opens_to_the_row(&opened, mixed_row(AGE, EMAIL));
            }

            mod assertions {
                use super::*;

                pub(super) fn opens_to_the_row(opened: &OwnedFrame, row: Tree) {
                    assert_eq!(
                        Tree::from_frame(opened.frame().as_bytes())
                            .expect("the opened row is a frame"),
                        row,
                        "the row, its target field's value included, opens to what was sealed"
                    );
                }
            }
        }
    }

    /// The leaf encoding, pinned: every field lowered from data seals the
    /// tagged leaf its value seals as, whatever its `"type"`, so a type
    /// declared later changes no bytes; and a Rust field of the same type
    /// seals the same leaf, so a derived record and a data plan share
    /// terms and leaves.
    mod given_the_leaf_encoding {
        use super::*;

        #[derive(EncryptTarget, DecryptSource)]
        #[stash(plaintext = u32, crate = "crate")]
        struct Age {
            c: StackCipherText,
            hm: EqualityTerm,
        }

        /// A `uint32` field and a `string` field seal the tagged leaf, as an
        /// untyped field does: the leaf opens as a value, and as the bare
        /// Rust type of the same kind.
        #[tokio::test]
        async fn every_field_seals_the_tagged_leaf_whatever_its_type() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let age_label = Label::parse("users/age").expect("label");
            for ty in [None, Some("uint32")] {
                let field = match ty {
                    Some(ty) => typed(label("age"), &["c"], ty),
                    None => spec(label("age"), &["c"]),
                };
                let plan = plan(obj(vec![("age", field)])).expect("plan");
                let mut fields =
                    map(seal(&keyset, obj(vec![("age", Tree::UInt32(34))]), &plan).await);
                let mut age = map(node(&mut fields, "age"));
                let as_value: Tree = cipher
                    .decrypt(node(&mut age, "c"), age_label.clone())
                    .await
                    .expect("the tagged leaf opens as a value");
                assert_eq!(u32_of(&as_value), 34, "type {ty:?}");
                let mut fields =
                    map(seal(&keyset, obj(vec![("age", Tree::UInt32(34))]), &plan).await);
                let mut age = map(node(&mut fields, "age"));
                let as_u32: Result<u32, _> =
                    cipher.decrypt(node(&mut age, "c"), age_label.clone()).await;
                assert_eq!(as_u32.ok(), Some(34), "a uint32 leaf is a u32, type {ty:?}");
                let mut fields =
                    map(seal(&keyset, obj(vec![("age", Tree::UInt32(34))]), &plan).await);
                let mut age = map(node(&mut fields, "age"));
                let as_string: Result<String, _> =
                    cipher.decrypt(node(&mut age, "c"), age_label.clone()).await;
                // The leaf authenticates, so a reader of another kind is
                // told the type, not that the leaf was tampered with.
                assert!(
                    matches!(
                        as_string,
                        Err(crate::Error::OpenedType { expected: "string" })
                    ),
                    "a uint32 leaf is not text, type {ty:?}: {as_string:?}"
                );
            }
            let plan = plan(obj(vec![(
                "email",
                typed(label("email"), &["c"], "string"),
            )]))
            .expect("plan");
            let mut fields = map(seal(&keyset, obj(vec![("email", s("a@x"))]), &plan).await);
            let mut email = map(node(&mut fields, "email"));
            let as_value: Tree = cipher
                .decrypt(
                    node(&mut email, "c"),
                    Label::parse("users/email").expect("label"),
                )
                .await
                .expect("a tagged string leaf");
            assert_eq!(text_of(&as_value), "a@x");
        }

        /// Declaring a type on a field written without one, or dropping it,
        /// changes no bytes: the row opens to the value it held, exactly, in
        /// both directions. #1082 needs no re-encryption.
        #[tokio::test]
        async fn declaring_a_type_later_changes_no_bytes() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let untyped = plan(obj(vec![
                ("age", spec(label("age"), &["c"])),
                ("email", spec(label("email"), &["c"])),
            ]))
            .expect("plan");
            let typed_plan = plan(obj(vec![
                ("age", typed(label("age"), &["c"], "uint32")),
                ("email", typed(label("email"), &["c"], "string")),
            ]))
            .expect("plan");
            let source = || obj(vec![("age", Tree::UInt32(34)), ("email", s("alice"))]);

            let sealed_untyped = seal(&keyset, source(), &untyped).await;
            let opened = object(open(&cipher, sealed_untyped, &typed_plan).await);
            assert_eq!(
                u32_of(&opened[0].1),
                34,
                "an untyped row opens under a uint32 field"
            );
            assert_eq!(
                text_of(&opened[1].1),
                "alice",
                "an untyped row opens under a string field, with no leading byte"
            );

            let sealed_typed = seal(&keyset, source(), &typed_plan).await;
            let opened = object(open(&cipher, sealed_typed, &untyped).await);
            assert_eq!(
                u32_of(&opened[0].1),
                34,
                "a typed row opens under an untyped field"
            );
            assert_eq!(text_of(&opened[1].1), "alice");
        }

        /// A derived `plaintext = u32` record and a `uint32` data-plan field
        /// under one label derive the same term and seal the same leaf, so
        /// each reader opens the other's.
        #[tokio::test]
        async fn the_derive_and_a_data_plan_share_terms_and_leaves() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let label_ = Label::parse("users/age").expect("label");
            let derived: Age = 34u32
                .encrypt_into_with_context(
                    &keyset,
                    CallerContext::from(NonEmpty::from(label_.clone())),
                )
                .await
                .expect("derive");

            let plan = plan(obj(vec![(
                "age",
                typed(label("age"), &["c", "eq"], "uint32"),
            )]))
            .expect("plan");
            let mut fields = map(seal(&keyset, obj(vec![("age", Tree::UInt32(34))]), &plan).await);
            let mut age = map(node(&mut fields, "age"));
            assert_eq!(
                term_bytes(&node(&mut age, "eq")),
                derived.hm.to_bytes(),
                "the same equality term"
            );

            let as_u32 = u32::decrypt_from_with_context(
                node(&mut age, "c"),
                &keyset,
                AeadContext::from(NonEmpty::from(label_.clone())),
            )
            .await
            .expect("the derive opens the lowering's leaf");
            assert_eq!(as_u32, 34);
            let stored = CipherText::Map(vec![(
                "age".to_string(),
                CipherText::Map(vec![("c".to_string(), derived.c)]),
            )]);
            let opened = decrypt(&cipher, stored, &plan, None)
                .expect("the shape fits")
                .await
                .expect("the lowering opens the derive's leaf");
            assert_eq!(u32_of(&object(opened)[0].1), 34);
        }

        /// A bare `String` reader opens a data plan's string leaf to the
        /// text it holds: the tag is the leaf's type, not part of the text.
        #[tokio::test]
        async fn a_bare_string_reader_reads_a_data_plan_string() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan(obj(vec![("email", spec(label("email"), &["c"]))])).expect("plan");
            let mut fields = map(seal(&keyset, obj(vec![("email", s("alice"))]), &plan).await);
            let mut email = map(node(&mut fields, "email"));
            let bare: String = cipher
                .decrypt(
                    node(&mut email, "c"),
                    Label::parse("users/email").expect("label"),
                )
                .await
                .expect("a string leaf");
            assert_eq!(bare, "alice");
        }
    }

    /// A UUID is a kind a field declares, and a logical type this build does
    /// not know is carried only where no type is declared and nothing is
    /// indexed.
    mod uuids_and_unknown_logical_types {
        use super::*;
        use vitaminc_aead::plaintext::{Int, Logical, Physical, Raw};

        fn uuid() -> Raw<'static> {
            Raw(Some(Logical::Uuid), Physical::Bytes(&[7; 16]))
        }

        fn unknown() -> Raw<'static> {
            Raw(
                Some(Logical::from_wire(200, 0).expect("an unknown logical type")),
                Physical::Int(Int::I32(1)),
            )
        }

        /// The record `{ "f": value }`, as a host frames it.
        fn record_of(value: Raw<'_>) -> vitaminc_protected::Buffer {
            let mut frame = vitaminc_protected::Buffer::new();
            {
                let mut map = vitaminc_aead::FrameWriter::new(&mut frame)
                    .map(Some(1))
                    .expect("a map");
                value
                    .visit(map.entry("f").expect("an entry"))
                    .expect("written");
                map.end().expect("ended");
            }
            frame
        }

        /// Seal `{ "f": value }` under a plan whose one field is `field`,
        /// open it, and give back what it opened to.
        async fn round_trip(
            cipher: &StackCipher<Counting>,
            field: Tree,
            value: Raw<'_>,
        ) -> (vitaminc_protected::Buffer, OwnedFrame) {
            let plan = plan(obj(vec![("f", field)])).expect("the plan parses");
            let sealed = seal_one(cipher, &plan, value).await;
            let opened = decrypt(cipher, sealed, &plan, None)
                .expect("the record fits the plan")
                .await
                .expect("decrypt");
            (record_of(value), opened)
        }

        async fn seal_one(
            cipher: &StackCipher<Counting>,
            plan: &Plan,
            value: Raw<'_>,
        ) -> StackCipherText {
            let keyset = cipher.default_keyset();
            let source = record_of(value);
            let frame = Frame::parse(crate::Controlled::risky_ref(&source)).expect("a frame");
            encrypt(&keyset, frame, plan)
                .expect("the source fits the plan")
                .await
                .expect("encrypt")
        }

        /// A `uuid` field is sealed, opens to the UUID it was given, and
        /// stores the equality term a probe of the same UUID derives.
        #[tokio::test]
        async fn a_uuid_field_is_sealed_and_indexed_for_equality() {
            let cipher = cipher().await;
            let field = || typed(label("f"), &["c", "eq"], "uuid");
            let (source, opened) = round_trip(&cipher, field(), uuid()).await;
            assert_eq!(
                opened.frame().as_bytes(),
                crate::Controlled::risky_ref(&source)
            );
            let sealed = seal_one(
                &cipher,
                &plan(obj(vec![("f", field())])).expect("plan"),
                uuid(),
            )
            .await;
            let keyset = cipher.default_keyset();
            let probe = term(
                &keyset,
                uuid(),
                &IndexSpec::Equality,
                context(label("f")).expect("a context"),
            )
            .await
            .expect("a uuid has an equality term");
            let mut fields = map(sealed);
            let mut f = map(node(&mut fields, "f"));
            assert_eq!(term_bytes(&node(&mut f, "eq")), probe);
            // Sixteen bytes are bytes, not a UUID: their term differs.
            let bytes = term(
                &keyset,
                Raw(None, Physical::Bytes(&[7; 16])),
                &IndexSpec::Equality,
                context(label("f")).expect("a context"),
            )
            .await
            .expect("bytes have an equality term");
            assert_ne!(bytes, probe);
        }

        /// A `uuid` field takes no order and no match index, and holds
        /// nothing but a UUID.
        #[test]
        fn a_uuid_field_takes_equality_alone_and_holds_only_uuids() {
            for index in ["ore", "ope", "ore_block", "match"] {
                let error = plan(obj(vec![("f", typed(label("f"), &["c", index], "uuid"))]))
                    .expect_err(index);
                assert_eq!(error.reason(), Some(Reason::IndexNotAdmitted), "{index}");
            }
            let plan = plan(obj(vec![("f", typed(label("f"), &["c"], "uuid"))])).expect("plan");
            let bytes = record_of(Raw(None, Physical::Bytes(&[7; 16])));
            let frame = Frame::parse(crate::Controlled::risky_ref(&bytes)).expect("a frame");
            let error = check_source(frame, &plan).expect_err("bytes are not a uuid");
            assert_eq!(error.reason(), Some(Reason::FieldType));
            // And a `bytes` field does not hold a UUID.
            let plan =
                super::plan(obj(vec![("f", typed(label("f"), &["c"], "bytes"))])).expect("plan");
            let source = record_of(uuid());
            let frame = Frame::parse(crate::Controlled::risky_ref(&source)).expect("a frame");
            let error = check_source(frame, &plan).expect_err("a uuid is not bytes");
            assert_eq!(error.reason(), Some(Reason::FieldType));
        }

        /// A logical type this build does not know is sealed and opened as
        /// it was written in an untyped field, and carried as it is in a
        /// passthrough.
        #[tokio::test]
        async fn an_unknown_logical_type_is_carried_where_nothing_is_declared() {
            let cipher = cipher().await;
            for field in [spec(label("f"), &["c"]), spec(label("f"), &["passthrough"])] {
                let (source, opened) = round_trip(&cipher, field, unknown()).await;
                assert_eq!(
                    opened.frame().as_bytes(),
                    crate::Controlled::risky_ref(&source)
                );
            }
        }

        /// No declared type holds a value of a logical type this build does
        /// not know, and no index takes one.
        #[test]
        fn an_unknown_logical_type_is_held_by_no_type_and_taken_by_no_index() {
            for kind in ValueKind::ALL {
                if kind == ValueKind::Json {
                    // A document is stored through a target, not here.
                    continue;
                }
                let plan =
                    plan(obj(vec![("f", typed(label("f"), &["c"], kind.name()))])).expect("plan");
                let source = record_of(unknown());
                let frame = Frame::parse(crate::Controlled::risky_ref(&source)).expect("a frame");
                let error = check_source(frame, &plan).expect_err(kind.name());
                assert_eq!(error.reason(), Some(Reason::FieldType), "{kind}");
            }
            for index in [
                IndexSpec::Equality,
                IndexSpec::Match(crate::sem::MatchOptions::default()),
                IndexSpec::Ore,
                IndexSpec::Ope,
                IndexSpec::OreBlock,
            ] {
                assert!(!index.defines(unknown()), "{index}");
            }
        }
    }

    /// Every refusal names the field it is about, where there is one, and
    /// says why with a [`Reason`]: the message, the accessors and the
    /// payload all carry the same two facts.
    mod every_refusal_names_its_field_and_reason {
        use super::*;
        use crate::ErrorPayload;

        /// The variant, the field and the reason an error must report.
        fn expect(error: &Error, variant: &str, field: Option<&str>, reason: Reason) {
            let actual = match error {
                Error::Context { .. } => "Context",
                Error::Plan { .. } => "Plan",
                Error::Source { .. } => "Source",
                Error::Record { .. } => "Record",
                other => panic!("expected a {variant} error, got {other:?}"),
            };
            assert_eq!(actual, variant, "{error}");
            assert_eq!(error.field(), field, "{error}");
            assert_eq!(error.reason(), Some(reason), "{error}");
            let fields = error.payload();
            assert_eq!(fields["reason"], reason.as_str(), "{error}");
            assert_eq!(
                fields.get("field").and_then(|f| f.as_str()),
                field,
                "{error}"
            );
            if let Some(field) = field {
                assert!(error.to_string().contains(field), "{error}");
            }
        }

        /// Checks an error about a value that is not the object that the
        /// operation takes. The checks cover the variant, the field, the row
        /// of a batch and the kind of the value. The row and the kind are
        /// checked in the accessors, the payload, and the message.
        fn expect_shape(
            error: &Error,
            variant: &str,
            field: Option<&str>,
            row: Option<usize>,
            found: Found,
        ) {
            expect(error, variant, field, Reason::NotAnObject);
            assert_eq!(error.row(), row, "the row: {error}");
            assert_eq!(error.found(), Some(found), "what was found: {error}");
            let fields = error.payload();
            assert_eq!(
                fields.get("row").and_then(serde_json::Value::as_u64),
                row.map(|row| row as u64),
                "the payload's row: {error}"
            );
            assert_eq!(
                fields["found"],
                found.as_str(),
                "the payload's found: {error}"
            );
            let message = error.to_string();
            assert!(
                message.contains(&format!(" is {found}, not an object")),
                "the message says what was found: {message}"
            );
            if let Some(row) = row {
                assert!(
                    message.contains(&format!("row {row} of the records")),
                    "the message names the row: {message}"
                );
            }
        }

        /// Bytes that are not one frame are not a plan. The cases are empty
        /// bytes, bytes that are cut short, JSON text, and bytes whose field
        /// spec repeats a key. A frame never contains a repeated key.
        #[test]
        fn bytes_that_are_not_a_frame_are_not_a_plan() {
            let mut repeated = vec![vitaminc_aead::frame::OBJECT, 1, 0, 0, 0];
            repeated.extend_from_slice(&3u32.to_le_bytes());
            repeated.extend_from_slice(b"age");
            repeated.extend_from_slice(&[vitaminc_aead::frame::OBJECT, 2, 0, 0, 0]);
            for _ in 0..2 {
                repeated.extend_from_slice(&4u32.to_le_bytes());
                repeated.extend_from_slice(b"type");
                repeated.extend_from_slice(
                    crate::dynamic::test_frame::frame_of(&s("uint32")).risky_ref(),
                );
            }
            let json = br#"{"age": {"context": ["users", "age"], "outputs": ["c"]}}"#;
            for bytes in [&[][..], &[0xff, 1, 2], &json[..], &repeated] {
                let error = super::super::plan(
                    Protected::new(bytes.to_vec()).as_protected_ref().as_deref(),
                )
                .expect_err("refused");
                expect(&error, "Plan", None, Reason::NotAFrame);
                assert_eq!(error.found(), None, "no kind for bytes: {error}");
                assert_eq!(
                    error.to_string(),
                    "record plan is malformed: the plan bytes are not one transport frame, the binary encoding of one value",
                    "the message"
                );
            }
        }

        /// When a plan or a field spec is a frame and not an object, the
        /// error names the kind of value that it is.
        #[test]
        fn a_plan_or_spec_that_is_not_an_object_says_what_it_is() {
            for (value, found) in [
                (Tree::Null, Found::Null),
                (Tree::Array(vec![]), Found::Kind(ValueKind::Array)),
                (s("{}"), Found::Kind(ValueKind::String)),
                (Tree::UInt32(1), Found::Kind(ValueKind::UInt32)),
                (Tree::Passthrough(Box::new(obj(vec![]))), Found::Passthrough),
            ] {
                let error = plan(value.clone()).expect_err("not an object");
                expect_shape(&error, "Plan", None, None, found);
                assert_eq!(
                    error.to_string(),
                    format!("the plan is {found}, not an object of field specs"),
                    "the message"
                );

                let error = plan(obj(vec![("age", value)])).expect_err("a spec not an object");
                expect_shape(&error, "Plan", Some("age"), None, found);
                assert_eq!(
                    error.to_string(),
                    format!(r#"the field's spec is {found}, not an object (field "age")"#),
                    "the message"
                );
            }
            // A field spec that is a typed null is reported as a null too.
            let ty = vitaminc_aead::plaintext::FixedType::new(
                Some(vitaminc_aead::plaintext::Logical::Date),
                vitaminc_aead::plaintext::Width::I32,
            )
            .expect("fixed");
            let mut typed_null = vec![vitaminc_aead::frame::OBJECT, 1, 0, 0, 0];
            typed_null.extend_from_slice(&3u32.to_le_bytes());
            typed_null.extend_from_slice(b"age");
            vitaminc_aead::leaf::write_typed_null(ty, &mut typed_null);
            let error =
                super::super::plan(Protected::new(typed_null).as_protected_ref().as_deref())
                    .expect_err("a typed null spec");
            expect_shape(&error, "Plan", Some("age"), None, Found::Null);
            // A field spec can be an object with a key that a spec does not
            // take. The reason is then the one for an unknown key, and not
            // `NotAnObject`. That is so even when the frame contains a
            // passthrough. The frame reader does not read a passthrough.
            let error = plan(obj(vec![(
                "age",
                obj(vec![
                    ("context", label("age")),
                    ("bogus", Tree::Passthrough(Box::new(s("x")))),
                ]),
            )]))
            .expect_err("an unknown key");
            expect(&error, "Plan", Some("age"), Reason::UnknownKey);
            assert_eq!(error.found(), None, "an object: {error}");
        }

        /// A plan or context refusal names its field in the message as well
        /// as the payload. Which reason each shape is refused as is the
        /// shared declaration corpus (`missing-context`, `context-null`);
        /// the corpus compares codes and payloads, not messages.
        #[test]
        fn a_plan_refusal_names_its_field_in_the_message() {
            let no_context = obj(vec![("age", obj(vec![("outputs", strings(&["c"]))]))]);
            let error = plan(no_context).expect_err("no context");
            expect(&error, "Plan", Some("age"), Reason::MissingContext);
            let null_context = obj(vec![(
                "age",
                obj(vec![("context", Tree::Null), ("outputs", strings(&["c"]))]),
            )]);
            let error = plan(null_context).expect_err("a null context");
            expect(&error, "Context", Some("age"), Reason::ContextKind);
        }

        /// A passthrough the frame cannot carry is refused when the source is
        /// read, naming its field, before any key is generated.
        #[tokio::test]
        async fn an_unframeable_passthrough_is_refused_before_keys_are_generated() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let mut source = object(row(34));
            let _ = take(&mut source, "id");
            source.push(("id".to_string(), nested(MAX_DEPTH + 1)));
            let refused = encrypt(&keyset, Tree::Object(source), &the_plan())
                .err()
                .expect("refused before the pending exists");
            expect(&refused, "Source", Some("id"), Reason::Unframeable);
            assert_eq!(generates(&cipher), 0, "no key was generated");

            let mut source = object(row(34));
            let _ = take(&mut source, "id");
            source.push(("id".to_string(), nested(MAX_DEPTH - 1)));
            let _ = seal(&keyset, Tree::Object(source), &the_plan()).await;
        }

        /// The source is walked once and split into one frame per field:
        /// a batch element that is not a map, whatever it is, is a row that
        /// is not an object, and a value the frame model refuses names its
        /// field.
        #[test]
        fn a_source_is_split_into_one_frame_per_field() {
            use Reason::*;
            let plan = the_plan();
            for (what, element, found) in [
                (
                    "a sequence",
                    Tree::Array(vec![s("x")]),
                    Found::Kind(ValueKind::Array),
                ),
                (
                    "a passthrough",
                    Tree::Passthrough(Box::new(s("x"))),
                    Found::Passthrough,
                ),
                ("a null", Tree::Null, Found::Null),
                ("a string", s("x"), Found::Kind(ValueKind::String)),
            ] {
                let batch = Tree::Array(vec![row(34), row(35), element]);
                let error = check_source(batch, &plan).expect_err(what);
                expect_shape(&error, "Source", None, Some(2), found);
                assert_eq!(
                    error.to_string(),
                    format!("row 2 of the records to encrypt is {found}, not an object of fields"),
                    "the message"
                );
            }
            let error = check_source(Tree::Passthrough(Box::new(row(34))), &plan)
                .expect_err("a passthrough at the top");
            expect_shape(&error, "Source", None, None, Found::Passthrough);
            assert_eq!(
                error.to_string(),
                "the record to encrypt is a passthrough value, not an object of fields",
                "the message"
            );
            // A value that is not of its field's declared type is refused
            // naming the field: a UUID or a logical type this build does
            // not know, in a `uint32` field.
            let uuid = vitaminc_aead::plaintext::Raw(
                Some(vitaminc_aead::plaintext::Logical::Uuid),
                vitaminc_aead::plaintext::Physical::Bytes(&[7; 16]),
            );
            let unknown = vitaminc_aead::plaintext::Raw(
                Some(vitaminc_aead::plaintext::Logical::from_wire(200, 0).expect("unknown")),
                vitaminc_aead::plaintext::Physical::Int(vitaminc_aead::plaintext::Int::U32(1)),
            );
            let one_field =
                |field: &str, value: vitaminc_aead::plaintext::Raw<'_>, hidden: bool| {
                    let mut frame = vitaminc_protected::Buffer::new();
                    {
                        let mut map = vitaminc_aead::FrameWriter::new(&mut frame)
                            .map(Some(1))
                            .expect("a map");
                        let entry = map.entry(field).expect("an entry");
                        if hidden {
                            entry.passthrough(&value).expect("written");
                        } else {
                            value.visit(entry).expect("written");
                        }
                        map.end().expect("ended");
                    }
                    frame
                };
            for value in [uuid, unknown] {
                let frame = one_field("age", value, false);
                let source = vitaminc_aead::Frame::parse(crate::Controlled::risky_ref(&frame))
                    .expect("a frame");
                let error = check_source(source, &plan).expect_err("not a uint32");
                expect(&error, "Source", Some("age"), FieldType);
                // An untyped passthrough carries either as it is.
                let frame = one_field("id", value, true);
                let source = vitaminc_aead::Frame::parse(crate::Controlled::risky_ref(&frame))
                    .expect("a frame");
                let carried = super::plan(obj(vec![("id", spec(label("id"), &["passthrough"]))]))
                    .expect("plan");
                check_source(source, &carried).expect("carried in a passthrough");
            }
            // Each row of a batch is split the same way, and the first fault
            // in source order names its field.
            let mut repeated = object(row(34));
            let _ = take(&mut repeated, "id");
            repeated.push((
                "id".to_string(),
                Tree::Object(vec![
                    ("k".to_string(), Tree::Null),
                    ("k".to_string(), Tree::Null),
                ]),
            ));
            let batch = Tree::Array(vec![row(34), Tree::Object(repeated)]);
            let error = check_source(batch, &plan).expect_err("a repeated key in a batch row");
            expect(&error, "Source", Some("id"), RepeatedKey);
            // A repeated key inside a passthrough subtree is a repeated key
            // too, not an unframeable source.
            let mut repeated = object(row(34));
            let _ = take(&mut repeated, "id");
            repeated.push((
                "id".to_string(),
                Tree::Passthrough(Box::new(Tree::Object(vec![
                    ("k".to_string(), Tree::Null),
                    ("k".to_string(), Tree::Null),
                ]))),
            ));
            let error = check_source(Tree::Object(repeated), &plan)
                .expect_err("a repeated key in a passthrough");
            expect(&error, "Source", Some("id"), RepeatedKey);
            // Distinct keys in a passthrough subtree are not refused.
            let mut distinct = object(row(34));
            let _ = take(&mut distinct, "id");
            distinct.push((
                "id".to_string(),
                Tree::Passthrough(Box::new(Tree::Object(vec![
                    ("j".to_string(), Tree::Null),
                    ("k".to_string(), Tree::Null),
                ]))),
            ));
            check_source(Tree::Object(distinct), &plan).expect("distinct keys in a passthrough");
        }

        /// An error from the split that names a field gets its reason from
        /// its cause. An error that names no field is also an error in the
        /// caller's input, with the reason `unframeable` and the row. There
        /// are two causes. The source left a row unwritten. Or the source
        /// kept an error from the frame writer and returned it after the
        /// field ended.
        #[test]
        fn a_split_refusal_names_its_field_and_cause() {
            let refusal = |field: Option<&str>, error| {
                split_refusal(SplitRefusal {
                    row: None,
                    field: field.map(str::to_owned),
                    error,
                })
            };
            let in_row = |row, error| {
                split_refusal(SplitRefusal {
                    row: Some(row),
                    field: Some("age".to_owned()),
                    error,
                })
            };
            let fault = |error| refusal(Some("age"), error);
            expect(
                &fault(FrameWriteError::DuplicateKey),
                "Source",
                Some("age"),
                Reason::RepeatedKey,
            );
            expect(
                &fault(FrameWriteError::Invalid),
                "Source",
                Some("age"),
                Reason::FieldType,
            );
            for error in [FrameWriteError::TooDeep, FrameWriteError::Unwritten] {
                expect(&fault(error), "Source", Some("age"), Reason::Unframeable);
            }
            // An error in a row of a batch names the row, in the payload
            // and in the message.
            let error = in_row(3, FrameWriteError::DuplicateKey);
            expect(&error, "Source", Some("age"), Reason::RepeatedKey);
            assert_eq!(error.row(), Some(3), "the row: {error}");
            assert_eq!(error.payload()["row"], 3, "the payload's row: {error}");
            assert!(
                error.to_string().ends_with(r#" (row 3, field "age")"#),
                "the message names the row: {error}"
            );
            // An error for a row that the source left unwritten names no
            // field. The error is still about the caller's input. The error
            // is not a bug in this module.
            let unwritten = split_refusal(SplitRefusal {
                row: Some(1),
                field: None,
                error: FrameWriteError::Unwritten,
            });
            expect(&unwritten, "Source", None, Reason::Unframeable);
            assert_eq!(unwritten.row(), Some(1), "the row left unwritten");
            assert!(
                matches!(unwritten.into_crate(), crate::Error::Input(_)),
                "an input refusal"
            );
            for error in [
                FrameWriteError::Invalid,
                FrameWriteError::DuplicateKey,
                FrameWriteError::TooDeep,
            ] {
                expect(&refusal(None, error), "Source", None, Reason::Unframeable);
            }
        }

        /// When a source returns an error of its own, the caller gets
        /// [`Error::SourceFailed`]. The error names the field and the row
        /// that the engine was reading. The source's error is the cause.
        /// The message leaves the cause out.
        #[test]
        fn a_source_that_fails_names_its_field_and_row_and_keeps_its_cause() {
            use vitaminc_aead::plaintext::SourceError;
            const SECRET: &str = "the getter saw marker-value";
            /// A batch of two records. The source returns an error inside
            /// `email` in the second record.
            struct Fails;
            impl Encrypt for &Fails {
                fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
                    let mut seq = sink.seq(Some(2))?;
                    row(34).visit(seq.element()?)?;
                    let mut map = seq.element()?.map(Some(4))?;
                    Tree::UInt32(35).visit(map.entry("age")?)?;
                    let _ = map.entry("email")?;
                    Err(<S::Error as vitaminc_aead::plaintext::Error>::source(
                        SourceError::msg(SECRET),
                    ))
                }
            }
            let error = check_source(&Fails, &the_plan()).expect_err("the source failed");
            assert!(
                matches!(&error, Error::SourceFailed { .. }),
                "a failure of the source's own: {error:?}"
            );
            assert_eq!(error.field(), Some("email"), "the field being read");
            assert_eq!(error.row(), Some(1), "the row being read");
            assert_eq!(error.reason(), Some(Reason::SourceFailed), "the reason");
            assert_eq!(error.found(), None, "nothing was found");
            let message = error.to_string();
            assert_eq!(
                message,
                r#"a value in the record to encrypt returned an error while it was read (row 1, field "email")"#,
                "the message"
            );
            let cause = std::error::Error::source(&error).expect("a cause");
            assert_eq!(
                cause.to_string(),
                SECRET,
                "the source's own error is the cause"
            );
            let fields = error.payload();
            assert_eq!(
                serde_json::Value::Object(fields.clone()),
                serde_json::json!({ "field": "email", "row": 1, "reason": "source_failed" }),
                "the payload"
            );
            let shown = format!("{message} {fields:?}");
            assert!(!shown.contains("marker-value"), "no cause text: {shown}");
            // The plain form and the pretty form of `Debug` both print the
            // field and the row. Neither form prints the text of the cause.
            // So a log line or a panic message does not leak that text.
            for debug in [format!("{error:?}"), format!("{error:#?}")] {
                assert!(
                    !debug.contains("marker-value"),
                    "no cause text in Debug: {debug}"
                );
                for part in ["SourceFailed", "\"email\"", "SourceError(..)"] {
                    assert!(debug.contains(part), "{part} in Debug: {debug}");
                }
            }
            assert_eq!(
                format!("{error:?}"),
                r#"SourceFailed { field: Some("email"), row: Some(1), cause: SourceError(..) }"#,
                "Debug"
            );
            assert!(
                matches!(error.into_crate(), crate::Error::Input(_)),
                "an input error"
            );
        }

        /// The message of an [`Error::SourceFailed`] says "a value in the
        /// record to encrypt" only when the error names a field. The help
        /// text says why the message leaves the cause out. Neither text
        /// includes the text of the cause.
        #[test]
        fn a_source_failure_says_where_it_happened() {
            use miette::Diagnostic;
            use vitaminc_aead::plaintext::SourceError;
            let failed = |row, field: Option<&str>| Error::SourceFailed {
                field: field.map(str::to_owned),
                row,
                cause: SourceError::msg("the getter saw marker-value"),
            };
            for (row, field, message) in [
                (
                    Some(1),
                    Some("email"),
                    r#"a value in the record to encrypt returned an error while it was read (row 1, field "email")"#,
                ),
                (
                    None,
                    Some("email"),
                    r#"a value in the record to encrypt returned an error while it was read (field "email")"#,
                ),
                (
                    Some(1),
                    None,
                    "the record to encrypt returned an error while it was read (row 1)",
                ),
                (
                    None,
                    None,
                    "the record to encrypt returned an error while it was read",
                ),
            ] {
                let error = failed(row, field);
                assert_eq!(error.to_string(), message, "{row:?} {field:?}");
                let help = error.help().expect("help").to_string();
                assert_eq!(
                    help,
                    "The error that the value returned is the cause of this error. The message leaves the cause out, because the text of the cause can include the value.",
                    "the help"
                );
                assert!(!help.contains("marker-value"), "no cause text: {help}");
            }
            assert_eq!(
                Reason::SourceFailed.to_string(),
                "a value returned an error while it was read",
                "the reason"
            );
        }

        /// The phrase that a message uses for each kind of value. The
        /// phrase for an encrypted value does not use the name `sealed`
        /// that the payload has.
        #[test]
        fn a_found_is_written_as_a_phrase() {
            for (found, phrase) in [
                (Found::Null, "null"),
                (Found::Undefined, "undefined"),
                (Found::Passthrough, "a passthrough value"),
                (Found::Sealed, "an encrypted value"),
                (Found::Kind(ValueKind::Array), "an array"),
                (Found::Kind(ValueKind::UInt32), "a uint32"),
                (
                    Found::Unknown,
                    "a value of a type this build does not define",
                ),
            ] {
                assert_eq!(found.to_string(), phrase, "{found:?}");
            }
        }

        /// The source shapes the shared runtime corpus cannot build: its
        /// host projection has no passthrough, no repeated key and no
        /// non-object row. A missing field, an unknown field and a value
        /// of another type are `required-missing`, `unknown-field` and
        /// `required-wrong-width` there.
        #[test]
        fn a_source_that_does_not_fit() {
            use Reason::*;
            let plan = the_plan();
            let without = |name: &str| {
                let mut entries = object(row(34));
                let _ = take(&mut entries, name);
                entries
            };
            let mut repeated = object(row(34));
            repeated.push(("age".to_string(), Tree::UInt32(2)));
            let mut forged = without("email");
            forged.push(("email".to_string(), Tree::Passthrough(Box::new(s("a@x")))));
            let mut deep_id = without("id");
            deep_id.push(("id".to_string(), nested(MAX_DEPTH + 1)));
            let mut repeated_id = without("id");
            repeated_id.push((
                "id".to_string(),
                Tree::Object(vec![
                    ("k".to_string(), Tree::Null),
                    ("k".to_string(), Tree::Null),
                ]),
            ));
            let cases: Vec<(&str, Tree, Option<&str>, Reason)> = vec![
                (
                    "a passthrough deeper than a frame carries",
                    Tree::Object(deep_id),
                    Some("id"),
                    Unframeable,
                ),
                (
                    "a passthrough with a repeated key",
                    Tree::Object(repeated_id),
                    Some("id"),
                    RepeatedKey,
                ),
                (
                    "a field given twice",
                    Tree::Object(repeated),
                    Some("age"),
                    FieldRepeated,
                ),
                (
                    "a passthrough under a sealed field",
                    Tree::Object(forged),
                    Some("email"),
                    Passthrough,
                ),
            ];
            for (what, source, field, reason) in cases {
                let error = check_source(source, &plan).expect_err(what);
                expect(&error, "Source", field, reason);
                assert_eq!(error.row(), None, "{what}: no row");
                assert_eq!(error.found(), None, "{what}: nothing found");
            }
            let error = check_source(s("x"), &plan).expect_err("not an object");
            expect_shape(&error, "Source", None, None, Found::Kind(ValueKind::String));
            let error = check_source(Tree::Array(vec![s("x")]), &plan)
                .expect_err("a batch row that is not an object");
            expect_shape(
                &error,
                "Source",
                None,
                Some(0),
                Found::Kind(ValueKind::String),
            );
        }

        /// A stored field given twice is refused as repeated by the engine's
        /// own guard, and a record that is one leaf rather than a map or a
        /// batch is not an object. The other misfit shapes (a missing field,
        /// a field that is not an output map, no ciphertext node, a
        /// passthrough under `c`, no passthrough node, a batch row that is
        /// not a map) are shared read cases. A repeated key cannot reach the
        /// engine through the transport, where both decoders refuse it
        /// first, and the shared read profile stores every record as a
        /// batch, so these two are native-only (see the raw-frame contract).
        #[tokio::test]
        async fn a_stored_record_that_does_not_fit() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let plan = the_plan();
            let mut fields = map(seal(&keyset, row(34), &plan).await);
            let email = node(&mut fields, "email");
            fields.push(("email".to_string(), forged(Tree::UInt32(1))));
            fields.push(("email".to_string(), email));
            let error = check_record(CipherText::Map(fields), &plan, None)
                .expect_err("a field given twice");
            expect(&error, "Record", Some("email"), Reason::FieldRepeated);

            let mut fields = map(seal(&keyset, row(34), &plan).await);
            let mut age = map(node(&mut fields, "age"));
            let error = check_record(node(&mut age, "c"), &plan, None)
                .expect_err("a record that is a leaf");
            expect_shape(&error, "Record", None, None, Found::Sealed);
            assert_eq!(
                error.to_string(),
                "the record to decrypt is an encrypted value, not an object of stored fields",
                "the message"
            );
            for (what, stored, found) in [
                ("a passthrough", forged(Tree::UInt32(1)), Found::Passthrough),
                (
                    "a list",
                    CipherText::Sequence(vec![]),
                    Found::Kind(ValueKind::Array),
                ),
            ] {
                let batch = CipherText::Sequence(vec![seal(&keyset, row(34), &plan).await, stored]);
                let error = check_record(batch, &plan, None).expect_err(what);
                expect_shape(&error, "Record", None, Some(1), found);
                assert_eq!(
                    error.to_string(),
                    format!(
                        "row 1 of the records to decrypt is {found}, not an object of stored fields"
                    ),
                    "{what}: the message"
                );
            }
            let error =
                check_record(forged(Tree::Null), &plan, None).expect_err("a passthrough record");
            expect_shape(&error, "Record", None, None, Found::Passthrough);
            let leaf = |tree: StackCipherText| match tree {
                CipherText::Single(leaf) => leaf,
                _ => panic!("a leaf"),
            };
            let mut fields = map(seal(&keyset, row(35), &plan).await);
            let one = leaf(node(&mut map(node(&mut fields, "age")), "c"));
            let mut fields = map(seal(&keyset, row(36), &plan).await);
            let two = leaf(node(&mut map(node(&mut fields, "age")), "c"));
            for marker in [CipherText::EmptySequence(one), CipherText::EmptyMap(two)] {
                let error = check_record(marker, &plan, None).expect_err("a sealed marker");
                expect_shape(&error, "Record", None, None, Found::Sealed);
            }
        }

        /// A binding switches on `as_str`, so no two reasons share a name.
        #[test]
        fn every_reason_has_a_distinct_snake_case_name() {
            let names: std::collections::BTreeSet<&str> =
                Reason::ALL.iter().map(|reason| reason.as_str()).collect();
            assert_eq!(names.len(), Reason::ALL.len(), "names are distinct");
            for reason in Reason::ALL {
                let name = reason.as_str();
                assert!(
                    name.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                    "{name}"
                );
                assert!(!reason.to_string().is_empty(), "{name}");
            }
        }

        /// Each plan refusal maps to the field it names and
        /// the reason a binding reports: the lowering checks most of these
        /// first, so not every one is reachable through [`plan`].
        #[test]
        fn every_plan_refusal_maps_to_its_field_and_reason() {
            use crate::PlanError as P;
            use Reason::*;
            let field = || "age".to_string();
            let some = |name: &str| Some(name.to_string());
            let cases: Vec<(crate::Error, Option<String>, Reason)> = vec![
                (crate::Error::Aead, None, Refused),
                (
                    P::ContextLabel(crate::LabelError::Empty).into(),
                    None,
                    ContextNotLabel,
                ),
                (
                    P::FieldLabel {
                        field: field(),
                        source: crate::LabelError::Empty,
                    }
                    .into(),
                    some("age"),
                    ContextNotLabel,
                ),
                (
                    P::DuplicateField { field: field() }.into(),
                    some("age"),
                    DuplicateField,
                ),
                (
                    P::SharedIdentity {
                        identity: "age".into(),
                        first: "age".into(),
                        second: "years".into(),
                    }
                    .into(),
                    some("years"),
                    SharedIdentity,
                ),
                (
                    P::DuplicateIndex {
                        at: field(),
                        index: "eq",
                    }
                    .into(),
                    some("age"),
                    DuplicateOutput,
                ),
                (P::EmptyIndexes.into(), None, NoOutputs),
                (
                    P::NotInPlan { field: field() }.into(),
                    some("age"),
                    UnknownField,
                ),
                (
                    P::NotInValue { field: field() }.into(),
                    some("age"),
                    FieldMissing,
                ),
                (
                    P::FieldType {
                        field: field(),
                        expected: "int64",
                    }
                    .into(),
                    some("age"),
                    FieldType,
                ),
                (
                    P::NoSuchField { field: field() }.into(),
                    some("age"),
                    NoSuchField,
                ),
                (
                    P::TwoContextSources {
                        first: "the plan",
                        second: "the call",
                    }
                    .into(),
                    None,
                    Refused,
                ),
                (P::BindInQuery.into(), None, BindInQuery),
                (
                    P::IndexOverlap {
                        at: field(),
                        first: "ore",
                        second: "ope",
                        operator: crate::op::Op::Lt,
                    }
                    .into(),
                    some("age"),
                    OverlappingOutputs,
                ),
            ];
            for (error, field, reason) in cases {
                let shown = format!("{error:?}");
                assert_eq!(refusal(error), (field, reason), "{shown}");
            }
        }

        /// The start of the message of an [`Error::Source`] names the input
        /// that the reason is about:
        ///
        /// - The query input, when only the input of a query can cause the
        ///   reason.
        /// - The record to encrypt, when only a record can cause the reason.
        /// - Both, when a query and a record can both cause the reason and
        ///   the error names no row. Those reasons are a value of another
        ///   type and an `undefined` value. With a row, the message names
        ///   the record, because only a record has rows.
        #[test]
        fn a_query_refusal_names_the_query_input() {
            use Reason::*;
            for reason in [
                UnknownOperator,
                OperatorNotAnswered,
                NotARange,
                ExactOperator,
                NotAQueryTerm,
                NotStats,
                NullQuery,
                JsonInput,
                JsonSyntax,
                JsonDuplicateKey,
                JsonIntegerRange,
                JsonPathPosition,
                JsonPathWildcard,
                JsonPathNoWildcard,
                JsonNoPredicates,
                JsonWildcardBoundZero,
                JsonUnknownPredicateOp,
                JsonVarsNotObject,
            ] {
                let error = Error::bad_source(reason).in_field("age");
                assert_eq!(
                    error.to_string(),
                    format!(r#"the query input does not match the field: {reason} (field "age")"#),
                    "{reason:?}"
                );
            }
            for reason in [
                FieldMissing,
                FieldRepeated,
                UnknownField,
                RepeatedKey,
                Passthrough,
                Unframeable,
            ] {
                let error = Error::bad_source(reason).in_field("age");
                assert_eq!(
                    error.to_string(),
                    format!(
                        r#"the record to encrypt does not match the plan: {reason} (field "age")"#
                    ),
                    "{reason:?}"
                );
            }
            for reason in [FieldType, Undefined] {
                let error = Error::bad_source(reason).in_field("age");
                assert_eq!(
                    error.to_string(),
                    format!(
                        r#"the record to encrypt or the query input does not match the plan: {reason} (field "age")"#
                    ),
                    "{reason:?}"
                );
                let in_a_row = Error::Source {
                    field: Some("age".to_owned()),
                    row: Some(2),
                    reason,
                    found: None,
                };
                assert_eq!(
                    in_a_row.to_string(),
                    format!(
                        r#"the record to encrypt does not match the plan: {reason} (row 2, field "age")"#
                    ),
                    "{reason:?} in a row"
                );
            }
            // A reason that only a record can cause names the record with or
            // without a row.
            let unwritten = Error::Source {
                field: None,
                row: Some(1),
                reason: Unframeable,
                found: None,
            };
            assert_eq!(
                unwritten.to_string(),
                format!("the record to encrypt does not match the plan: {Unframeable} (row 1)"),
                "a row that the source never wrote"
            );
            assert_eq!(
                Error::bad_record(NoCiphertextNode)
                    .in_field("email")
                    .to_string(),
                r#"the record to decrypt does not match the plan: no "c" node (field "email")"#,
                "a stored record"
            );
            assert_eq!(
                Error::bad_plan(NoFields).to_string(),
                "record plan is malformed: the plan has no fields",
                "a plan"
            );
        }

        /// `in_field` names the field only where none is named yet.
        #[test]
        fn in_field_fills_only_an_unnamed_field() {
            let named = Error::bad_source(Reason::FieldType).in_field("age");
            assert_eq!(named.field(), Some("age"));
            assert_eq!(named.in_field("email").field(), Some("age"));
            assert!(Error::Internal.in_field("age").field().is_none());
        }
    }

    /// The steps that put one field alone through the row executor. The
    /// plan is narrowed to the field. The value is a one-field row. The one
    /// node, or the one value, is taken back out. A result of any other
    /// shape is the engine answering with another shape than it was asked.
    mod given_one_field_alone {
        use super::*;

        fn sealed() -> StackCipherText {
            CipherText::Passthrough(PassthroughFrame(vec![1]))
        }

        #[test]
        fn the_narrowed_plan_keeps_the_plans_context_and_one_field() {
            let plan = the_plan()
                .with_bindings(vec![ContextPiece::Text("row".into())])
                .unwrap();
            let narrowed = plan.narrowed("age").unwrap();
            let names: Vec<&str> = narrowed.fields().iter().map(FieldPlan::name).collect();
            assert_eq!(names, ["age"]);
            assert_eq!(narrowed.label(), plan.label());
            assert_eq!(narrowed.extension(), plan.extension());
            assert_eq!(narrowed.bindings(), plan.bindings());
        }

        #[test]
        fn a_records_one_node_is_the_fields_node() {
            let record = CipherText::Map(vec![("age".to_owned(), sealed())]);
            assert!(matches!(
                field_node(record, "age"),
                Ok(Some(CipherText::Passthrough(_)))
            ));
            assert!(matches!(
                field_node(CipherText::Map(vec![]), "age"),
                Ok(None)
            ));
        }

        #[test]
        fn a_record_of_another_shape_is_a_response_shape_error() {
            let shapes = [
                CipherText::Map(vec![("email".to_owned(), sealed())]),
                CipherText::Map(vec![
                    ("age".to_owned(), sealed()),
                    ("age".to_owned(), sealed()),
                ]),
                CipherText::Map(vec![
                    ("email".to_owned(), sealed()),
                    ("age".to_owned(), sealed()),
                ]),
                CipherText::Sequence(vec![]),
                sealed(),
            ];
            for record in shapes {
                assert!(matches!(
                    field_node(record, "age"),
                    Err(crate::Error::ResponseShape)
                ));
            }
        }

        #[test]
        fn an_opened_record_of_one_field_is_its_value() {
            let opened = field_value(Rows::One(vec![("age".to_owned(), OwnedFrame::null())]));
            assert!(opened.unwrap().frame().is_null());
            for rows in [
                Rows::One(vec![]),
                Rows::One(vec![
                    ("age".to_owned(), OwnedFrame::null()),
                    ("email".to_owned(), OwnedFrame::null()),
                ]),
                Rows::Batch(vec![vec![("age".to_owned(), OwnedFrame::null())]]),
            ] {
                assert!(matches!(
                    field_value(rows),
                    Err(crate::Error::ResponseShape)
                ));
            }
        }

        /// A batch of records, each of one field, is a batch of nodes and of
        /// values. A result of one record where a batch was asked for, or
        /// the other way round, is a response shape error.
        #[test]
        fn a_batch_reads_one_node_and_one_value_for_each_record() {
            let records = CipherText::Sequence(vec![
                CipherText::Map(vec![("age".to_owned(), sealed())]),
                CipherText::Map(vec![]),
            ]);
            let nodes = field_nodes(records, "age").unwrap();
            assert_eq!(
                nodes.iter().map(Option::is_some).collect::<Vec<_>>(),
                [true, false]
            );
            assert!(matches!(
                field_nodes(CipherText::Map(vec![]), "age"),
                Err(crate::Error::ResponseShape)
            ));
            let values = field_values(Rows::Batch(vec![
                vec![("age".to_owned(), OwnedFrame::null())],
                vec![("age".to_owned(), OwnedFrame::null())],
            ]))
            .unwrap();
            assert_eq!(values.len(), 2);
            for rows in [
                Rows::One(vec![("age".to_owned(), OwnedFrame::null())]),
                Rows::Batch(vec![vec![]]),
            ] {
                assert!(matches!(
                    field_values(rows),
                    Err(crate::Error::ResponseShape)
                ));
            }
        }

        /// Each value of a batch is moved into a row of its own. A value that
        /// does not fit the field is refused, naming the field.
        #[test]
        fn each_value_of_a_batch_is_a_row() {
            let plan = the_plan().narrowed("age").unwrap();
            let Ok(Rows::Batch(rows)) = field_rows(
                Rows::Batch(vec![
                    OwnedFrame::of(Tree::UInt32(1)).unwrap(),
                    OwnedFrame::of(Tree::UInt32(2)).unwrap(),
                ]),
                &plan,
            ) else {
                panic!("a batch of rows")
            };
            assert_eq!(rows.len(), 2);
            let Err(error) = field_rows(
                Rows::Batch(vec![OwnedFrame::of(s("thirty")).unwrap()]),
                &plan,
            ) else {
                panic!("a string is not a uint32")
            };
            assert_eq!(error.field(), Some("age"));
            assert_eq!(error.reason(), Some(Reason::FieldType));
            let Ok(Rows::Batch(stored)) = stored_field_rows(
                Rows::Batch(vec![
                    Some(CipherText::Map(vec![(
                        "c".to_owned(),
                        CipherText::Map(vec![]),
                    )])),
                    Some(CipherText::Map(vec![(
                        "c".to_owned(),
                        CipherText::Map(vec![]),
                    )])),
                ]),
                &plan,
            ) else {
                panic!("a batch of stored rows")
            };
            assert_eq!(stored.len(), 2);
        }

        /// A value whose source fails while it is read names the field.
        #[test]
        fn a_value_whose_source_fails_names_the_field() {
            use vitaminc_aead::plaintext::SourceError;
            struct Fails;
            impl Encrypt for &Fails {
                fn visit<S: Sink>(self, _: S) -> Result<S::Ok, S::Error> {
                    Err(<S::Error as vitaminc_aead::plaintext::Error>::source(
                        SourceError::msg("marker"),
                    ))
                }
            }
            let Err(error) = owned_field_frame(&Fails, "age") else {
                panic!("the source failed")
            };
            assert!(matches!(&error, Error::SourceFailed { .. }), "{error:?}");
            assert_eq!(error.field(), Some("age"));
            assert!(!error.to_string().contains("marker"));
        }

        /// No node is a row with no entry: a missing field, or a null of a
        /// `"null": "sql"` field.
        #[test]
        fn no_node_is_a_row_with_no_entry() {
            let plan = the_plan().narrowed("age").unwrap();
            let Err(error) = stored_field_rows(Rows::One(None), &plan) else {
                panic!("age stores no SQL null")
            };
            assert_eq!(error.reason(), Some(Reason::FieldMissing));
            assert_eq!(error.field(), Some("age"));
        }
    }
}
