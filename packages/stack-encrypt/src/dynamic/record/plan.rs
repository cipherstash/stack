//! The plan of a record, as data: what each field stores, and the parser
//! that reads a plan from a frame.
//!
//! The grammar of a plan and what each key decides are described in the
//! [`record`](super) module's documentation.

use std::fmt;

use serde::de::{Deserializer, MapAccess, Visitor};
use serde::Deserialize;

use super::planned::compose;
use super::{Absent, FieldShape};
use crate::context::{CallerContext, DeclaredContext};
use crate::dynamic::term::{match_option_reason, IndexWire, JsonWire, MatchWire};
use crate::dynamic::{not_admitted, Error, Found, NoTargets, Reason, TargetError, TargetResolver};
use crate::dynamic::{TargetOptions, ValueKind};
use crate::target::IndexSpec;
use crate::{ContextPiece, Label, NonEmpty};
use recipher_aead::frame::Frame;
use recipher_aead::IntoContext as _;

/// The map key a target field's EQL value rides under in a stored record:
/// wire format, like the output keys (see the
/// [module docs](crate::dynamic::record#the-stored-record-is-wire-format)).
pub const EQL_KEY: &str = "eql";

/// The map key of a field's label: a label node with the context that the
/// field is sealed under.
pub const LABEL_KEY: &str = "label";

/// What a plan field asks for.
///
/// The keys are wire format twice over: they are how a binding spells an
/// output, *and* the keys of the per-field output map in the stored result.
/// That is why this enum is exhaustive — see the [module docs](crate::dynamic#stability).
#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub enum Output {
    /// `"c"` — the field's [`StackCipherText`](crate::StackCipherText).
    Ciphertext,
    /// An index term, keyed `"eq"`, `"match"`, `"ore"` or `"ope"`: the
    /// index, with its options, that derives it.
    Term(IndexSpec),
    /// `"passthrough"` — the field carried as it is, **unsealed and
    /// unauthenticated**, so the record is whole. A field's only output
    /// when it has it.
    Passthrough,
    /// `"label"` — the field's own label, written beside its ciphertext as
    /// a label node. The label is the context that the field is sealed
    /// under. A field asks for it only with `"c"`.
    ///
    /// Decrypt compares a stored label with the plan's, and refuses a
    /// field whose label differs.
    Label,
}

impl Output {
    /// The output a bare key names, or `None` for a key that is not one. A
    /// `"match"` key names the match index under default options; a plan
    /// spells other options in the object form (see [`Plan::from_frame`]).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "c" => Some(Output::Ciphertext),
            "passthrough" => Some(Output::Passthrough),
            "label" => Some(Output::Label),
            _ => IndexSpec::parse(s).map(Output::Term),
        }
    }

    /// The map key this output rides under.
    pub fn key(&self) -> &'static str {
        match self {
            Output::Ciphertext => "c",
            Output::Term(kind) => kind.key(),
            Output::Passthrough => "passthrough",
            Output::Label => LABEL_KEY,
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
/// kind is defined for ([`admits`](crate::dynamic::admits), checked when the plan is built), seals
/// only values of that kind and opens only to one (checked per value), so
/// the engine verifies what a binding hands it rather than trusting the
/// binding's tagging. A field that only seals, or only carries its value
/// through, may leave the type out; see the
/// [module docs](crate::dynamic::record#what-a-fields-type-decides-and-what-it-does-not).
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
    /// [module docs](crate::dynamic::record#what-a-fields-context-must-be)). Build one from a
    /// value with [`crate::dynamic::context`](crate::dynamic::context()). How many segments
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
        // A label is the context of a ciphertext. With no ciphertext, it
        // has nothing to be the context of.
        if outputs.contains(&Output::Label) && !outputs.contains(&Output::Ciphertext) {
            return Err(refuse(Reason::LabelWithoutCiphertext));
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
    /// defined for ([`admits`](crate::dynamic::admits)), with the reason [`not_admitted`] gives:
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

    /// Whether the field comes back from [`decrypt`](crate::dynamic::record::decrypt): sealed and passthrough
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
    pub(in crate::dynamic) fn indexes(&self) -> Vec<IndexSpec> {
        self.outputs
            .iter()
            .filter_map(|output| match output {
                Output::Term(index) => Some(index.clone()),
                Output::Ciphertext | Output::Passthrough | Output::Label => None,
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
            label: self
                .outputs
                .contains(&Output::Label)
                .then(|| self.label.clone()),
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
pub(super) fn refusal(error: crate::Error) -> (Option<String>, Reason) {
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
/// so the whole composes. Both the parser ([`Plan::from_frame`]) and the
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
    /// [module docs](crate::dynamic::record#a-plan-whose-context-is-a-field-of-the-record).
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
    /// Unreachable for a plan from [`Plan::from_frame`], [`Plan::new`] or
    /// [`Plan::with_context_field`]: a parsed plan always composes.
    pub fn contexts(&self) -> Result<crate::Contexts, crate::Error> {
        let shapes = self.placed(compose::<()>(self, &Absent::new())?.shapes());
        Ok(crate::context::display::resolve(
            crate::context::display::under_declared(shapes, &self.declared_context()),
            crate::context::display::CallerShape::none(),
        ))
    }

    /// The shape of every field's context, in plan order: the `lowered`
    /// fields' shapes, and each target field under its label, then the
    /// context it is handed. The resolver runs an EQL type under its label
    /// and the plan's parts, as the lowering runs a field with outputs, so
    /// the two kinds of field show the same parts.
    fn placed(&self, lowered: crate::context::display::Shapes) -> crate::context::display::Shapes {
        let mut lowered = lowered.into_iter().peekable();
        let mut shapes = crate::context::display::Shapes::with_capacity(self.fields.len());
        for field in &self.fields {
            if field.is_target() {
                shapes.push(crate::context::display::leaf_under(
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
    /// use stack_encrypt::context::Scope;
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
    /// let plan = record::Plan::from_frame(declaration.as_protected_ref())?;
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
    /// then the context the caller hands a [`Planned`](crate::dynamic::Planned)
    /// record.
    pub(super) fn caller_shapes(&self) -> Result<crate::context::display::Shapes, crate::Error> {
        Ok(crate::context::display::under_declared_then_caller(
            self.placed(compose::<()>(self, &Absent::new())?.shapes()),
            &self.declared_context(),
        ))
    }

    /// The scopes every field's label is run under: the extension. A
    /// query runs under these alone.
    pub(super) fn scopes(&self) -> DeclaredContext {
        self.extension
            .iter()
            .cloned()
            .fold(DeclaredContext::default(), |context, part| {
                context.with(CallerContext::from_piece(part))
            })
    }

    /// The context every field's label is run under: the scopes, then the
    /// bindings.
    pub(in crate::dynamic) fn declared_context(&self) -> DeclaredContext {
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
}

impl Plan {
    /// Read a record plan from its frame, for a build without EQL types:
    /// [`from_frame_with`](Self::from_frame_with) under [`NoTargets`], so a field that names a `"target"` is
    /// refused ([`TargetError::NoTargets`]).
    ///
    /// # Errors
    ///
    /// As [`from_frame_with`](Self::from_frame_with).
    pub fn from_frame(frame: vitaminc_protected::ProtectedRef<'_, [u8]>) -> Result<Self, Error> {
        Self::from_frame_with(frame, &NoTargets)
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
    /// [module docs](crate::dynamic::record#a-plan-whose-context-is-a-field-of-the-record) give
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
    /// from. See the [module docs](crate::dynamic::record#a-field-that-names-an-eql-type). A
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
    /// [`MatchOptions::default`]: crate::index::MatchOptions::default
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
    /// Declared, it is checked against the field's outputs here ([`admits`](crate::dynamic::admits)) and
    /// decides nothing about the bytes (see the
    /// [module docs](crate::dynamic::record#what-a-fields-type-decides-and-what-it-does-not)).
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
    /// `<context>` is read by [`crate::dynamic::context`](crate::dynamic::context()) and must be
    /// the field's label, optionally extended; the
    /// [module docs](crate::dynamic::record#what-a-fields-context-must-be) give the shape.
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
    /// let plan = record::Plan::from_frame_with(frame.as_protected_ref(), &NoTargets)?;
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
    pub fn from_frame_with(
        frame: vitaminc_protected::ProtectedRef<'_, [u8]>,
        resolver: &(impl TargetResolver + ?Sized),
    ) -> Result<Self, Error> {
        let frame = frame.risky_ref();
        let wire: PlanWire =
            recipher_frame::serde::from_slice(frame).map_err(|e| plan_refusal(&e, frame))?;
        let mut fields: Vec<FieldPlan> = Vec::with_capacity(wire.fields.len());
        for (name, spec) in wire.fields {
            let spec = FieldSpec::try_from(spec)
                .map_err(|reason| Error::bad_plan(reason).in_field(&name))?;
            let context = crate::dynamic::context::non_empty(spec.context.0)
                .map_err(|e| e.in_field(&name))?;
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
                    fields: Vec::with_capacity(crate::dynamic::context::reserved(map.size_hint())),
                };
                while let Some(name) = map.next_key::<&'de str>()? {
                    if name == CONTEXT_FIELD {
                        plan.context_field = Some(map.next_value()?);
                    } else if name == BIND {
                        let parts: Vec<crate::dynamic::context::Context> = map.next_value()?;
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
    crate::error::found::object_keys(root)?
        .into_iter()
        .nth(position)
}

/// The keys a field's spec reads ([`FieldSpecWire`]).
const SPEC_KEYS: [&str; 5] = ["context", "outputs", "target", "type", "null"];

/// The plan-level key naming the field a plan takes its context from.
const CONTEXT_FIELD: &str = "context_field";
/// The plan-level key listing the caller's bindings: a list of parts, each
/// a context as [`context`](crate::dynamic::context()) reads one.
const BIND: &str = "bind";

/// One field's spec: a context, and exactly one of `"outputs"` and
/// `"target"` (checked in `TryFrom`, once the field's name is known, so the
/// refusal names it), and optionally a `"type"`. A key that is present must
/// hold its kind of value: a null is refused.
struct FieldSpec {
    context: crate::dynamic::context::Context,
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
    context: crate::dynamic::context::Context,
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
            (Some(outputs), None) => What::Outputs(
                outputs
                    .into_iter()
                    .map(Output::try_from)
                    .collect::<Result<_, _>>()?,
            ),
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
    options: Option<crate::dynamic::term::JsonWire>,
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
    Label,
    Eq,
    Match(Option<MatchWire>),
    Ore,
    Ope,
    #[serde(rename = "ore_block")]
    OreBlock,
    Json(Option<JsonWire>),
}

/// A match index's options are checked here, so a refusal names the
/// option ([`IndexSpec`]'s `TryFrom<IndexWire>`).
impl TryFrom<OutputWire> for Output {
    type Error = Reason;

    fn try_from(output: OutputWire) -> Result<Self, Reason> {
        let index = match output {
            OutputWire::Ciphertext => return Ok(Output::Ciphertext),
            OutputWire::Passthrough => return Ok(Output::Passthrough),
            OutputWire::Label => return Ok(Output::Label),
            OutputWire::Eq => IndexWire::Eq,
            OutputWire::Match(options) => IndexWire::Match(options),
            OutputWire::Ore => IndexWire::Ore,
            OutputWire::Ope => IndexWire::Ope,
            OutputWire::OreBlock => IndexWire::OreBlock,
            OutputWire::Json(options) => IndexWire::Json(options),
        };
        IndexSpec::try_from(index).map(Output::Term)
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
        // Inside a match index's options, the key after "match" names the
        // option whose value is mistyped or too wide.
        Some(Key(key)) if key == "outputs" => {
            match_option_reason(&path[2..]).unwrap_or(Reason::UnknownOutput)
        }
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
