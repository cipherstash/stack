//! SPIKE, not for merging. A record walked once, by a sink this crate
//! defines, and sealed in one pass.
//!
//! Encrypting a record is two steps:
//!
//! 1. `source.visit(RecordSink::new(plan))` walks the record once. The sink
//!    is built from the plan, so it sends each field to the sinks the plan
//!    names for it. When the walk ends, the sink settles each field's
//!    context. The result is an [`PendingRecord`].
//! 2. [`seal_record`] asks for every data key in one request, then seals
//!    every leaf and keys every term in one pass.
//!
//! Decrypting is [`open_record`]: one request for every data key, then one
//! pass that opens each field and writes it to the output.
//!
//! [`field_context`] is the one statement of a field's context. The walk and
//! the opening both call it.
use vitaminc_aead::frame::{FrameWriteError, FrameWriter, OwnedFrame};
use vitaminc_aead::plaintext::{EncryptRef, Error as _, FixedType, SourceError};
use vitaminc_aead::shape::Root;
use vitaminc_aead::{
    ContextPiece, EncryptError, EncryptSink, IntoAad, Node, Plaintext, Tee, Unspecified,
};
use vitaminc_normalize::{Term, Terms};
use vitaminc_protected::{AsProtectedRef as _, Buffer};

use super::plan::Context;
use super::*;
use crate::cipher::{open_leaves, seal_tree};
use crate::dynamic::label::{join, IntoLabel as _};
use crate::sem::equality_of_normalized;
use crate::sem::EqualityTerm;
use crate::target::declaration::{
    ciphertext, clear, equality, open_frame, run, Answers, Declaration, Fields, Here, Left, Open,
    Right,
};
use crate::target::DeclaredContext;
use crate::target::{retrieve_requests, AeadContext, CallerContext, CipherRef, Pending, Request};
use crate::{CipherText, Descriptor, KeysetCipher, Label, NonEmpty, StackCipherText};

/// The one error type of the walk: every sink teed in it reports this.
type WalkError = EncryptError<Unspecified>;

/// Why a value is not a record of the plan. It names no value.
#[derive(Debug, thiserror::Error)]
enum NotThisRecord {
    #[error("the value is not a map of fields")]
    NotAMap,
    #[error("a field is not in the plan")]
    UnknownField,
    #[error("a field is given twice")]
    RepeatedField,
    #[error("a field of the plan is missing")]
    MissingField,
    #[error("the context field is missing, or is not a label")]
    NoContext,
    #[error("a field's context is not valid")]
    Context,
    #[error("the spike keys equality terms only")]
    NotInTheSpike,
}

fn refused(why: NotThisRecord) -> WalkError {
    WalkError::source(SourceError::new(why))
}

/// The context `field` is sealed under and its terms are keyed under: the
/// record's context, then the field's identity, under the plan's scopes
/// and bindings. `base` is the record's context: the plan's own label, or
/// the value of the plan's context field.
fn field_context(
    plan: &Plan,
    field: &FieldPlan,
    base: &Label,
) -> Result<ContextPiece<'static>, NotThisRecord> {
    let label = join(base, field.identity()).map_err(|_| NotThisRecord::Context)?;
    let piece = AeadContext::from(plan.declared_context().under(NonEmpty::from(label))).piece();
    Descriptor::from_piece(&piece)
        .check()
        .map_err(|_| NotThisRecord::Context)?;
    Ok(piece)
}

/// Whether the plan stores `field` in the clear and nothing else.
fn in_the_clear(field: &FieldPlan) -> bool {
    field.outputs() == [Output::Passthrough]
}

// =============================================================================
// The walk
// =============================================================================

/// The sink that walks a record. It is built from the plan.
pub(crate) struct RecordSink<'p> {
    plan: &'p Plan,
}

impl<'p> RecordSink<'p> {
    pub(crate) fn new(plan: &'p Plan) -> Self {
        Self { plan }
    }
}

impl<'p> Sink for RecordSink<'p> {
    type Ok = PendingRecord;
    type Error = WalkError;
    type Seq = NotASequence;
    type Map = RecordFields<'p>;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<PendingRecord, WalkError> {
        Err(refused(NotThisRecord::NotAMap))
    }

    fn typed_null(self, _: FixedType) -> Result<PendingRecord, WalkError> {
        Err(refused(NotThisRecord::NotAMap))
    }

    fn seq(self, _: Option<usize>) -> Result<NotASequence, WalkError> {
        Err(refused(NotThisRecord::NotAMap))
    }

    fn map(self, _: Option<usize>) -> Result<RecordFields<'p>, WalkError> {
        Ok(RecordFields {
            plan: self.plan,
            fields: Vec::new(),
        })
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<PendingRecord, WalkError> {
        Err(refused(NotThisRecord::NotAMap))
    }
}

/// A record is a map, so its sink has no sequence. Never built. The `Sink`
/// trait asks every sink to name a sequence type.
pub(crate) enum NotASequence {}

impl SeqSink for NotASequence {
    type Ok = PendingRecord;
    type Error = WalkError;
    type Element<'s> = Option<EncryptSink<Root, Unspecified>>;

    fn element(&mut self) -> Result<Self::Element<'_>, WalkError> {
        match *self {}
    }

    fn end(self) -> Result<PendingRecord, WalkError> {
        match self {}
    }
}

/// One field while the record is walked: a place for each of the three
/// things the plan can ask of a field.
struct WalkedField {
    name: String,
    /// The value staged for encryption, for a field the plan seals.
    sealed: Option<Node<Plaintext>>,
    /// The value normalized, for a field the plan indexes.
    terms: Vec<Term>,
    /// The value as a frame, for a field the plan stores in the clear.
    clear: Buffer,
}

/// The fields of the record being walked.
pub(crate) struct RecordFields<'p> {
    plan: &'p Plan,
    fields: Vec<WalkedField>,
}

/// The sink of one field: the sink that seals it, the sink that indexes it
/// and the sink that keeps it in the clear, each present if the plan says
/// so. Each writes into its place in the field's [`WalkedField`].
type FieldSink<'s> = Tee<
    Option<EncryptSink<&'s mut Option<Node<Plaintext>>, Unspecified>>,
    Tee<Option<Terms<'s, WalkError>>, Option<FrameWriter<'s, WalkError>>>,
>;

impl MapSink for RecordFields<'_> {
    type Ok = PendingRecord;
    type Error = WalkError;
    type Entry<'s>
        = FieldSink<'s>
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<FieldSink<'_>, WalkError> {
        let declared = self
            .plan
            .fields()
            .iter()
            .find(|field| field.name() == key)
            .ok_or_else(|| refused(NotThisRecord::UnknownField))?;
        if self.fields.iter().any(|field| field.name == key) {
            return Err(refused(NotThisRecord::RepeatedField));
        }
        let indexes = declared.indexes();
        if indexes.iter().any(|index| *index != IndexSpec::Equality) {
            return Err(refused(NotThisRecord::NotInTheSpike));
        }
        self.fields.push(WalkedField {
            name: key.to_owned(),
            sealed: None,
            terms: Vec::new(),
            clear: Buffer::new(),
        });
        let Some(WalkedField {
            sealed,
            terms,
            clear,
            ..
        }) = self.fields.last_mut()
        else {
            return Err(refused(NotThisRecord::MissingField));
        };
        Ok(Tee(
            declared.has_ciphertext().then(|| EncryptSink::into(sealed)),
            Tee(
                (!indexes.is_empty()).then(|| Terms::new(terms)),
                in_the_clear(declared).then(|| FrameWriter::reporting(clear, 0)),
            ),
        ))
    }

    /// Every field has been walked, so every value a context needs is
    /// here: this is where each field's context is settled.
    fn end(self) -> Result<PendingRecord, WalkError> {
        let Self { plan, fields } = self;
        if plan
            .fields()
            .iter()
            .any(|declared| !fields.iter().any(|field| field.name == declared.name()))
        {
            return Err(refused(NotThisRecord::MissingField));
        }
        let mut walked = Vec::with_capacity(fields.len());
        for field in fields {
            let has_clear = !field.clear.as_protected_ref().risky_ref().is_empty();
            let clear = match has_clear {
                true => Some(
                    OwnedFrame::from_buffer(field.clear)
                        .map_err(|_| refused(NotThisRecord::NotAMap))?,
                ),
                false => None,
            };
            walked.push((field.name, field.sealed, field.terms, clear));
        }
        let base = match plan.context_source() {
            Context::Label(label) => label.clone(),
            Context::Field(of) => walked
                .iter()
                .find(|(name, ..)| name == of)
                .and_then(|(.., clear)| clear.as_ref())
                .and_then(|frame| frame.into_label().ok())
                .ok_or_else(|| refused(NotThisRecord::NoContext))?,
        };
        let mut record = Vec::with_capacity(walked.len());
        for (name, sealed, terms, clear) in walked {
            let declared = plan
                .fields()
                .iter()
                .find(|field| field.name() == name)
                .ok_or_else(|| refused(NotThisRecord::UnknownField))?;
            let context = match in_the_clear(declared) {
                true => None,
                false => Some(field_context(plan, declared, &base).map_err(refused)?),
            };
            record.push(PendingField {
                name,
                context,
                sealed,
                terms,
                clear,
            });
        }
        Ok(PendingRecord { fields: record })
    }
}

// =============================================================================
// The record between the walk and the seal
// =============================================================================

/// A record staged for encryption: walked, with nothing sealed and no term
/// keyed. Every field has its context.
pub(crate) struct PendingRecord {
    fields: Vec<PendingField>,
}

struct PendingField {
    name: String,
    /// What the field is sealed under and its terms are keyed under.
    /// `None` for a field stored in the clear.
    context: Option<ContextPiece<'static>>,
    sealed: Option<Node<Plaintext>>,
    terms: Vec<Term>,
    clear: Option<OwnedFrame>,
}

// =============================================================================
// The seal
// =============================================================================

/// Walk `source` as a record of `plan`, then seal it.
pub(crate) fn encrypt_record<'a, K>(
    cipher: &'a KeysetCipher<'_, K>,
    plan: &Plan,
    source: impl Encrypt,
) -> Pending<'a, StackCipherText, K> {
    match source.visit(RecordSink::new(plan)) {
        Ok(record) => seal_record(cipher, record),
        Err(_) => Pending::failed(cipher, crate::Error::Aead),
    }
}

/// Seal a walked record. One request asks for a data key for each leaf,
/// each under the descriptor of its field's context. Then one pass seals
/// every leaf, keys every term, and puts each field's outputs in a map of
/// their own, which is the shape a record is stored in.
pub(crate) fn seal_record<'a, K>(
    cipher: &'a KeysetCipher<'_, K>,
    record: PendingRecord,
) -> Pending<'a, StackCipherText, K> {
    let mut requests = Vec::new();
    for field in &record.fields {
        if let (Some(tree), Some(context)) = (&field.sealed, &field.context) {
            let descriptor = Descriptor::from_piece(context);
            requests.extend(
                std::iter::repeat_with(|| Request::generate_under(descriptor.clone()))
                    .take(tree.leaf_count()),
            );
        }
    }
    let known = cipher.loaded_state().cloned();
    if known.is_none() {
        requests.push(Request::selected_keyset());
    }
    Pending::request(cipher, requests, move |responses| {
        let keyset = match known {
            Some(keyset) => keyset,
            None => responses.next_keyset()?,
        };
        let mut sealing_keys = responses.drain_generated();
        let mut fields = Vec::with_capacity(record.fields.len());
        for field in record.fields {
            let aad = field.context.map(|context| context.into_aad().into_owned());
            let mut outputs = Vec::new();
            if let (Some(tree), Some(aad)) = (field.sealed, &aad) {
                let sealed = seal_tree(tree, aad, keyset.id, &mut sealing_keys)?;
                outputs.push(("c".to_owned(), sealed));
            }
            for term in field.terms {
                let aad = aad.clone().ok_or(crate::Error::Aead)?;
                let eq = equality_of_normalized(&keyset.prf, term.normalized, aad)?;
                outputs.push(("eq".to_owned(), bytes_node(eq.as_bytes().to_vec())?));
            }
            if let Some(clear) = field.clear {
                outputs.push(("passthrough".to_owned(), passthrough_frame(clear.frame())));
            }
            fields.push((field.name, CipherText::Map(outputs)));
        }
        Ok(CipherText::Map(fields))
    })
}

// =============================================================================
// The open
// =============================================================================

/// One field of a stored record, ready to open.
enum StoredField {
    Sealed {
        name: String,
        tree: StackCipherText,
        context: ContextPiece<'static>,
    },
    Clear {
        name: String,
        value: OwnedFrame,
    },
}

/// Take one named output out of a stored field's outputs.
fn take(outputs: &mut Vec<(String, StackCipherText)>, key: &str) -> Option<StackCipherText> {
    let at = outputs.iter().position(|(name, _)| name == key)?;
    Some(outputs.swap_remove(at).1)
}

/// The fields of a stored record that open, each with its context, in the
/// order of the plan.
fn stored_fields(plan: &Plan, record: StackCipherText) -> Result<Vec<StoredField>, crate::Error> {
    let CipherText::Map(mut stored) = record else {
        return Err(crate::Error::Aead);
    };
    let mut clear = Vec::new();
    let mut sealed = Vec::new();
    for declared in plan.fields() {
        let at = stored
            .iter()
            .position(|(name, _)| name == declared.name())
            .ok_or(crate::Error::Aead)?;
        let (name, CipherText::Map(mut outputs)) = stored.swap_remove(at) else {
            return Err(crate::Error::Aead);
        };
        if in_the_clear(declared) {
            let Some(CipherText::Passthrough(payload)) = take(&mut outputs, "passthrough") else {
                return Err(crate::Error::Aead);
            };
            let value = passthrough_value(&payload).ok_or(crate::Error::Aead)?;
            clear.push((name, value));
        } else if declared.has_ciphertext() {
            let tree = take(&mut outputs, "c").ok_or(crate::Error::Aead)?;
            sealed.push((declared, name, tree));
        }
    }
    let base = match plan.context_source() {
        Context::Label(label) => label.clone(),
        Context::Field(of) => clear
            .iter()
            .find(|(name, _)| name == of)
            .and_then(|(_, value)| value.into_label().ok())
            .ok_or(crate::Error::Aead)?,
    };
    let mut fields = Vec::with_capacity(clear.len() + sealed.len());
    for (declared, name, tree) in sealed {
        let context = field_context(plan, declared, &base).map_err(|_| crate::Error::Aead)?;
        fields.push(StoredField::Sealed {
            name,
            tree,
            context,
        });
    }
    fields.extend(
        clear
            .into_iter()
            .map(|(name, value)| StoredField::Clear { name, value }),
    );
    Ok(fields)
}

/// Open a stored record of `plan`. One request retrieves every leaf's data
/// key, each under the descriptor of its field's context. Then one pass
/// opens each field and writes its value to the output frame.
pub(crate) fn open_record<'a, K>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    plan: &Plan,
    record: StackCipherText,
) -> Pending<'a, OwnedFrame, K> {
    let cipher_ref: CipherRef<'a, K> = cipher_ref.into();
    let fields = match stored_fields(plan, record) {
        Ok(fields) => fields,
        Err(error) => return Pending::failed(cipher_ref, error),
    };
    let mut requests = Vec::new();
    for field in &fields {
        if let StoredField::Sealed { tree, context, .. } = field {
            requests.extend(retrieve_requests(tree, &Descriptor::from_piece(context)));
        }
    }
    Pending::request(cipher_ref, requests, move |responses| {
        let mut opening_keys = responses.drain_retrieved();
        let mut out = Buffer::new();
        let written = |_: FrameWriteError| crate::Error::Aead;
        let mut map = Sink::map(FrameWriter::new(&mut out), Some(fields.len())).map_err(written)?;
        for field in fields {
            match field {
                StoredField::Sealed {
                    name,
                    tree,
                    context,
                } => {
                    let opened = open_leaves(tree, &context.into_aad(), &mut opening_keys)?;
                    vitaminc_aead::walk(opened, map.entry(&name).map_err(written)?)
                        .map_err(|_| crate::Error::Aead)?;
                }
                StoredField::Clear { name, value } => {
                    (&value)
                        .visit(map.entry(&name).map_err(written)?)
                        .map_err(written)?;
                }
            }
        }
        map.end().map_err(written)?;
        if opening_keys.next().is_some() {
            return Err(crate::Error::ResponseShape);
        }
        drop(opening_keys);
        OwnedFrame::from_buffer(out).map_err(|_| crate::Error::Aead)
    })
}

// =============================================================================
// The same record, as a declaration the plan builds
// =============================================================================

/// What one field of a plan gives: its ciphertext, its equality term and
/// its value in the clear, each there if the plan asks for it.
type FieldOutputs = (
    (Option<StackCipherText>, Option<EqualityTerm>),
    Option<OwnedFrame>,
);

/// One field of a plan, as a declaration. The three things a plan can ask
/// of a field are each there or not, so every field has this one type.
fn planned(
    field: &FieldPlan,
) -> Result<
    impl Open<Output = FieldOutputs, Context = CallerContext>
        + Answers<crate::op::Eq, Left<Right<Here>>, Query: Declaration<Output = Option<EqualityTerm>>>,
    NotThisRecord,
> {
    let indexes = field.indexes();
    if indexes.iter().any(|index| *index != IndexSpec::Equality) {
        return Err(NotThisRecord::NotInTheSpike);
    }
    let sealed = field
        .has_ciphertext()
        .then(|| ciphertext().accepting::<CallerContext>());
    let term = (!indexes.is_empty()).then(equality);
    let in_clear = in_the_clear(field).then(clear::<CallerContext>);
    Ok(Declaration::zip(Declaration::zip(sealed, term), in_clear))
}

/// A field's outputs as the map a record stores for it.
fn stored_field(outputs: FieldOutputs) -> Result<StackCipherText, crate::Error> {
    let ((sealed, term), in_clear) = outputs;
    let mut nodes = Vec::new();
    if let Some(sealed) = sealed {
        nodes.push(("c".to_owned(), sealed));
    }
    if let Some(term) = term {
        nodes.push(("eq".to_owned(), bytes_node(term.as_bytes().to_vec())?));
    }
    if let Some(in_clear) = in_clear {
        nodes.push((
            "passthrough".to_owned(),
            passthrough_frame(in_clear.frame()),
        ));
    }
    Ok(CipherText::Map(nodes))
}

/// The fields' outputs as the tree a record is stored in.
fn stored_record(
    names: Vec<String>,
    outputs: Vec<FieldOutputs>,
) -> Result<Vec<(String, StackCipherText)>, crate::Error> {
    names
        .into_iter()
        .zip(outputs)
        .map(|(name, outputs)| Ok((name, stored_field(outputs)?)))
        .collect()
}

/// A stored field's map, taken apart into the outputs the field's
/// declaration stores: the inverse of [`stored_field`].
fn unstored_field(field: &FieldPlan, node: StackCipherText) -> Result<FieldOutputs, crate::Error> {
    let CipherText::Map(mut outputs) = node else {
        return Err(crate::Error::Aead);
    };
    let sealed = match field.has_ciphertext() {
        true => Some(take(&mut outputs, "c").ok_or(crate::Error::Aead)?),
        false => None,
    };
    let term = match field.indexes().is_empty() {
        true => None,
        false => {
            let Some(CipherText::Passthrough(payload)) = take(&mut outputs, "eq") else {
                return Err(crate::Error::Aead);
            };
            let bytes = passthrough_bytes(&payload).ok_or(crate::Error::Aead)?;
            Some(EqualityTerm::try_from(bytes.as_slice()).map_err(|_| crate::Error::Aead)?)
        }
    };
    let in_clear = match in_the_clear(field) {
        true => {
            let Some(CipherText::Passthrough(payload)) = take(&mut outputs, "passthrough") else {
                return Err(crate::Error::Aead);
            };
            Some(passthrough_value(&payload).ok_or(crate::Error::Aead)?)
        }
        false => None,
    };
    Ok(((sealed, term), in_clear))
}

/// The declaration of a plan whose context is its own label: every field
/// is under the label, then its own identity.
fn fields_under_label(
    plan: &Plan,
    label: &Label,
) -> Result<impl Open<Output = Vec<FieldOutputs>, Context = DeclaredContext>, NotThisRecord> {
    let fields = plan
        .fields()
        .iter()
        .map(|field| {
            let own = join(label, field.identity()).map_err(|_| NotThisRecord::Context)?;
            Ok(planned(field)?
                .under(NonEmpty::from(own))
                .entry(field.name().to_owned()))
        })
        .collect::<Result<Fields<_>, NotThisRecord>>()?;
    Ok(fields.record())
}

/// The declaration of a plan whose context is the value of the field
/// `of`: every other field is under that value, then its own identity. The
/// context field is kept in the clear, and is the second output.
fn fields_under_context_field(
    plan: &Plan,
    of: &str,
) -> Result<
    impl Open<Output = (Vec<FieldOutputs>, OwnedFrame), Context = DeclaredContext>,
    NotThisRecord,
> {
    let fields = plan
        .fields()
        .iter()
        .filter(|field| field.name() != of)
        .map(|field| {
            Ok(planned(field)?
                .under_field(field.identity().to_owned())
                .entry(field.name().to_owned()))
        })
        .collect::<Result<Fields<_>, NotThisRecord>>()?;
    Ok(fields.context_from(of.to_owned()).record())
}

/// The names of a plan's fields, without the context field `of`.
fn names_without(plan: &Plan, of: Option<&str>) -> Vec<String> {
    plan.fields()
        .iter()
        .map(FieldPlan::name)
        .filter(|name| Some(*name) != of)
        .map(str::to_owned)
        .collect()
}

/// Walk `source` as a record of `plan`, then seal it, through the
/// declaration the plan builds.
pub(crate) fn encrypt_declared<'a, K: 'static>(
    cipher: &'a KeysetCipher<'_, K>,
    plan: &Plan,
    source: impl Encrypt,
) -> Pending<'a, StackCipherText, K> {
    let context = plan.declared_context();
    match plan.context_source() {
        Context::Label(label) => {
            let Ok(fields) = fields_under_label(plan, label) else {
                return Pending::failed(cipher, crate::Error::Aead);
            };
            let names = names_without(plan, None);
            let declaration =
                fields.try_map(move |outputs| Ok(CipherText::Map(stored_record(names, outputs)?)));
            run(cipher, declaration, source, context)
        }
        Context::Field(of) => {
            let Ok(fields) = fields_under_context_field(plan, of) else {
                return Pending::failed(cipher, crate::Error::Aead);
            };
            let names = names_without(plan, Some(of));
            let of = of.clone();
            let declaration = fields.try_map(move |(outputs, context_field)| {
                let mut record = stored_record(names, outputs)?;
                record.push((of, stored_field(((None, None), Some(context_field)))?));
                Ok(CipherText::Map(record))
            });
            run(cipher, declaration, source, context)
        }
    }
}

/// Open a stored record of `plan` into a frame, through the same
/// declaration the plan builds to seal one. The stored tree is taken apart
/// into the outputs the declaration stores. Then the declaration makes one
/// key request, and one pass opens each field into its entry of the frame.
pub(crate) fn decrypt_declared<'a, K: 'static>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    plan: &Plan,
    record: StackCipherText,
) -> Pending<'a, OwnedFrame, K> {
    let cipher_ref: CipherRef<'a, K> = cipher_ref.into();
    let CipherText::Map(mut stored) = record else {
        return Pending::failed(cipher_ref, crate::Error::Aead);
    };
    let mut outputs_of = |field: &FieldPlan| {
        let at = stored
            .iter()
            .position(|(name, _)| name == field.name())
            .ok_or(crate::Error::Aead)?;
        unstored_field(field, stored.swap_remove(at).1)
    };
    let context = plan.declared_context();
    match plan.context_source() {
        Context::Label(label) => {
            let Ok(declaration) = fields_under_label(plan, label) else {
                return Pending::failed(cipher_ref, crate::Error::Aead);
            };
            let outputs = plan.fields().iter().map(&mut outputs_of).collect();
            match outputs {
                Ok(outputs) => open_frame(cipher_ref, &declaration, outputs, context),
                Err(error) => Pending::failed(cipher_ref, error),
            }
        }
        Context::Field(of) => {
            let Ok(declaration) = fields_under_context_field(plan, of) else {
                return Pending::failed(cipher_ref, crate::Error::Aead);
            };
            let mut others = Vec::new();
            let mut context_field = None;
            for field in plan.fields() {
                match (outputs_of(field), field.name() == of) {
                    (Ok(((None, None), Some(in_clear))), true) => context_field = Some(in_clear),
                    (Ok(outputs), false) => others.push(outputs),
                    (Ok(_), true) => return Pending::failed(cipher_ref, crate::Error::Aead),
                    (Err(error), _) => return Pending::failed(cipher_ref, error),
                }
            }
            let Some(context_field) = context_field else {
                return Pending::failed(cipher_ref, crate::Error::Aead);
            };
            open_frame(cipher_ref, &declaration, (others, context_field), context)
        }
    }
}

/// The term a query sends for `field = value`, through the declaration
/// the plan builds for that field. It is the field's own declaration, read
/// for the operator `Eq`, under the context the field is sealed under.
///
/// A plan whose context is a field of each record is refused, as today: a
/// query has no record to read that field from.
pub(crate) fn query_declared<'a, K: 'static>(
    cipher: &'a KeysetCipher<'_, K>,
    plan: &Plan,
    field: &str,
    value: impl Encrypt,
) -> Pending<'a, EqualityTerm, K> {
    let Context::Label(label) = plan.context_source() else {
        return Pending::failed(cipher, crate::Error::Aead);
    };
    let Some(field) = plan
        .fields()
        .iter()
        .find(|declared| declared.name() == field)
    else {
        return Pending::failed(cipher, crate::Error::Aead);
    };
    let (Ok(declaration), Ok(own)) = (planned(field), join(label, field.identity())) else {
        return Pending::failed(cipher, crate::Error::Aead);
    };
    let query = declaration
        .query::<crate::op::Eq, _>()
        .under(NonEmpty::from(own))
        // A field with no equality index answers no `Eq`.
        .try_map(|term: Option<EqualityTerm>| term.ok_or(crate::Error::Aead));
    run(cipher, query, value, plan.declared_context())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::collections::BTreeMap;

    use recipher_frame::serde::{from_slice, to_vec};

    use super::*;
    use crate::kms::FakeDataKeySource;
    use crate::StackCipher;

    /// A record whose context comes from its own `tenant` field.
    fn plan_with_a_context_field() -> Plan {
        let declaration = to_vec(&serde_json::json!({
            "context_field": "tenant",
            "tenant": { "context": ["tenant"], "outputs": ["passthrough"], "type": "string" },
            "email": { "context": ["email"], "outputs": ["c", "eq"], "type": "string" },
            "age": { "context": ["age"], "outputs": ["c"], "type": "uint64" },
        }))
        .expect("a frame");
        Plan::from_frame(declaration.as_protected_ref()).expect("parses")
    }

    /// A record whose context is the plan's own label.
    fn plan_with_a_label() -> Plan {
        let declaration = to_vec(&serde_json::json!({
            "email": { "context": ["users", "email"], "outputs": ["c", "eq"], "type": "string" },
            "age": { "context": ["users", "age"], "outputs": ["c"], "type": "uint64" },
        }))
        .expect("a frame");
        Plan::from_frame(declaration.as_protected_ref()).expect("parses")
    }

    /// A record with nothing to seal.
    fn plan_with_no_sealed_field() -> Plan {
        let declaration = to_vec(&serde_json::json!({
            "plan": { "context": ["users", "plan"], "outputs": ["passthrough"], "type": "string" },
        }))
        .expect("a frame");
        Plan::from_frame(declaration.as_protected_ref()).expect("parses")
    }

    const TENANT: &str = "tenants/acme";

    /// `{ age, email, tenant }`. A map's keys are in order, so `tenant` is
    /// the last entry the walk reaches.
    fn row_with_tenant() -> OwnedFrame {
        let fields = BTreeMap::from([
            ("email", OwnedFrame::of("ada@example.com").expect("a frame")),
            ("tenant", OwnedFrame::of(TENANT).expect("a frame")),
            ("age", OwnedFrame::of(36u64).expect("a frame")),
        ]);
        OwnedFrame::of(&fields).expect("a frame")
    }

    fn row() -> OwnedFrame {
        let fields = BTreeMap::from([
            ("email", OwnedFrame::of("ada@example.com").expect("a frame")),
            ("age", OwnedFrame::of(36u64).expect("a frame")),
        ]);
        OwnedFrame::of(&fields).expect("a frame")
    }

    fn output<'r>(record: &'r StackCipherText, field: &str, key: &str) -> &'r StackCipherText {
        let CipherText::Map(fields) = record else {
            panic!("a record is a map");
        };
        let (_, outputs) = fields
            .iter()
            .find(|(name, _)| name == field)
            .expect("the field");
        let CipherText::Map(outputs) = outputs else {
            panic!("a field is a map of outputs");
        };
        outputs
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, node)| node)
            .expect("the output")
    }

    fn term_bytes(node: &StackCipherText) -> Vec<u8> {
        let CipherText::Passthrough(payload) = node else {
            panic!("a term is a passthrough node");
        };
        passthrough_bytes(payload).expect("bytes")
    }

    fn decoded(frame: &OwnedFrame) -> BTreeMap<String, serde_json::Value> {
        from_slice(frame.frame().as_bytes()).expect("a record")
    }

    async fn a_cipher() -> StackCipher<FakeDataKeySource> {
        StackCipher::builder()
            .kms(FakeDataKeySource::new())
            .init()
            .await
            .expect("a cipher")
    }

    mod given_a_record_whose_tenant_arrives_last {
        use super::*;

        #[test]
        fn one_walk_leaves_every_field_with_its_context() {
            let plan = plan_with_a_context_field();

            let record = row_with_tenant()
                .visit(RecordSink::new(&plan))
                .map_err(|_| "refused")
                .expect("one walk");

            let seen: Vec<(&str, bool, bool, usize, bool)> = record
                .fields
                .iter()
                .map(|field| {
                    (
                        field.name.as_str(),
                        field.context.is_some(),
                        field.sealed.is_some(),
                        field.terms.len(),
                        field.clear.is_some(),
                    )
                })
                .collect();
            assert_eq!(
                seen,
                [
                    ("age", true, true, 0, false),
                    ("email", true, true, 1, false),
                    ("tenant", false, false, 0, true),
                ],
                "each field: name, has a context, is sealed, its terms, is in the clear"
            );
        }

        #[tokio::test]
        async fn the_record_seals_in_one_pending_and_todays_decrypt_opens_it() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_context_field();

            let pending = encrypt_record(&keyset, &plan, row_with_tenant());
            let key_requests = pending.key_count();
            let record = pending.await.expect("sealed");

            let today = encrypt(&keyset, row_with_tenant(), &plan)
                .expect("fits the plan")
                .await
                .expect("sealed");
            assert!(
                (2..=3).contains(&key_requests),
                "one data key for each of the two sealed values, and the keyset if it is not \
                 loaded: {key_requests}"
            );
            assert_eq!(
                term_bytes(output(&record, "email", "eq")),
                term_bytes(output(&today, "email", "eq")),
                "the equality term from the one walk is today's term"
            );

            let opened = decrypt(&cipher, record, &plan, None)
                .expect("fits the plan")
                .await
                .expect("today's decrypt opens the record the one sink sealed");
            let opened_today = decrypt(&cipher, today, &plan, None)
                .expect("fits the plan")
                .await
                .expect("opens");
            assert_eq!(
                opened.frame().as_bytes(),
                opened_today.frame().as_bytes(),
                "the record opens to the same plaintext as today's"
            );
        }

        #[tokio::test]
        async fn open_record_opens_what_todays_encrypt_stores() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_context_field();
            let today = encrypt(&keyset, row_with_tenant(), &plan)
                .expect("fits the plan")
                .await
                .expect("sealed");

            let opened = open_record(&cipher, &plan, today)
                .await
                .expect("one request, one pass");

            assert_eq!(
                decoded(&opened),
                decoded(&row_with_tenant()),
                "every field is back, the tenant included"
            );
        }

        #[tokio::test]
        async fn a_record_sealed_for_another_tenant_does_not_open_as_this_one() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_context_field();
            let sealed = encrypt_record(&keyset, &plan, row_with_tenant())
                .await
                .expect("sealed");
            let CipherText::Map(mut fields) = sealed else {
                panic!("a record is a map");
            };
            for (name, outputs) in &mut fields {
                if name == "tenant" {
                    let other = OwnedFrame::of("tenants/other").expect("a frame");
                    *outputs = CipherText::Map(vec![(
                        "passthrough".to_owned(),
                        passthrough_frame(other.frame()),
                    )]);
                }
            }

            let opened = open_record(&cipher, &plan, CipherText::Map(fields)).await;

            assert!(
                opened.is_err(),
                "the tenant is part of every other field's context"
            );
        }
    }

    mod given_the_same_record_as_a_declaration {
        use super::*;
        use crate::target::declaration::{ciphertext, indexed_equality, run, Declaration};
        use crate::target::DeclaredContext;

        /// The record of `plan_with_a_context_field`, written with the
        /// combinators: what a plan would build at run time. Its output is
        /// the tree a record is stored in.
        fn the_declaration() -> impl Declaration<Output = StackCipherText, Context = DeclaredContext>
        {
            indexed_equality()
                .under_field("email")
                .entry("email")
                .zip(ciphertext().under_field("age").entry("age"))
                .context_from("tenant")
                .record()
                .map(|((email, age), tenant)| {
                    let eq = bytes_node(email.terms.as_bytes().to_vec()).expect("a term frames");
                    let field = |outputs: Vec<(&str, StackCipherText)>| {
                        CipherText::Map(
                            outputs
                                .into_iter()
                                .map(|(key, node)| (key.to_owned(), node))
                                .collect(),
                        )
                    };
                    CipherText::Map(vec![
                        ("age".to_owned(), field(vec![("c", age)])),
                        (
                            "email".to_owned(),
                            field(vec![("c", email.ciphertext), ("eq", eq)]),
                        ),
                        (
                            "tenant".to_owned(),
                            field(vec![("passthrough", passthrough_frame(tenant.frame()))]),
                        ),
                    ])
                })
        }

        #[tokio::test]
        async fn the_term_is_todays_term_though_the_tenant_arrives_last() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_context_field();

            let record = run(
                &keyset,
                the_declaration(),
                row_with_tenant(),
                DeclaredContext::default(),
            )
            .await
            .expect("the declaration encrypts");
            let today = encrypt(&keyset, row_with_tenant(), &plan)
                .expect("fits the plan")
                .await
                .expect("sealed");

            assert_eq!(
                term_bytes(output(&record, "email", "eq")),
                term_bytes(output(&today, "email", "eq")),
                "the declaration's equality term should be today's term"
            );
        }

        #[tokio::test]
        async fn todays_decrypt_opens_the_record() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_context_field();

            let record = run(
                &keyset,
                the_declaration(),
                row_with_tenant(),
                DeclaredContext::default(),
            )
            .await
            .expect("the declaration encrypts");
            let today = encrypt(&keyset, row_with_tenant(), &plan)
                .expect("fits the plan")
                .await
                .expect("sealed");

            let opened = decrypt(&cipher, record, &plan, None)
                .expect("fits the plan")
                .await
                .expect("today's decrypt opens the record the declaration sealed");
            let opened_today = decrypt(&cipher, today, &plan, None)
                .expect("fits the plan")
                .await
                .expect("opens");
            assert_eq!(
                opened.frame().as_bytes(),
                opened_today.frame().as_bytes(),
                "the record should open to the same plaintext as today's"
            );
        }

        #[tokio::test]
        async fn the_record_does_not_open_as_another_tenants() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_context_field();
            let sealed = run(
                &keyset,
                the_declaration(),
                row_with_tenant(),
                DeclaredContext::default(),
            )
            .await
            .expect("the declaration encrypts");
            let CipherText::Map(mut fields) = sealed else {
                panic!("a record is a map");
            };
            for (name, outputs) in &mut fields {
                if name == "tenant" {
                    let other = OwnedFrame::of("tenants/other").expect("a frame");
                    *outputs = CipherText::Map(vec![(
                        "passthrough".to_owned(),
                        passthrough_frame(other.frame()),
                    )]);
                }
            }

            let opened = decrypt(&cipher, CipherText::Map(fields), &plan, None)
                .expect("fits the plan")
                .await;

            assert!(
                opened.is_err(),
                "the tenant should be part of every other field's context"
            );
        }

        #[tokio::test]
        async fn a_record_with_no_tenant_is_refused() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let sealed = run(
                &keyset,
                the_declaration(),
                row(),
                DeclaredContext::default(),
            )
            .await;

            assert!(
                sealed.is_err(),
                "a record with no context field should be refused"
            );
        }
    }

    mod given_a_declaration_the_plan_builds {
        use super::*;

        /// Each field's name with the keys of its outputs, in name order.
        fn shape(record: &StackCipherText) -> Vec<(String, Vec<String>)> {
            let CipherText::Map(fields) = record else {
                panic!("a record is a map");
            };
            let mut shape: Vec<(String, Vec<String>)> = fields
                .iter()
                .map(|(name, outputs)| {
                    let CipherText::Map(outputs) = outputs else {
                        panic!("a field is a map of outputs");
                    };
                    let mut keys: Vec<String> =
                        outputs.iter().map(|(key, _)| key.clone()).collect();
                    keys.sort();
                    (name.clone(), keys)
                })
                .collect();
            shape.sort();
            shape
        }

        /// Seal `row` both ways, and check the declaration's record against
        /// today's: the same fields and outputs, the same equality term,
        /// the same number of keys, and the same plaintext from today's
        /// decrypt.
        async fn is_todays_record(plan: Plan, row: OwnedFrame, term_of: Option<&str>) {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let declared = encrypt_declared(&keyset, &plan, &row);
            let today = encrypt(&keyset, &row, &plan).expect("fits the plan");
            assert_eq!(
                declared.key_count(),
                today.key_count(),
                "the declaration should ask for as many keys as today's path"
            );
            let declared = declared.await.expect("the declaration seals");
            let today = today.await.expect("today's path seals");

            assert_eq!(
                shape(&declared),
                shape(&today),
                "the record should have today's fields and outputs"
            );
            if let Some(field) = term_of {
                assert_eq!(
                    term_bytes(output(&declared, field, "eq")),
                    term_bytes(output(&today, field, "eq")),
                    "the equality term should be today's term"
                );
            }
            let opened = decrypt(&cipher, declared, &plan, None)
                .expect("fits the plan")
                .await
                .expect("today's decrypt opens the declaration's record");
            let opened_today = decrypt(&cipher, today, &plan, None)
                .expect("fits the plan")
                .await
                .expect("opens");
            assert_eq!(
                opened.frame().as_bytes(),
                opened_today.frame().as_bytes(),
                "the record should open to the same plaintext as today's"
            );
        }

        #[tokio::test]
        async fn a_plan_with_a_context_field_gives_todays_record() {
            is_todays_record(
                plan_with_a_context_field(),
                row_with_tenant(),
                Some("email"),
            )
            .await;
        }

        #[tokio::test]
        async fn a_plan_with_a_label_gives_todays_record() {
            is_todays_record(plan_with_a_label(), row(), Some("email")).await;
        }

        #[tokio::test]
        async fn a_plan_with_nothing_to_seal_gives_todays_record() {
            let fields = BTreeMap::from([("plan", OwnedFrame::of("free").expect("a frame"))]);
            let row = OwnedFrame::of(&fields).expect("a frame");

            is_todays_record(plan_with_no_sealed_field(), row, None).await;
        }

        #[tokio::test]
        async fn a_field_the_plan_does_not_name_is_refused() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let fields = BTreeMap::from([
                ("email", OwnedFrame::of("ada@example.com").expect("a frame")),
                ("age", OwnedFrame::of(36u64).expect("a frame")),
                ("name", OwnedFrame::of("Ada").expect("a frame")),
            ]);
            let row = OwnedFrame::of(&fields).expect("a frame");

            let sealed = encrypt_declared(&keyset, &plan_with_a_label(), &row).await;

            assert!(
                sealed.is_err(),
                "a field the plan does not name should be refused"
            );
        }

        #[tokio::test]
        async fn a_missing_field_is_refused() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let fields =
                BTreeMap::from([("email", OwnedFrame::of("ada@example.com").expect("a frame"))]);
            let row = OwnedFrame::of(&fields).expect("a frame");

            let sealed = encrypt_declared(&keyset, &plan_with_a_label(), &row).await;

            assert!(sealed.is_err(), "a record with no age should be refused");
        }
    }

    mod given_a_stored_record_and_the_plans_declaration {
        use super::*;

        /// Open a record that today's path sealed, both ways, and check
        /// the declaration against today's decrypt: the same number of
        /// keys, and the same plaintext.
        async fn opens_as_today(plan: Plan, row: OwnedFrame) {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let seal = || async {
                encrypt(&keyset, &row, &plan)
                    .expect("fits the plan")
                    .await
                    .expect("today's path seals")
            };

            let declared = decrypt_declared(&cipher, &plan, seal().await);
            let today = decrypt(&cipher, seal().await, &plan, None).expect("fits the plan");
            assert_eq!(
                declared.key_count(),
                today.key_count(),
                "the declaration should ask for as many keys as today's decrypt"
            );
            let declared = declared.await.expect("the declaration opens");
            let today = today.await.expect("today's decrypt opens");

            assert_eq!(
                decoded(&declared),
                decoded(&today),
                "the declaration should open the record to today's plaintext"
            );
            assert_eq!(
                decoded(&declared),
                decoded(&row),
                "the plaintext should be the record that was sealed"
            );
        }

        #[tokio::test]
        async fn a_plan_with_a_context_field_opens_as_today() {
            opens_as_today(plan_with_a_context_field(), row_with_tenant()).await;
        }

        #[tokio::test]
        async fn a_plan_with_a_label_opens_as_today() {
            opens_as_today(plan_with_a_label(), row()).await;
        }

        #[tokio::test]
        async fn a_plan_with_nothing_to_seal_opens_as_today() {
            let fields = BTreeMap::from([("plan", OwnedFrame::of("free").expect("a frame"))]);
            let row = OwnedFrame::of(&fields).expect("a frame");

            opens_as_today(plan_with_no_sealed_field(), row).await;
        }

        #[tokio::test]
        async fn one_declaration_seals_a_record_and_opens_it() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_context_field();

            let sealed = encrypt_declared(&keyset, &plan, row_with_tenant())
                .await
                .expect("the declaration seals");
            let opened = decrypt_declared(&cipher, &plan, sealed)
                .await
                .expect("the declaration opens what it sealed");

            assert_eq!(
                decoded(&opened),
                decoded(&row_with_tenant()),
                "the record should come back unchanged"
            );
        }

        #[tokio::test]
        async fn the_record_does_not_open_as_another_tenants() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_context_field();
            let sealed = encrypt_declared(&keyset, &plan, row_with_tenant())
                .await
                .expect("the declaration seals");
            let CipherText::Map(mut fields) = sealed else {
                panic!("a record is a map");
            };
            for (name, outputs) in &mut fields {
                if name == "tenant" {
                    let other = OwnedFrame::of("tenants/other").expect("a frame");
                    *outputs = CipherText::Map(vec![(
                        "passthrough".to_owned(),
                        passthrough_frame(other.frame()),
                    )]);
                }
            }

            let opened = decrypt_declared(&cipher, &plan, CipherText::Map(fields)).await;

            assert!(
                opened.is_err(),
                "the tenant should be part of every other field's context"
            );
        }

        #[tokio::test]
        async fn a_field_does_not_open_in_another_fields_place() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            // Two fields of one type, so the plaintexts would fit each other.
            let declaration = to_vec(&serde_json::json!({
                "first": { "context": ["users", "first"], "outputs": ["c"], "type": "string" },
                "last": { "context": ["users", "last"], "outputs": ["c"], "type": "string" },
            }))
            .expect("a frame");
            let plan = Plan::from_frame(declaration.as_protected_ref()).expect("parses");
            let fields = BTreeMap::from([
                ("first", OwnedFrame::of("Ada").expect("a frame")),
                ("last", OwnedFrame::of("Lovelace").expect("a frame")),
            ]);
            let row = OwnedFrame::of(&fields).expect("a frame");
            let sealed = encrypt_declared(&keyset, &plan, &row)
                .await
                .expect("the declaration seals");
            let CipherText::Map(mut stored) = sealed else {
                panic!("a record is a map");
            };
            // Swap the two fields' outputs.
            let (first, last) = stored.split_at_mut(1);
            std::mem::swap(&mut first[0].1, &mut last[0].1);

            let opened = decrypt_declared(&cipher, &plan, CipherText::Map(stored)).await;

            assert!(
                opened.is_err(),
                "a field sealed under users/first should not open as users/last"
            );
        }
    }

    mod given_a_query_of_a_plans_field {
        use super::*;
        use crate::dynamic::{query_term, NoTargets, Op, Operand};

        #[tokio::test]
        async fn the_query_term_is_todays_query_term() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_label();

            let term = query_declared(&keyset, &plan, "email", "ada@example.com")
                .await
                .expect("the declaration gives the query term");
            let today = query_term(
                &keyset,
                &plan,
                "email",
                Op::Eq,
                "ada@example.com",
                &NoTargets,
            )
            .expect("fits the plan")
            .await
            .expect("today's query");

            assert_eq!(
                today.operand(),
                &Operand::One(term.to_bytes()),
                "the declaration's query term should be today's"
            );
        }

        #[tokio::test]
        async fn the_query_term_is_the_term_the_record_stores() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_label();

            let stored = encrypt_declared(&keyset, &plan, row())
                .await
                .expect("the declaration seals");
            let term = query_declared(&keyset, &plan, "email", "ada@example.com")
                .await
                .expect("the declaration gives the query term");

            assert_eq!(
                term_bytes(output(&stored, "email", "eq")),
                term.to_bytes(),
                "a query should send the term the record stores"
            );
        }

        #[tokio::test]
        async fn a_field_with_no_equality_index_answers_no_query() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_label();

            let term = query_declared(&keyset, &plan, "age", 36u64).await;
            let today = query_term(&keyset, &plan, "age", Op::Eq, 36u64, &NoTargets);

            assert!(
                term.is_err(),
                "age has no index, so it should answer no query"
            );
            assert!(today.is_err(), "today's query should refuse it too");
        }

        #[tokio::test]
        async fn a_plan_whose_context_is_a_field_is_refused() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_context_field();

            let term = query_declared(&keyset, &plan, "email", "ada@example.com").await;
            let today = query_term(
                &keyset,
                &plan,
                "email",
                Op::Eq,
                "ada@example.com",
                &NoTargets,
            );

            assert!(
                term.is_err(),
                "a query has no record to read the context field from"
            );
            assert!(today.is_err(), "today's query should refuse it too");
        }
    }

    mod given_a_record_under_the_plans_label {
        use super::*;

        #[tokio::test]
        async fn the_record_round_trips_through_the_one_sink() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_label();

            let sealed = encrypt_record(&keyset, &plan, row()).await.expect("sealed");
            let opened = open_record(&cipher, &plan, sealed).await.expect("opened");

            assert_eq!(decoded(&opened), decoded(&row()), "every field is back");
        }

        #[tokio::test]
        async fn the_one_sink_and_todays_path_open_each_others_records() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_a_label();
            let ours = encrypt_record(&keyset, &plan, row()).await.expect("sealed");
            let today = encrypt(&keyset, row(), &plan)
                .expect("fits the plan")
                .await
                .expect("sealed");

            let ours_by_today = decrypt(&cipher, ours, &plan, None)
                .expect("fits the plan")
                .await
                .expect("today's decrypt opens ours");
            let today_by_ours = open_record(&cipher, &plan, today)
                .await
                .expect("open_record opens today's");

            assert_eq!(
                decoded(&ours_by_today),
                decoded(&today_by_ours),
                "both directions give the same record"
            );
        }
    }

    mod given_a_record_with_nothing_to_seal {
        use super::*;

        #[tokio::test]
        async fn it_is_stored_and_read_back_with_no_rule_of_its_own() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let plan = plan_with_no_sealed_field();
            let fields = BTreeMap::from([("plan", OwnedFrame::of("free").expect("a frame"))]);
            let source = OwnedFrame::of(&fields).expect("a frame");

            let pending = encrypt_record(&keyset, &plan, &source);
            let data_keys = pending.key_count();
            let sealed = pending.await.expect("stored");
            let opened = open_record(&cipher, &plan, sealed)
                .await
                .expect("read back");

            assert!(data_keys <= 1, "no data key is asked for: {data_keys}");
            assert_eq!(decoded(&opened), decoded(&source), "the field is back");
        }
    }

    mod given_a_value_that_is_not_the_plans_record {
        use super::*;

        #[test]
        fn a_field_the_plan_does_not_name_is_refused() {
            let plan = plan_with_a_label();
            let fields = BTreeMap::from([
                ("email", OwnedFrame::of("ada@example.com").expect("a frame")),
                ("age", OwnedFrame::of(36u64).expect("a frame")),
                ("extra", OwnedFrame::of(1u64).expect("a frame")),
            ]);
            let source = OwnedFrame::of(&fields).expect("a frame");

            let walked = source.visit(RecordSink::new(&plan));

            assert!(walked.is_err(), "the walk stops at the field");
        }

        #[test]
        fn a_missing_field_is_refused() {
            let plan = plan_with_a_label();
            let fields = BTreeMap::from([("age", OwnedFrame::of(36u64).expect("a frame"))]);
            let source = OwnedFrame::of(&fields).expect("a frame");

            let walked = source.visit(RecordSink::new(&plan));

            assert!(walked.is_err(), "the record lacks a field of the plan");
        }

        #[test]
        fn a_scalar_is_refused() {
            let plan = plan_with_a_label();

            let walked = 7u32.visit(RecordSink::new(&plan));

            assert!(walked.is_err(), "a record is a map of fields");
        }
    }
}
