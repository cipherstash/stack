//! Records from data: a plan spelled as a value, lowered to the
//! combinators.
//!
//! A binding has no types to name, so it declares a record as data: per
//! field, a context, what to produce and, optionally, what type the values
//! are. This module reads that declaration ([`Plan::from_frame`]) and *lowers* it to
//! the combinators the derive's generated code is made of
//! (`self::planned::compose`): `ciphertext`, `indexed`, the indexes'
//! `operations` or `passthrough` per field, each under the field's label.
//! Encrypting runs that description through
//! [`KeysetCipher::run`](crate::KeysetCipher::run); decrypting runs its
//! opening (`self::planned::opening`). There is no second executor here:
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
//! ([`Plan::from_frame_with`], [`encrypt_with`], [`decrypt_with`], [`query`]), zipping
//! its [`Pending`] into the record's so the whole record is still one
//! ZeroKMS request. The bare entry points ([`Plan::from_frame`], [`encrypt`],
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

use self::source::check_field;
use self::source::{into_source_records, SourceRecord};
use super::one_or_many::OneOrMany;
use super::ValueKind;
use recipher_aead::frame::{Frame, FrameWriter, OwnedFrame};
use recipher_aead::plaintext::{Logical, MapSink, Physical, SeqSink, Sink};
use recipher_aead::Encrypt;
use vitaminc_protected::{Controlled, Protected};

use self::planned::{check_stored, check_values, opening_base, Planned};
use self::values::FieldValues;
use super::{Error, Found, NoTargets, Reason, TargetError, TargetResolver, TermBytes};
#[cfg(test)]
use crate::context::{CallerContext, DeclaredContext};
use crate::target::{Encrypted, IndexSpec};
use crate::{
    CipherRef, CipherText, KeysetCipher, Label, PassthroughFrame, Pending, StackCipherText, Term,
};
#[cfg(test)]
use crate::{ContextPiece, NonEmpty};

mod plan;
pub mod planned;
mod source;
mod values;

use self::plan::refusal;
use self::plan::Verb;
pub use self::plan::{FieldPlan, NullMode, Output, Plan, EQL_KEY, LABEL_KEY};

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
/// let plan = record::Plan::from_frame(declaration.as_protected_ref())?;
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
        .fields()
        .iter()
        .find(|candidate| candidate.name() == field)
        .ok_or_else(|| Error::bad_plan(Reason::NoSuchField).in_field(field))?;
    let name = field
        .target()
        .ok_or_else(|| Error::bad_plan(Reason::NotATarget).in_field(field.name()))?;
    let value = OwnedFrame::of(value)
        .map_err(|_| Error::bad_source(Reason::FieldType).in_field(field.name()))?;
    // A null is queried by the term a field that seals its nulls stores
    // beside each (#1298), through the type's equality index alone.
    let value = if value.frame().is_null() {
        if field.null() != Some(NullMode::Sealed) || *index != IndexSpec::Equality {
            return Err(Error::bad_source(Reason::NullQuery).in_field(field.name()));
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
        .map_err(|error| Error::Target(name_target(error, field.name())))
}

/// A resolver's refusal, with the field named where the resolver could not
/// name it: a resolver sees a type and a label, the lowering knows the
/// field.
fn name_target(error: TargetError, field: &str) -> TargetError {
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
    let rows = into_source_records(source, plan)?;
    let check = |row: &SourceRecord| {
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
        OneOrMany::One(row) => check(row),
        OneOrMany::Many(rows) => rows.iter().try_for_each(check),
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
    let rows = into_encrypted_records(record, plan)?;
    let check = |row: &EncryptedRecord| {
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
        OneOrMany::One(row) => check(row),
        OneOrMany::Many(rows) => rows.iter().try_for_each(check),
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

    /// Whether this node is a search term.
    fn is_term(&self) -> bool;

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

    fn is_term(&self) -> bool {
        matches!(self, CipherText::Term(_))
    }

    // Exhaustive, so a variant added to `CipherText` has to say here whether
    // it can hide a passthrough.
    fn children(&self) -> Children<'_, Self> {
        match self {
            CipherText::Sequence(items) => Children::Sequence(items),
            CipherText::Map(entries) => Children::Map(entries),
            CipherText::Passthrough(_)
            | CipherText::Term(_)
            | CipherText::Label(_)
            | CipherText::Single(_)
            | CipherText::EmptySequence(_)
            | CipherText::EmptyMap(_) => Children::None,
        }
    }
}

/// One encrypted record, after it is compared with the plan.
///
/// - `values` holds the ciphertext of each field that the lowered plan
///   opens.
/// - `targets` holds the stored bytes of each target field, in plan order,
///   for the resolver.
/// - `absent` names the fields that the record leaves out.
struct EncryptedRecord {
    values: FieldValues,
    targets: Vec<Vec<u8>>,
    absent: Absent,
}

/// The `"null": "sql"` fields a row leaves out: null in a source, or with
/// no entry in a source or a stored record. Nothing is sealed, derived or
/// opened for them, so a row is run by the plan composed without them
/// (`self::planned::compose`), with the other rows that leave out the same
/// fields.
type Absent = BTreeSet<String>;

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

/// Reject a tree that contains a passthrough or a search term anywhere, or
/// a map with a key given twice anywhere.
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
///
/// Encryption never writes a term under `"c"`, and opening would leave one
/// out of the value without a word, so a term there is refused too.
fn check_tree<T: RecordTree>(tree: &T, field: &str) -> Result<(), Error> {
    if tree.is_passthrough() {
        return Err(T::misfit(field, Reason::Passthrough));
    }
    if tree.is_term() {
        return Err(T::misfit(field, Reason::Term));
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
// Output adapters: the engine's record as the stored shape, and back
// =============================================================================

/// What the adapters know of a field once the engine has run.
#[derive(Clone, Debug)]
struct FieldShape {
    name: String,
    verb: Verb,
    keys: Vec<&'static str>,
    /// The field's label, when the plan asks for it as an output.
    label: Option<Label>,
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

/// A term as the encrypted tree carries it: a term node of its bytes. The
/// map key above the node says which term it is.
fn term_node(term: TermBytes) -> StackCipherText {
    CipherText::Term(Term::new(term.into_bytes()))
}

/// A field's label as its node: the frame of the label's segments, in
/// order. A label is not secret.
fn label_node(label: &Label) -> Result<StackCipherText, crate::Error> {
    Ok(CipherText::Label(PassthroughFrame(label_frame(label)?)))
}

/// The frame of a label's segments, as a list of text.
fn label_frame(label: &Label) -> Result<Vec<u8>, crate::Error> {
    let segments: Vec<&str> = label.segments().collect();
    let frame = recipher_aead::to_frame(&segments).map_err(|_| crate::Error::Aead)?;
    Ok(frame.risky_unwrap())
}

/// Bytes as a passthrough node: their frame, in the clear. An EQL value is
/// bytes. Bytes always frame; a frame writer that refuses them anyway is
/// refused as a value vitaminc refuses to encrypt is, with
/// [`Aead`](crate::Error::Aead).
fn bytes_node(bytes: Vec<u8>) -> Result<StackCipherText, crate::Error> {
    let bytes = Protected::new(bytes);
    let frame = recipher_aead::to_frame(bytes.risky_ref()).map_err(|_| crate::Error::Aead)?;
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
fn shape_record(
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
                // The EQL value is the JSON the resolver finished, with the
                // ciphertext and the terms inside it. It is not one search
                // term, so it is a passthrough of its bytes, not a term
                // node.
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
        let mut outputs = outputs;
        if let Some(label) = &field.label {
            outputs.push((LABEL_KEY.to_string(), label_node(label)?));
        }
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
    Ok(keys
        .iter()
        .zip(terms)
        .map(|(key, term)| ((*key).to_string(), term_node(term)))
        .collect())
}

/// The field `name` out of the record, as the value it holds.
fn take_leaf(values: &mut FieldValues, name: &str) -> Result<OwnedFrame, crate::Error> {
    slot::<OwnedFrame>(values, name)
}

/// The record the plan opened: the fields that come back, in plan order,
/// each as the frame it was opened into and checked against its declared
/// kind. The tag is authenticated, so a mismatch is not tampering: the row
/// was sealed as another type than the plan now declares.
fn open_record(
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
fn write_record(rows: OneOrMany<Vec<(String, OwnedFrame)>>) -> Result<OwnedFrame, crate::Error> {
    fn row<S: MapSink<Error = recipher_aead::frame::FrameWriteError>>(
        mut map: S,
        fields: Vec<(String, OwnedFrame)>,
    ) -> Result<S::Ok, recipher_aead::frame::FrameWriteError> {
        for (name, value) in fields {
            let _ = value.visit(map.entry(&name)?)?;
        }
        map.end()
    }
    let mut out = vitaminc_protected::Buffer::new();
    let writer = FrameWriter::new(&mut out);
    let written = match rows {
        OneOrMany::One(fields) => writer
            .map(Some(fields.len()))
            .and_then(|map| row(map, fields)),
        OneOrMany::Many(rows) => writer.seq(Some(rows.len())).and_then(|mut seq| {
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

/// The records of a stored tree, one or a batch, each as the
/// [`FieldValues`] the lowered plan opens: the tree is one map or a
/// sequence of maps; each sealed field is present exactly once, is a map of
/// outputs with exactly one `"c"`, and that node has no passthrough and no
/// repeated key in it ([`check_tree`]); each passthrough field is present
/// exactly once with exactly one `"passthrough"` node carrying a value of
/// the field's kind. Terms, and entries the plan does not open, are
/// ignored: comparands, not ciphertext.
fn into_encrypted_records(
    tree: StackCipherText,
    plan: &Plan,
) -> Result<OneOrMany<EncryptedRecord>, Error> {
    let not_an_object = |row, tree: &StackCipherText| Error::Record {
        field: None,
        row,
        reason: Reason::NotAnObject,
        found: Some(stored_kind(tree)),
    };
    match tree {
        CipherText::Map(row) => Ok(OneOrMany::One(encrypted_record(row, plan)?)),
        CipherText::Sequence(items) => Ok(OneOrMany::Many(
            items
                .into_iter()
                .enumerate()
                .map(|(at, item)| match item {
                    CipherText::Map(row) => encrypted_record(row, plan),
                    other => Err(not_an_object(Some(at), &other)),
                })
                .collect::<Result<Vec<_>, _>>()?,
        )),
        other => Err(not_an_object(None, &other)),
    }
}

/// The kind of a stored node, for the error about a node that is not a map
/// of fields.
fn stored_kind(tree: &StackCipherText) -> Found {
    match tree {
        CipherText::Sequence(_) => Found::Kind(ValueKind::Array),
        CipherText::Passthrough(_) => Found::Passthrough,
        CipherText::Term(_) => Found::Term,
        CipherText::Label(_) => Found::Label,
        CipherText::Map(_) => Found::Kind(ValueKind::Object),
        CipherText::Single(_) | CipherText::EmptySequence(_) | CipherText::EmptyMap(_) => {
            Found::Sealed
        }
    }
}

fn encrypted_record(
    mut row: Vec<(String, StackCipherText)>,
    plan: &Plan,
) -> Result<EncryptedRecord, Error> {
    let mut values = FieldValues::new();
    let mut targets = Vec::new();
    let mut absent = Absent::new();
    for field in plan.fields().iter().filter(|field| field.opens()) {
        let misfit = |reason| StackCipherText::misfit(field.name(), reason);
        let Some((_, node)) = take(&mut row, field.name()) else {
            let reason = absence(
                &row,
                field.name(),
                Reason::FieldMissing,
                Reason::FieldRepeated,
            );
            // A `"null": "sql"` field left out of the record was null when
            // it was stored: it opens as a null.
            if reason == Reason::FieldMissing && field.null() == Some(NullMode::Sql) {
                let _ = absent.insert(field.name().to_owned());
                continue;
            }
            return Err(misfit(reason));
        };
        let CipherText::Map(mut outputs) = node else {
            return Err(misfit(Reason::OutputsNotMap));
        };
        let has_label = outputs.iter().any(|(key, _)| key == LABEL_KEY);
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
                    .field_type()
                    .is_some_and(|kind| !kind.holds(value.frame().kind()))
                {
                    return Err(misfit(Reason::FieldType));
                }
                let _ = values.insert(field.name(), value);
            }
            Verb::Encrypt | Verb::EncryptIndex | Verb::Index => {
                let ciphertext = node("c", Reason::NoCiphertextNode)?;
                check_tree(&ciphertext, field.name())?;
                let _ = values.insert(field.name(), ciphertext);
                // A stored label has to be the field's own. This is
                // checked whether or not the plan asks for the label.
                if has_label {
                    let CipherText::Label(stored) = node(LABEL_KEY, Reason::NotLabel)? else {
                        return Err(misfit(Reason::NotLabel));
                    };
                    check_label(&stored, field)?;
                }
            }
        }
    }
    Ok(EncryptedRecord {
        values,
        targets,
        absent,
    })
}

/// Refuses a stored label that is not the field's own label.
///
/// # Errors
///
/// [`Error::Record`] with [`Reason::NotLabel`] for a label node that does
/// not contain a label. [`Error::Cipher`] with
/// [`ContextMismatch`](crate::Error::ContextMismatch) for a label that is
/// not the field's.
fn check_label(stored: &PassthroughFrame, field: &FieldPlan) -> Result<(), Error> {
    let expected = label_frame(field.label()).map_err(Error::Cipher)?;
    if stored.0 == expected {
        return Ok(());
    }
    let misfit = || StackCipherText::misfit(field.name(), Reason::NotLabel);
    let mut bytes = vitaminc_protected::Buffer::with_capacity(stored.0.len());
    bytes.extend_from_slice(&stored.0);
    let context =
        super::context(crate::AsProtectedRef::as_protected_ref(&bytes)).map_err(|_| misfit())?;
    Err(Error::Cipher(crate::Error::ContextMismatch {
        stored: crate::Descriptor::from_piece(&context.into_inner()),
    }))
}

#[cfg(test)]
mod tests;
