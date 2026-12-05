//! SPIKE, not for merging. The combinators, written as adapters over one
//! trait, as the standard library's iterator adapters are.
//!
//! A [`Declaration`] says how a value becomes a target, in two steps:
//!
//! 1. The value is walked once into the declaration's sink. The sink
//!    stages what the target needs: the plaintext tree to seal, the
//!    normalized scalar of a term. Nothing is sealed or keyed, and the
//!    sink holds no context.
//! 2. The declaration's finishing step is handed what the walk staged, the
//!    cipher and one context. It requests the keys, seals and keys, and
//!    builds the target.
//!
//! [`ciphertext`], [`equality`], [`clear`] and [`json_document`] are the
//! declarations of one operation each. Every other declaration is built from them with the adapters, and
//! each adapter is a small struct that is a declaration too:
//!
//! | Adapter | The struct | Its sink |
//! |---|---|---|
//! | `a.zip(b)` | [`Zip`] | `Tee(a, b)`: both read the same value |
//! | `a.map(f)` | [`Map`] | `a`'s |
//! | `a.try_map(f)` | [`TryMap`] | `a`'s |
//! | `a.convert(to, from)` | [`Convert`] | `a`'s |
//! | `a.accepting::<C>()` | [`Accepting`] | `a`'s |
//! | `a.under(own)` | [`Under`] | `a`'s |
//! | `a.entry("email")` | [`Entry`] | a map sink that gives `a` the entry `email` |
//! | `a.record()` | [`Record`] | `a`'s, counting the entries |
//! | `Some(a)` or `None` | `Option<A>` | `a`'s, or none |
//! | `entries.collect()` | [`Fields`] | a map sink that gives each entry to its field |
//! | `a.under_field("email")` | [`UnderField`] | `a`'s |
//! | `a.context_from("tenant")` | [`ContextFrom`] | `Tee(a, ..)`: the fields, and the entry `tenant` |
//!
//! `under_field` and `context_from` are for a record whose context is the value
//! of one of its fields. The walk can reach that field last, so the
//! context is settled in the finishing step, when the walk is over.
//!
//! `entry` takes the place of `project`. A field of a record is not borrowed
//! from a struct. It is the entry of that name, taken as the record is
//! walked. So one declaration serves a Rust struct and a frame from a
//! language binding.
//!
//! A plaintext is encrypted as a collection is collected:
//! `plaintext.encrypt_into::<T>(..)` is `iter.collect::<B>()`, and
//! [`EncryptTarget<S>`] is `FromIterator<A>`. The impl of
//! `EncryptTarget<S>` says which plaintext types a target takes, so a
//! plaintext of another type does not compile. [`field`] carries that
//! check to each field of a record.
//!
//! A declaration also says how its target is opened again ([`Open`]), and
//! which term a query sends for an operator its index answers
//! ([`Answers`]). One declaration serves encrypt, decrypt and query.
//!
//! One context for each target is still a rule the compiler checks.
//! [`Declaration::zip`] asks both sides to name the same
//! [`Declaration::Context`], and [`Zip`] hands both the one value it was
//! handed.

mod open;
mod query;

#[allow(unused_imports)]
pub(crate) use open::{open, open_frame, Open};
#[allow(unused_imports)]
pub(crate) use query::{Answers, Here, Left, Right};

use std::borrow::Cow;
use std::marker::PhantomData;

use stack_kms::MaybeSend;
use vitaminc_aead::frame::{FrameWriter, OwnedFrame};
use vitaminc_aead::plaintext::{
    Error as _, FixedType, Logical, MapSink, Physical, SeqSink, Sink, SourceError, ValueKind,
};
use vitaminc_aead::shape::Root;
use vitaminc_aead::{
    Encrypt, EncryptError, EncryptRef, EncryptSink, IntoAad as _, IntoContext as _, Node,
    Plaintext, Tee, Unspecified,
};
use vitaminc_normalize::{Term, Terms};
use vitaminc_protected::Buffer;

use super::core::seal_pending;
use super::index::Encrypted;
use super::source::Source;
use super::{AeadContext, CallerContext, DeclaredContext, Pending};
use crate::dynamic::{read_json, IntoLabel as _};
use crate::json::{JsonDocument, JsonOptions, JsonPlaintext};
use crate::sem::{EqualityTerm, TermError};
use crate::{Descriptor, Error, KeysetCipher, Label, NonEmpty, StackCipherText};

/// The one error type of the walk: every sink teed in it reports this.
pub(crate) type WalkError = EncryptError<Unspecified>;

fn refused(why: &'static str) -> WalkError {
    WalkError::source(SourceError::msg(why))
}

// =============================================================================
// The trait
// =============================================================================

/// How a value becomes a target: a sink for the one walk of the value, and
/// the step that finishes what the walk staged.
pub(crate) trait Declaration: Sized {
    /// What this declaration builds.
    type Output: MaybeSend + 'static;
    /// What one walk leaves. Nothing in it is sealed or keyed.
    type Staged: Default + 'static;
    /// The sink a value is walked into. It writes into a [`Staged`].
    ///
    /// [`Staged`]: Self::Staged
    type Sink<'s>: Sink<Error = WalkError>
    where
        Self: 's;
    /// The one context the finishing step is handed.
    type Context: Clone + 'static;

    /// The sink that stages a value in `staged`.
    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s>;

    /// Request the keys, seal and key what the walk staged, and build the
    /// output, under `context`.
    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, Self::Output, K>;

    /// This declaration and `other`, from one walk, under one context.
    fn zip<B>(self, other: B) -> Zip<Self, B>
    where
        B: Declaration<Context = Self::Context>,
    {
        Zip(self, other)
    }

    /// This declaration, with its output converted by `f`.
    fn map<U, F>(self, f: F) -> Map<Self, F>
    where
        U: MaybeSend + 'static,
        F: FnOnce(Self::Output) -> U + MaybeSend + 'static,
    {
        Map(self, f)
    }

    /// This declaration, with its output converted by `f`, which can
    /// refuse it.
    fn try_map<U, F>(self, f: F) -> TryMap<Self, F>
    where
        U: MaybeSend + 'static,
        F: FnOnce(Self::Output) -> Result<U, Error> + MaybeSend + 'static,
    {
        TryMap(self, f)
    }

    /// This declaration, with its output converted by `to`, and `from` as
    /// the inverse. Unlike [`map`](Self::map), the result still opens what
    /// it stored: `from` takes the stored value apart again.
    fn convert<U, F, G>(self, to: F, from: G) -> Convert<Self, F, G>
    where
        U: MaybeSend + 'static,
        F: FnOnce(Self::Output) -> U + MaybeSend + 'static,
        G: Fn(U) -> Self::Output,
    {
        Convert(self, to, from)
    }

    /// The declaration of the term a query sends for the operator `Op`:
    /// `field.query::<Eq, _>()`. It compiles only for a declaration with an
    /// index that answers `Op`.
    fn query<Op, At>(&self) -> <Self as Answers<Op, At>>::Query
    where
        Self: Answers<Op, At>,
    {
        self.query_declaration()
    }

    /// This declaration, handed a context `C` that converts to the one it
    /// needs.
    fn accepting<C>(self) -> Accepting<Self, C>
    where
        C: Into<Self::Context> + Clone + 'static,
    {
        Accepting(self, PhantomData)
    }

    /// This declaration under `own`, extended by the surrounding context.
    fn under(self, own: NonEmpty<Label>) -> Under<Self>
    where
        Self::Context: From<CallerContext>,
    {
        Under(self, own)
    }

    /// This declaration, for the entry `key` of a record.
    fn entry(self, key: impl Into<Cow<'static, str>>) -> Entry<Self> {
        Entry(self, key.into())
    }

    /// These fields as a whole record: an entry that no field takes is
    /// refused.
    fn record(self) -> Record<Self>
    where
        Self::Staged: FieldsSeen,
    {
        Record(self)
    }

    /// This declaration under the record's context, then `identity`: a
    /// field of a record whose context is read from the record.
    fn under_field(self, identity: impl Into<Cow<'static, str>>) -> UnderField<Self>
    where
        Self::Context: From<CallerContext>,
    {
        UnderField(self, identity.into())
    }

    /// These fields, with the record's context read from the entry `key`.
    /// That entry is kept in the clear, and is the second output.
    fn context_from(self, key: impl Into<Cow<'static, str>>) -> ContextFrom<Self>
    where
        Self: Declaration<Context = RecordContext>,
    {
        ContextFrom(self, clear().entry(key))
    }
}

/// Encrypt `source` as `declaration` says: one walk into its sink, then
/// its finishing step under `context`.
pub(crate) fn run<'a, D: Declaration, K: 'static>(
    cipher: &'a KeysetCipher<'_, K>,
    declaration: D,
    source: impl Encrypt,
    context: D::Context,
) -> Pending<'a, D::Output, K> {
    let mut staged = D::Staged::default();
    // The sink borrows the declaration and `staged`, so the walk ends
    // before either moves.
    let walked = source.visit(declaration.sink(&mut staged)).is_ok();
    match walked {
        true => declaration.finish(staged, cipher, context),
        false => Pending::failed(cipher, Error::Aead),
    }
}

/// A target that is encrypted from a plaintext of type `S`. It is to
/// [`EncryptInto::encrypt_into`] what `FromIterator<A>` is to `collect`:
/// the impl says which plaintext types the target takes, so a plaintext of
/// another type does not compile.
pub(crate) trait EncryptTarget<S>: Sized + MaybeSend + 'static {
    /// The context the declaration needs.
    type Context: Clone + 'static;

    /// The declaration of this target.
    fn declaration() -> impl Declaration<Output = Self, Context = Self::Context>;

    /// How a plaintext is walked for this target. A scalar is walked as
    /// it is. A record names its fields here, with the names its
    /// declaration takes them by.
    fn source(plaintext: S) -> impl Encrypt;
}

/// `plaintext.encrypt_into::<T>(..)`, for every plaintext a target takes:
/// as `collect::<B>()` is on every iterator.
pub(crate) trait EncryptInto: Sized {
    /// Encrypt this plaintext into `T`, as `T` declares.
    fn encrypt_into<'a, T, K>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        context: T::Context,
    ) -> Pending<'a, T, K>
    where
        T: EncryptTarget<Self>,
        K: 'static,
    {
        run(cipher, T::declaration(), T::source(self), context)
    }
}

impl<S> EncryptInto for S {}

/// The declaration of the target `T`, for the field of `P` that `select`
/// names.
///
/// `select` is never called. It tells the compiler the type of the field,
/// and `T` must take a plaintext of that type. So a record whose target
/// does not fit its plaintext field does not compile.
pub(crate) fn field<P, S, T>(
    _select: fn(&P) -> &S,
) -> impl Declaration<Output = T, Context = T::Context>
where
    S: 'static,
    T: EncryptTarget<&'static S>,
{
    T::declaration()
}

// =============================================================================
// The operations
// =============================================================================

/// Seal the value. The declaration [`ciphertext`] returns.
pub(crate) struct Ciphertext;

/// Seal the value, under the [`AeadContext`] the declaration is handed.
pub(crate) fn ciphertext() -> Ciphertext {
    Ciphertext
}

impl Declaration for Ciphertext {
    type Output = StackCipherText;
    type Staged = Option<Node<Plaintext>>;
    type Sink<'s> = EncryptSink<&'s mut Option<Node<Plaintext>>, Unspecified>;
    type Context = AeadContext;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        EncryptSink::into(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: AeadContext,
    ) -> Pending<'a, StackCipherText, K> {
        let Some(tree) = staged else {
            return Pending::failed(cipher, Error::Aead);
        };
        match context.sealable() {
            Ok(context) => {
                let context = context.into_context();
                let descriptor = Descriptor::from_piece(&context);
                let piece = context.clone().into_owned();
                let aad = context.into_aad().into_owned();
                seal_pending(cipher, tree, aad, descriptor).under_context(piece.clone(), piece)
            }
            Err(error) => Pending::failed(cipher, error),
        }
    }
}

/// Derive the equality term of the value. The declaration [`equality`]
/// returns.
pub(crate) struct EqualityOf;

/// Derive the equality term of the value, under the [`CallerContext`] the
/// declaration is handed.
pub(crate) fn equality() -> EqualityOf {
    EqualityOf
}

impl Declaration for EqualityOf {
    type Output = EqualityTerm;
    type Staged = Vec<Term>;
    type Sink<'s> = Terms<'s, WalkError>;
    type Context = CallerContext;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        Terms::new(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        mut staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: CallerContext,
    ) -> Pending<'a, EqualityTerm, K> {
        // One term, at the root: the value is one scalar with an equality
        // domain. The rule is `sem::normalized`'s.
        let normalized = match (staged.pop(), staged.is_empty()) {
            (Some(term), true) if term.path.steps().is_empty() => term.normalized,
            _ => return Pending::failed(cipher, Error::from(TermError::NoEqualityTerm)),
        };
        let (query, stored) = (context.query(), context.stored());
        match context.validated() {
            Ok(context) => cipher
                .equality_term_normalized(normalized, CallerContext::query_nonempty(context))
                .under_context(query, stored),
            Err(error) => Pending::failed(cipher, error),
        }
    }
}

/// Keep the value as a frame, in the clear. The declaration [`clear`]
/// returns.
pub(crate) struct Clear<C>(PhantomData<fn(C)>);

/// Keep the value as a frame, in the clear: nothing is sealed, and the
/// context the declaration is handed is not used.
pub(crate) fn clear<C: Clone + 'static>() -> Clear<C> {
    Clear(PhantomData)
}

/// What [`Clear`] stages: the bytes of the frame.
pub(crate) struct ClearStaged(Buffer);

impl Default for ClearStaged {
    fn default() -> Self {
        Self(Buffer::new())
    }
}

impl<C: Clone + 'static> Declaration for Clear<C> {
    type Output = OwnedFrame;
    type Staged = ClearStaged;
    type Sink<'s> = FrameWriter<'s, WalkError>;
    type Context = C;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        FrameWriter::reporting(&mut staged.0, 0)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        _: C,
    ) -> Pending<'a, OwnedFrame, K> {
        Pending::ready(
            cipher,
            OwnedFrame::from_buffer(staged.0).map_err(|_| Error::Aead),
        )
    }
}

/// Seal a JSON document under the JSON index. The declaration
/// [`json_document`] returns.
pub(crate) struct JsonIndex(JsonOptions);

/// Seal a JSON document under the JSON index with `options`: what today's
/// [`json_document`](super::json_document) declares.
///
/// The sink keeps the value as it is walked, and the value can be either
/// of two things:
///
/// - JSON text, one scalar: what a [`JsonPlaintext`](crate::json::JsonPlaintext)
///   and a binding's JSON field are. The finishing step parses the text.
/// - A map or a sequence: a Rust struct, or a map from a binding. The
///   finishing step reads the document from its structure, so any value
///   that can be walked can be a JSON document.
///
/// Then the finishing step does what the JSON index does today, with its
/// own walk of the document: it derives every term under the keyset, and
/// seals every entry.
pub(crate) fn json_document(options: JsonOptions) -> JsonIndex {
    JsonIndex(options)
}

impl Declaration for JsonIndex {
    type Output = JsonDocument;
    type Staged = ClearStaged;
    type Sink<'s> = FrameWriter<'s, WalkError>;
    type Context = CallerContext;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        FrameWriter::reporting(&mut staged.0, 0)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: CallerContext,
    ) -> Pending<'a, JsonDocument, K> {
        let Ok(frame) = OwnedFrame::from_buffer(staged.0) else {
            return Pending::failed(cipher, Error::Aead);
        };
        let document = match frame.frame().kind() {
            // A map or a sequence is the document's own structure.
            Some(ValueKind::Object | ValueKind::Array) => {
                recipher_frame::serde::from_slice::<serde_json::Value>(frame.frame().as_bytes())
                    .map(JsonPlaintext::from)
                    .map_err(|_| Error::Aead)
            }
            // Anything else has to be JSON text.
            _ => read_json(frame.frame()).map_err(|_| Error::Aead),
        };
        let document = match document {
            Ok(document) => document,
            Err(error) => return Pending::failed(cipher, error),
        };
        let (query, stored) = (context.query(), context.stored());
        match context.validated() {
            Ok(context) => {
                let (query_context, stored_context) = CallerContext::both_nonempty(context);
                // The sealing wipes the document it is given.
                crate::json::seal_pending(
                    Source::given(document.into_value()),
                    &self.0,
                    cipher,
                    query_context,
                    stored_context,
                )
                .under_context(query, stored)
            }
            Err(error) => Pending::failed(cipher, error),
        }
    }
}

/// Seal the value and derive its equality term, from one walk. The
/// ciphertext takes the AEAD half of the context the term takes.
///
/// This is today's [`indexed`](super::indexed)`(Equality)`, composed the
/// same way.
pub(crate) fn indexed_equality(
) -> impl Open<Output = Encrypted<EqualityTerm>, Context = CallerContext>
       + Answers<crate::op::Eq, Right<Here>, Query: Declaration<Output = EqualityTerm>> {
    ciphertext()
        .accepting::<CallerContext>()
        .zip(equality())
        .convert(
            |(ciphertext, terms)| Encrypted { ciphertext, terms },
            |stored: Encrypted<EqualityTerm>| (stored.ciphertext, stored.terms),
        )
}

/// Any plaintext that can be walked.
impl<S: Encrypt> EncryptTarget<S> for Encrypted<EqualityTerm> {
    type Context = CallerContext;

    fn declaration() -> impl Declaration<Output = Self, Context = CallerContext> {
        indexed_equality()
    }

    fn source(plaintext: S) -> impl Encrypt {
        plaintext
    }
}

/// Any plaintext that can be walked.
impl<S: Encrypt> EncryptTarget<S> for StackCipherText {
    type Context = AeadContext;

    fn declaration() -> impl Declaration<Output = Self, Context = AeadContext> {
        ciphertext()
    }

    fn source(plaintext: S) -> impl Encrypt {
        plaintext
    }
}

// =============================================================================
// The adapters
// =============================================================================

/// Two declarations from one walk, under one context. See
/// [`Declaration::zip`].
pub(crate) struct Zip<A, B>(A, B);

impl<A, B> Declaration for Zip<A, B>
where
    A: Declaration,
    B: Declaration<Context = A::Context>,
{
    type Output = (A::Output, B::Output);
    type Staged = (A::Staged, B::Staged);
    type Sink<'s>
        = Tee<A::Sink<'s>, B::Sink<'s>>
    where
        Self: 's;
    type Context = A::Context;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        Tee(self.0.sink(&mut staged.0), self.1.sink(&mut staged.1))
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, Self::Output, K> {
        self.0
            .finish(staged.0, cipher, context.clone())
            .zip(self.1.finish(staged.1, cipher, context))
    }
}

/// A declaration with its output converted. See [`Declaration::map`].
pub(crate) struct Map<A, F>(A, F);

impl<A, U, F> Declaration for Map<A, F>
where
    A: Declaration,
    U: MaybeSend + 'static,
    F: FnOnce(A::Output) -> U + MaybeSend + 'static,
{
    type Output = U;
    type Staged = A::Staged;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;
    type Context = A::Context;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        self.0.sink(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, U, K> {
        self.0.finish(staged, cipher, context).map(self.1)
    }
}

/// A declaration with its output converted by a function that can refuse
/// it. See [`Declaration::try_map`].
pub(crate) struct TryMap<A, F>(A, F);

impl<A, U, F> Declaration for TryMap<A, F>
where
    A: Declaration,
    U: MaybeSend + 'static,
    F: FnOnce(A::Output) -> Result<U, Error> + MaybeSend + 'static,
{
    type Output = U;
    type Staged = A::Staged;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;
    type Context = A::Context;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        self.0.sink(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, U, K> {
        self.0.finish(staged, cipher, context).try_map(self.1)
    }
}

/// A declaration with its output converted, and the inverse beside it. See
/// [`Declaration::convert`].
pub(crate) struct Convert<A, F, G>(A, F, G);

impl<A, U, F, G> Declaration for Convert<A, F, G>
where
    A: Declaration,
    U: MaybeSend + 'static,
    F: FnOnce(A::Output) -> U + MaybeSend + 'static,
    G: Fn(U) -> A::Output,
{
    type Output = U;
    type Staged = A::Staged;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;
    type Context = A::Context;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        self.0.sink(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, U, K> {
        self.0.finish(staged, cipher, context).map(self.1)
    }
}

/// A declaration handed a context that converts to the one it needs. See
/// [`Declaration::accepting`].
pub(crate) struct Accepting<A, C>(A, PhantomData<fn(C)>);

impl<A, C> Declaration for Accepting<A, C>
where
    A: Declaration,
    C: Into<A::Context> + Clone + 'static,
{
    type Output = A::Output;
    type Staged = A::Staged;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;
    type Context = C;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        self.0.sink(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: C,
    ) -> Pending<'a, Self::Output, K> {
        self.0.finish(staged, cipher, context.into())
    }
}

/// A declaration under a context of its own. See [`Declaration::under`].
pub(crate) struct Under<A>(A, NonEmpty<Label>);

impl<A> Declaration for Under<A>
where
    A: Declaration,
    A::Context: From<CallerContext>,
{
    type Output = A::Output;
    type Staged = A::Staged;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;
    type Context = DeclaredContext;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        self.0.sink(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: DeclaredContext,
    ) -> Pending<'a, Self::Output, K> {
        match context.checked_under(self.1) {
            Ok(context) => self.0.finish(staged, cipher, context.into()),
            Err(error) => Pending::failed(cipher, error),
        }
    }
}

// =============================================================================
// A record: `at` and `record`
// =============================================================================

/// A declaration for one entry of a record. See [`Declaration::entry`].
pub(crate) struct Entry<A>(A, Cow<'static, str>);

/// What [`Entry`] stages: what its declaration stages, and whether the walk
/// reached its entry.
pub(crate) struct EntryStaged<S> {
    inner: S,
    seen: bool,
}

impl<S: Default> Default for EntryStaged<S> {
    fn default() -> Self {
        Self {
            inner: S::default(),
            seen: false,
        }
    }
}

impl<A: Declaration> Declaration for Entry<A> {
    type Output = A::Output;
    type Staged = EntryStaged<A::Staged>;
    type Sink<'s>
        = EntrySink<'s, A>
    where
        Self: 's;
    type Context = A::Context;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        EntrySink {
            declaration: &self.0,
            key: &self.1,
            staged,
        }
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, Self::Output, K> {
        self.0.finish(staged.inner, cipher, context)
    }
}

/// The sink of [`Entry`]: a map, in which one entry is the declaration's.
pub(crate) struct EntrySink<'s, A: Declaration> {
    declaration: &'s A,
    key: &'s str,
    staged: &'s mut EntryStaged<A::Staged>,
}

impl<'s, A: Declaration> Sink for EntrySink<'s, A> {
    type Ok = ();
    type Error = WalkError;
    type Seq = NotASequence;
    type Map = Self;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), WalkError> {
        Err(refused("a record is a map"))
    }

    fn typed_null(self, _: FixedType) -> Result<(), WalkError> {
        Err(refused("a record is a map"))
    }

    fn seq(self, _: Option<usize>) -> Result<NotASequence, WalkError> {
        Err(refused("a record is a map"))
    }

    fn map(self, _: Option<usize>) -> Result<Self, WalkError> {
        Ok(self)
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<(), WalkError> {
        Err(refused("a record is a map"))
    }
}

impl<'s, A: Declaration> MapSink for EntrySink<'s, A> {
    type Ok = ();
    type Error = WalkError;
    /// The declaration's sink for its own entry, and no sink for any other.
    type Entry<'e>
        = Option<A::Sink<'e>>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, WalkError> {
        if key != self.key {
            return Ok(None);
        }
        if self.staged.seen {
            return Err(refused("a field is given twice"));
        }
        self.staged.seen = true;
        Ok(Some(self.declaration.sink(&mut self.staged.inner)))
    }

    fn end(self) -> Result<(), WalkError> {
        match self.staged.seen {
            true => Ok(()),
            false => Err(refused("a field of the record is missing")),
        }
    }
}

/// Never built. The `Sink` trait asks every sink to name a sequence type.
pub(crate) enum NotASequence {}

impl SeqSink for NotASequence {
    type Ok = ();
    type Error = WalkError;
    type Element<'s> = EncryptSink<Root, Unspecified>;

    fn element(&mut self) -> Result<Self::Element<'_>, WalkError> {
        match *self {}
    }

    fn end(self) -> Result<(), WalkError> {
        match self {}
    }
}

/// How many fields the walk reached. [`Record`] compares it with the
/// number of entries the walk gave.
pub(crate) trait FieldsSeen {
    fn fields_seen(&self) -> usize;
}

impl<S> FieldsSeen for EntryStaged<S> {
    fn fields_seen(&self) -> usize {
        usize::from(self.seen)
    }
}

impl<A: FieldsSeen, B: FieldsSeen> FieldsSeen for (A, B) {
    fn fields_seen(&self) -> usize {
        self.0.fields_seen() + self.1.fields_seen()
    }
}

/// Fields as a whole record. See [`Declaration::record`].
pub(crate) struct Record<A>(A);

/// What [`Record`] stages: what its fields stage, and how many entries the
/// walk gave.
pub(crate) struct RecordStaged<S> {
    fields: S,
    entries: usize,
}

impl<S: Default> Default for RecordStaged<S> {
    fn default() -> Self {
        Self {
            fields: S::default(),
            entries: 0,
        }
    }
}

impl<A> Declaration for Record<A>
where
    A: Declaration,
    A::Staged: FieldsSeen,
{
    type Output = A::Output;
    type Staged = RecordStaged<A::Staged>;
    type Sink<'s>
        = Counting<'s, A::Sink<'s>>
    where
        Self: 's;
    type Context = A::Context;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        Counting {
            inner: self.0.sink(&mut staged.fields),
            entries: &mut staged.entries,
        }
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, Self::Output, K> {
        // A field given twice and a field that is missing were refused in
        // the walk. So more entries than fields means an entry that no
        // field took.
        if staged.entries != staged.fields.fields_seen() {
            return Pending::failed(cipher, Error::Aead);
        }
        self.0.finish(staged.fields, cipher, context)
    }
}

/// A sink that counts the entries of the map it is given, and hands
/// everything to `inner`.
pub(crate) struct Counting<'s, S> {
    inner: S,
    entries: &'s mut usize,
}

impl<'s, S: Sink> Sink for Counting<'s, S> {
    type Ok = S::Ok;
    type Error = S::Error;
    type Seq = S::Seq;
    type Map = Counting<'s, S::Map>;

    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<S::Ok, S::Error> {
        self.inner.scalar(ty, value)
    }

    fn typed_null(self, ty: FixedType) -> Result<S::Ok, S::Error> {
        self.inner.typed_null(ty)
    }

    fn seq(self, len: Option<usize>) -> Result<S::Seq, S::Error> {
        self.inner.seq(len)
    }

    fn map(self, len: Option<usize>) -> Result<Self::Map, S::Error> {
        Ok(Counting {
            inner: self.inner.map(len)?,
            entries: self.entries,
        })
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<S::Ok, S::Error> {
        self.inner.passthrough(value)
    }
}

impl<'s, M: MapSink> MapSink for Counting<'s, M> {
    type Ok = M::Ok;
    type Error = M::Error;
    type Entry<'e>
        = M::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, M::Error> {
        *self.entries += 1;
        self.inner.entry(key)
    }

    fn end(self) -> Result<M::Ok, M::Error> {
        self.inner.end()
    }
}

// =============================================================================
// A declaration built at run time: `Option` and `Fields`
// =============================================================================

/// A declaration that is there or not. A plan is data, so whether a field
/// has a ciphertext, a term or a clear value is known only at run time.
/// With `Option`, every field of a plan has one type.
impl<A: Declaration> Declaration for Option<A> {
    type Output = Option<A::Output>;
    type Staged = A::Staged;
    type Sink<'s>
        = Option<A::Sink<'s>>
    where
        Self: 's;
    type Context = A::Context;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        self.as_ref().map(|declaration| declaration.sink(staged))
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, Self::Output, K> {
        match self {
            Some(declaration) => declaration.finish(staged, cipher, context).map(Some),
            None => Pending::ready(cipher, Ok(None)),
        }
    }
}

/// The fields of a record, when their number is known only at run time.
/// It is collected from the fields' entries, as a `Vec` is collected from
/// an iterator:
///
/// ```ignore
/// plan.fields().iter().map(|field| declare(field).entry(name)).collect::<Fields<_>>()
/// ```
///
/// `zip` cannot do this. Each `zip` makes a new type, so a loop cannot
/// build a record of a length it does not know. The entries of a `Fields`
/// all have one type.
pub(crate) struct Fields<A>(Vec<Entry<A>>);

impl<A> FromIterator<Entry<A>> for Fields<A> {
    fn from_iter<I: IntoIterator<Item = Entry<A>>>(entries: I) -> Self {
        Self(entries.into_iter().collect())
    }
}

impl<A: Declaration> Declaration for Fields<A> {
    type Output = Vec<A::Output>;
    type Staged = Vec<EntryStaged<A::Staged>>;
    type Sink<'s>
        = FieldsSink<'s, A>
    where
        Self: 's;
    type Context = A::Context;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        staged.clear();
        staged.resize_with(self.0.len(), EntryStaged::default);
        FieldsSink {
            entries: &self.0,
            staged,
        }
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: Self::Context,
    ) -> Pending<'a, Self::Output, K> {
        let fields = self
            .0
            .into_iter()
            .zip(staged)
            .map(|(entry, staged)| entry.finish(staged, cipher, context.clone()));
        Pending::collect(cipher, fields)
    }
}

/// The sink of [`Fields`]: a map, in which each entry goes to the field of
/// that name.
pub(crate) struct FieldsSink<'s, A: Declaration> {
    entries: &'s [Entry<A>],
    staged: &'s mut Vec<EntryStaged<A::Staged>>,
}

impl<'s, A: Declaration> Sink for FieldsSink<'s, A> {
    type Ok = ();
    type Error = WalkError;
    type Seq = NotASequence;
    type Map = Self;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), WalkError> {
        Err(refused("a record is a map"))
    }

    fn typed_null(self, _: FixedType) -> Result<(), WalkError> {
        Err(refused("a record is a map"))
    }

    fn seq(self, _: Option<usize>) -> Result<NotASequence, WalkError> {
        Err(refused("a record is a map"))
    }

    fn map(self, _: Option<usize>) -> Result<Self, WalkError> {
        Ok(self)
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<(), WalkError> {
        Err(refused("a record is a map"))
    }
}

impl<'s, A: Declaration> MapSink for FieldsSink<'s, A> {
    type Ok = ();
    type Error = WalkError;
    /// The sink of the field of that name, and no sink for a name that no
    /// field has.
    type Entry<'e>
        = Option<A::Sink<'e>>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, WalkError> {
        let Some(at) = self.entries.iter().position(|entry| entry.1 == key) else {
            return Ok(None);
        };
        let (Some(entry), Some(staged)) = (self.entries.get(at), self.staged.get_mut(at)) else {
            return Ok(None);
        };
        if staged.seen {
            return Err(refused("a field is given twice"));
        }
        staged.seen = true;
        Ok(Some(entry.0.sink(&mut staged.inner)))
    }

    fn end(self) -> Result<(), WalkError> {
        match self.staged.iter().all(|staged| staged.seen) {
            true => Ok(()),
            false => Err(refused("a field of the record is missing")),
        }
    }
}

impl<S> FieldsSeen for Vec<EntryStaged<S>> {
    fn fields_seen(&self) -> usize {
        self.iter().filter(|staged| staged.seen).count()
    }
}

// =============================================================================
// A record whose context is one of its fields: `under_field` and `context_from`
// =============================================================================

/// The context a field is handed when its record's context is read from
/// the record: what the caller declared, and the value of the context
/// field.
#[derive(Clone)]
pub(crate) struct RecordContext {
    declared: DeclaredContext,
    base: Label,
}

/// A declaration under the record's context, then its own identity. See
/// [`Declaration::under_field`].
pub(crate) struct UnderField<A>(A, Cow<'static, str>);

impl<A> Declaration for UnderField<A>
where
    A: Declaration,
    A::Context: From<CallerContext>,
{
    type Output = A::Output;
    type Staged = A::Staged;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;
    type Context = RecordContext;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        self.0.sink(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: RecordContext,
    ) -> Pending<'a, Self::Output, K> {
        // The record's context, then this field's identity.
        let Ok(label) = Label::new(context.base.segments().chain([&*self.1])) else {
            return Pending::failed(cipher, Error::Aead);
        };
        match context.declared.checked_under(NonEmpty::from(label)) {
            Ok(context) => self.0.finish(staged, cipher, context.into()),
            Err(error) => Pending::failed(cipher, error),
        }
    }
}

/// Fields whose context is read from one entry of the record. See
/// [`Declaration::context_from`].
pub(crate) struct ContextFrom<A>(A, Entry<Clear<()>>);

impl<A> Declaration for ContextFrom<A>
where
    A: Declaration<Context = RecordContext>,
{
    type Output = (A::Output, OwnedFrame);
    type Staged = (A::Staged, EntryStaged<ClearStaged>);
    type Sink<'s>
        = Tee<A::Sink<'s>, EntrySink<'s, Clear<()>>>
    where
        Self: 's;
    type Context = DeclaredContext;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        Tee(self.0.sink(&mut staged.0), self.1.sink(&mut staged.1))
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        context: DeclaredContext,
    ) -> Pending<'a, Self::Output, K> {
        // The walk is over, so the context field has been read, wherever
        // in the record it was.
        let Ok(frame) = OwnedFrame::from_buffer(staged.1.inner.0) else {
            return Pending::failed(cipher, Error::Aead);
        };
        let Ok(base) = (&frame).into_label() else {
            return Pending::failed(cipher, Error::Aead);
        };
        let context = RecordContext {
            declared: context,
            base,
        };
        self.0
            .finish(staged.0, cipher, context)
            .map(move |fields| (fields, frame))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::kms::FakeDataKeySource;
    use crate::target::{indexed, Borrowed, DecryptFrom as _, Equality};
    use crate::{nonempty, StackCipher};

    const EMAIL: &str = "ada@example.com";

    fn context() -> CallerContext {
        CallerContext::from(nonempty!("users").with("email"))
    }

    async fn a_cipher() -> StackCipher<FakeDataKeySource> {
        StackCipher::builder()
            .kms(FakeDataKeySource::new())
            .init()
            .await
            .expect("a cipher")
    }

    mod given_a_ciphertext_with_an_equality_term {
        use super::*;

        #[tokio::test]
        async fn the_term_is_todays_term() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let email = String::from(EMAIL);

            let new: Encrypted<EqualityTerm> = (&email)
                .encrypt_into(&keyset, context())
                .await
                .expect("the declaration encrypts");
            let today = keyset
                .run(
                    indexed::<String, _, Borrowed, _>(Equality),
                    &email,
                    context(),
                )
                .await
                .expect("today's combinators encrypt");

            assert_eq!(
                new.terms, today.terms,
                "the declaration's equality term should be today's term"
            );
        }

        #[tokio::test]
        async fn each_way_makes_the_same_requests_under_the_same_contexts() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let email = String::from(EMAIL);

            let new = (&email).encrypt_into::<Encrypted<EqualityTerm>, _>(&keyset, context());
            let today = keyset.run(
                indexed::<String, _, Borrowed, _>(Equality),
                &email,
                context(),
            );

            assert_eq!(
                new.key_count(),
                today.key_count(),
                "the declaration should ask for as many keys as today's combinators"
            );
            assert_eq!(
                format!("{:?}", new.context()),
                format!("{:?}", today.context()),
                "the declaration should report the contexts today's combinators report"
            );
        }

        #[tokio::test]
        async fn todays_decrypt_opens_the_ciphertext() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let email = String::from(EMAIL);

            let sealed: Encrypted<EqualityTerm> = (&email)
                .encrypt_into(&keyset, context())
                .await
                .expect("the declaration encrypts");
            let opened = String::decrypt_from_with_context(sealed, &cipher, context())
                .await
                .expect("today's decrypt opens it");

            assert_eq!(opened, EMAIL, "the plaintext should come back unchanged");
        }

        #[tokio::test]
        async fn another_context_does_not_open_it() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let email = String::from(EMAIL);

            let sealed: Encrypted<EqualityTerm> = (&email)
                .encrypt_into(&keyset, context())
                .await
                .expect("the declaration encrypts");
            let other = CallerContext::from(nonempty!("users").with("name"));
            let opened = String::decrypt_from_with_context(sealed, &cipher, other).await;

            assert!(
                opened.is_err(),
                "a ciphertext sealed under users/email should not open under users/name"
            );
        }
    }

    mod given_a_stored_ciphertext_with_its_term {
        use super::*;

        async fn sealed_today(
            keyset: &KeysetCipher<'_, FakeDataKeySource>,
        ) -> Encrypted<EqualityTerm> {
            let email = String::from(EMAIL);
            keyset
                .run(
                    indexed::<String, _, Borrowed, _>(Equality),
                    &email,
                    context(),
                )
                .await
                .expect("today's combinators encrypt")
        }

        #[tokio::test]
        async fn the_declaration_opens_what_todays_combinators_sealed() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let stored = sealed_today(&keyset).await;

            let opened: String = open(&cipher, &indexed_equality(), stored, context())
                .await
                .expect("the declaration opens it");

            assert_eq!(opened, EMAIL, "the plaintext should come back unchanged");
        }

        #[tokio::test]
        async fn the_declaration_opens_what_it_sealed() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let email = String::from(EMAIL);
            let stored: Encrypted<EqualityTerm> = (&email)
                .encrypt_into(&keyset, context())
                .await
                .expect("the declaration encrypts");

            let opened: String = open(&cipher, &indexed_equality(), stored, context())
                .await
                .expect("the declaration opens it");

            assert_eq!(opened, EMAIL, "the plaintext should come back unchanged");
        }

        #[tokio::test]
        async fn opening_asks_for_the_keys_todays_decrypt_asks_for() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let new = open::<_, String, _>(
                &cipher,
                &indexed_equality(),
                sealed_today(&keyset).await,
                context(),
            );
            let today =
                String::decrypt_from_with_context(sealed_today(&keyset).await, &cipher, context());

            assert_eq!(
                new.key_count(),
                today.key_count(),
                "the declaration should ask for as many keys as today's decrypt"
            );
            assert_eq!(
                format!("{:?}", new.context()),
                format!("{:?}", today.context()),
                "the declaration should report the contexts today's decrypt reports"
            );
        }

        #[tokio::test]
        async fn another_context_does_not_open_it() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let stored = sealed_today(&keyset).await;
            let other = CallerContext::from(nonempty!("users").with("name"));

            let opened = open::<_, String, _>(&cipher, &indexed_equality(), stored, other).await;

            assert!(
                opened.is_err(),
                "a ciphertext sealed under users/email should not open under users/name"
            );
        }
    }

    mod given_a_value_that_counts_its_walks {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        use super::*;

        /// A text value that counts how many times it is walked.
        struct Counted {
            text: String,
            walks: Arc<AtomicUsize>,
        }

        impl EncryptRef for Counted {
            const REF_DEPTH: Option<usize> = Some(0);
            const REF_FIXED: Option<FixedType> = None;

            fn visit_ref<S: Sink>(&self, sink: S) -> Result<S::Ok, S::Error> {
                self.walks.fetch_add(1, Ordering::SeqCst);
                self.text.as_str().visit(sink)
            }
        }

        impl Encrypt for Counted {
            fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
                self.visit_ref(sink)
            }
        }

        fn counted() -> (Counted, Arc<AtomicUsize>) {
            let walks = Arc::new(AtomicUsize::new(0));
            let value = Counted {
                text: String::from(EMAIL),
                walks: Arc::clone(&walks),
            };
            (value, walks)
        }

        #[tokio::test]
        async fn the_declaration_walks_it_once() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let (value, walks) = counted();

            value
                .lend()
                .encrypt_into::<Encrypted<EqualityTerm>, _>(&keyset, context())
                .await
                .expect("the declaration encrypts");

            assert_eq!(
                walks.load(Ordering::SeqCst),
                1,
                "the ciphertext and the term should come from one walk"
            );
        }

        #[tokio::test]
        async fn todays_combinators_walk_it_once_for_each_operation() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let (value, walks) = counted();

            keyset
                .run(
                    indexed::<Counted, _, Borrowed, _>(Equality),
                    &value,
                    context(),
                )
                .await
                .expect("today's combinators encrypt");

            assert_eq!(
                walks.load(Ordering::SeqCst),
                2,
                "the ciphertext operation and the term operation should each walk the value"
            );
        }
    }

    mod given_a_record_of_two_fields {
        use std::collections::BTreeMap;

        use vitaminc_aead::frame::OwnedFrame;

        use super::*;
        use crate::Encryption;

        struct User {
            email: String,
            age: u32,
        }

        // ---------------------------------------------------------------
        // What a derive would write for `EncryptedUser`: the walk of the
        // plaintext, and the declaration, from the same field names.
        // ---------------------------------------------------------------

        /// A `User` walked as a map of its fields.
        struct UserFields<'u>(&'u User);

        impl Encrypt for UserFields<'_> {
            fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
                let mut map = sink.map(Some(2))?;
                (&self.0.email).visit(map.entry("email")?)?;
                (&self.0.age).visit(map.entry("age")?)?;
                map.end()
            }
        }

        #[derive(Debug)]
        struct EncryptedUser {
            email: Encrypted<EqualityTerm>,
            age: StackCipherText,
        }

        fn label(path: &str) -> NonEmpty<Label> {
            NonEmpty::from(Label::parse(path).expect("a label"))
        }

        impl<'u> EncryptTarget<&'u User> for EncryptedUser {
            type Context = DeclaredContext;

            fn declaration() -> impl Declaration<Output = Self, Context = DeclaredContext> {
                field(|user: &User| &user.email)
                    .under(label("users/email"))
                    .entry("email")
                    .zip(
                        field(|user: &User| &user.age)
                            .under(label("users/age"))
                            .entry("age"),
                    )
                    .record()
                    .map(|(email, age)| EncryptedUser { email, age })
            }

            fn source(user: &'u User) -> impl Encrypt {
                UserFields(user)
            }
        }

        /// The declaration alone, for a source that is not a `User`.
        fn the_declaration() -> impl Declaration<Output = EncryptedUser, Context = DeclaredContext>
        {
            <EncryptedUser as EncryptTarget<&User>>::declaration()
        }

        /// The record's declaration with the inverse of its last step, so
        /// that it opens what it stored. A derive would write `convert`
        /// where the declaration above has `map`.
        fn the_two_way_declaration() -> impl Open<Output = EncryptedUser, Context = DeclaredContext>
        {
            indexed_equality()
                .under(label("users/email"))
                .entry("email")
                .zip(ciphertext().under(label("users/age")).entry("age"))
                .record()
                .convert(
                    |(email, age)| EncryptedUser { email, age },
                    |stored: EncryptedUser| (stored.email, stored.age),
                )
        }

        /// The email field's declaration. A derive would write it once, and
        /// use it for the record and for the field's queries.
        fn the_email_field(
        ) -> impl Open<Output = Encrypted<EqualityTerm>, Context = DeclaredContext>
               + Answers<crate::op::Eq, Right<Here>, Query: Declaration<Output = EqualityTerm>>
        {
            indexed_equality().under(label("users/email"))
        }

        #[tokio::test]
        async fn a_query_of_a_field_sends_the_term_the_record_stores() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let record: EncryptedUser = (&user())
                .encrypt_into(&keyset, DeclaredContext::default())
                .await
                .expect("the declaration encrypts");

            let term = run(
                &keyset,
                the_email_field().query::<crate::op::Eq, _>(),
                EMAIL,
                DeclaredContext::default(),
            )
            .await
            .expect("the field answers Eq");

            assert_eq!(
                term, record.email.terms,
                "a query should send the term the record stores"
            );
        }

        #[tokio::test]
        async fn a_query_of_a_field_sends_todays_query_term() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let email = String::from(EMAIL);

            let term = run(
                &keyset,
                the_email_field().query::<crate::op::Eq, _>(),
                &email,
                DeclaredContext::default(),
            )
            .await
            .expect("the field answers Eq");
            let today = keyset
                .run(
                    crate::target::Index::<String>::query_operation::<_, Borrowed>(&Equality)
                        .under(label("users/email")),
                    &email,
                    DeclaredContext::default(),
                )
                .await
                .expect("today's query operation");

            assert_eq!(term, today, "the query term should be today's");
        }

        // These do not compile:
        //
        //     ciphertext().query::<crate::op::Eq, _>()
        //     error[E0277]: `Ciphertext: Answers<Eq, _>` is not satisfied
        //
        //     the_email_field().query::<crate::op::Lt, _>()
        //     error[E0277]: `…: Answers<Lt, _>` is not satisfied
        //
        //     equality().zip(equality()).query::<crate::op::Eq, _>()
        //     error[E0284]: type annotations needed: both sides answer `Eq`

        /// The plaintext a stored record opens to, as a Rust type.
        #[derive(Debug, PartialEq, vitaminc_aead::Decrypt)]
        struct OpenedUser {
            email: String,
            age: u32,
        }

        #[tokio::test]
        async fn the_declaration_opens_the_record_into_a_struct() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let record: EncryptedUser = (&user())
                .encrypt_into(&keyset, DeclaredContext::default())
                .await
                .expect("the declaration encrypts");

            let opened: OpenedUser = open(
                &cipher,
                &the_two_way_declaration(),
                record,
                DeclaredContext::default(),
            )
            .await
            .expect("the declaration opens the record");

            assert_eq!(
                opened,
                OpenedUser {
                    email: String::from(EMAIL),
                    age: 36
                },
                "the record should come back as its plaintext"
            );
        }

        #[tokio::test]
        async fn the_declaration_opens_the_record_into_a_frame() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let record: EncryptedUser = (&user())
                .encrypt_into(&keyset, DeclaredContext::default())
                .await
                .expect("the declaration encrypts");

            let opened = open_frame(
                &cipher,
                &the_two_way_declaration(),
                record,
                DeclaredContext::default(),
            )
            .await
            .expect("the declaration opens the record");

            let fields: BTreeMap<String, serde_json::Value> =
                recipher_frame::serde::from_slice(opened.frame().as_bytes()).expect("a map");
            assert_eq!(
                fields,
                BTreeMap::from([
                    (String::from("email"), serde_json::json!(EMAIL)),
                    (String::from("age"), serde_json::json!(36)),
                ]),
                "the frame should have each field under its name, and no term"
            );
        }

        #[tokio::test]
        async fn the_declaration_opens_what_todays_combinators_sealed() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let (email, age) = keyset
                .run(todays_combinators(), &user(), DeclaredContext::default())
                .await
                .expect("today's combinators encrypt");

            let opened: OpenedUser = open(
                &cipher,
                &the_two_way_declaration(),
                EncryptedUser { email, age },
                DeclaredContext::default(),
            )
            .await
            .expect("the declaration opens a record today's combinators sealed");

            assert_eq!(opened.email, EMAIL, "the email should come back unchanged");
            assert_eq!(opened.age, 36, "the age should come back unchanged");
        }

        #[tokio::test]
        async fn a_field_stored_in_another_fields_place_does_not_open() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let record: EncryptedUser = (&user())
                .encrypt_into(&keyset, DeclaredContext::default())
                .await
                .expect("the declaration encrypts");
            // The age's ciphertext where the email's should be.
            let moved = EncryptedUser {
                email: Encrypted {
                    ciphertext: record.age,
                    terms: record.email.terms,
                },
                age: record.email.ciphertext,
            };

            let opened = open_frame(
                &cipher,
                &the_two_way_declaration(),
                moved,
                DeclaredContext::default(),
            )
            .await;

            assert!(
                opened.is_err(),
                "a ciphertext sealed under users/age should not open as users/email"
            );
        }

        /// The same record, as today's combinators declare it.
        fn todays_combinators<'s, K: 'static>(
        ) -> Encryption<'s, User, (Encrypted<EqualityTerm>, StackCipherText), K, DeclaredContext>
        {
            indexed::<String, _, Borrowed, _>(Equality)
                .under(label("users/email"))
                .project(|user: &User| &user.email)
                .zip(
                    crate::target::ciphertext::<u32, _, Borrowed>()
                        .under(label("users/age"))
                        .project(|user: &User| &user.age),
                )
        }

        fn user() -> User {
            User {
                email: String::from(EMAIL),
                age: 36,
            }
        }

        fn frame_of(fields: &[(&'static str, OwnedFrame)]) -> OwnedFrame {
            let fields: BTreeMap<&str, &OwnedFrame> =
                fields.iter().map(|(key, value)| (*key, value)).collect();
            OwnedFrame::of(&fields).expect("a frame")
        }

        fn text(value: &str) -> OwnedFrame {
            OwnedFrame::of(value).expect("a frame")
        }

        fn number(value: u32) -> OwnedFrame {
            OwnedFrame::of(value).expect("a frame")
        }

        /// The same record as a value from a language binding: a frame.
        fn a_frame() -> OwnedFrame {
            frame_of(&[("email", text(EMAIL)), ("age", number(36))])
        }

        fn email_context() -> CallerContext {
            CallerContext::from(label("users/email"))
        }

        fn age_context() -> CallerContext {
            CallerContext::from(label("users/age"))
        }

        #[tokio::test]
        async fn the_term_is_todays_term() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let user = user();

            let record: EncryptedUser = (&user)
                .encrypt_into(&keyset, DeclaredContext::default())
                .await
                .expect("the declaration encrypts");
            let (email, _) = keyset
                .run(todays_combinators(), &user, DeclaredContext::default())
                .await
                .expect("today's combinators encrypt");

            assert_eq!(
                record.email.terms, email.terms,
                "the record's equality term should be today's term"
            );
        }

        #[tokio::test]
        async fn each_way_makes_the_same_requests_under_the_same_contexts() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let user = user();

            let new = (&user).encrypt_into::<EncryptedUser, _>(&keyset, DeclaredContext::default());
            let today = keyset.run(todays_combinators(), &user, DeclaredContext::default());

            assert_eq!(
                new.key_count(),
                today.key_count(),
                "the record should ask for as many keys as today's combinators"
            );
            assert_eq!(
                format!("{:?}", new.context()),
                format!("{:?}", today.context()),
                "the record should report the contexts today's combinators report"
            );
        }

        #[tokio::test]
        async fn todays_decrypt_opens_each_field_under_its_own_context() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let record: EncryptedUser = (&user())
                .encrypt_into(&keyset, DeclaredContext::default())
                .await
                .expect("the declaration encrypts");
            let email = String::decrypt_from_with_context(record.email, &cipher, email_context())
                .await
                .expect("the email opens under users/email");
            let age = u32::decrypt_from_with_context(record.age, &cipher, age_context())
                .await
                .expect("the age opens under users/age");

            assert_eq!(email, EMAIL, "the email should come back unchanged");
            assert_eq!(age, 36, "the age should come back unchanged");
        }

        #[tokio::test]
        async fn a_field_does_not_open_under_another_fields_context() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let record: EncryptedUser = (&user())
                .encrypt_into(&keyset, DeclaredContext::default())
                .await
                .expect("the declaration encrypts");
            let opened =
                String::decrypt_from_with_context(record.email, &cipher, age_context()).await;

            assert!(
                opened.is_err(),
                "the email, sealed under users/email, should not open under users/age"
            );
        }

        #[tokio::test]
        async fn a_frame_from_a_binding_goes_through_the_same_declaration() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let from_struct: EncryptedUser = (&user())
                .encrypt_into(&keyset, DeclaredContext::default())
                .await
                .expect("the struct encrypts");
            let from_frame: EncryptedUser = run(
                &keyset,
                the_declaration(),
                a_frame(),
                DeclaredContext::default(),
            )
            .await
            .expect("the frame encrypts");

            assert_eq!(
                from_frame.email.terms, from_struct.email.terms,
                "a frame and a struct with the same fields should give the same term"
            );
            let age = u32::decrypt_from_with_context(from_frame.age, &cipher, age_context())
                .await
                .expect("the frame's age opens under users/age");
            assert_eq!(age, 36, "the frame's age should come back unchanged");
        }

        #[tokio::test]
        async fn a_frame_with_a_missing_field_is_refused() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let no_age = frame_of(&[("email", text(EMAIL))]);

            let missing = run(
                &keyset,
                the_declaration(),
                no_age,
                DeclaredContext::default(),
            )
            .await;

            assert!(missing.is_err(), "a record with no age should be refused");
        }

        #[tokio::test]
        async fn a_frame_with_an_unknown_field_is_refused() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let with_name = frame_of(&[
                ("email", text(EMAIL)),
                ("age", number(36)),
                ("name", text("Ada")),
            ]);

            let unknown = run(
                &keyset,
                the_declaration(),
                with_name,
                DeclaredContext::default(),
            )
            .await;

            assert!(
                unknown.is_err(),
                "a record with a field the declaration does not name should be refused"
            );
        }

        #[tokio::test]
        async fn fields_that_are_not_a_whole_record_ignore_an_unknown_field() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let with_name = frame_of(&[
                ("email", text(EMAIL)),
                ("age", number(36)),
                ("name", text("Ada")),
            ]);
            // The same fields, with no `record()` at the end.
            let fields = indexed_equality()
                .under(label("users/email"))
                .entry("email")
                .zip(ciphertext().under(label("users/age")).entry("age"));

            let sealed = run(&keyset, fields, with_name, DeclaredContext::default()).await;

            assert!(
                sealed.is_ok(),
                "without `record()`, an entry that no field takes should be ignored"
            );
        }
    }

    mod given_a_target_that_takes_text_only {
        use super::*;

        /// A target that takes text and nothing else. Today's match index
        /// is one: `Index<S> for Match` asks `S: AsRef<str>`.
        #[derive(Debug)]
        struct TextOnly(StackCipherText);

        impl<S: Encrypt + AsRef<str>> EncryptTarget<S> for TextOnly {
            type Context = AeadContext;

            fn declaration() -> impl Declaration<Output = Self, Context = AeadContext> {
                ciphertext().map(TextOnly)
            }

            fn source(plaintext: S) -> impl Encrypt {
                plaintext
            }
        }

        #[tokio::test]
        async fn text_is_encrypted() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let sealed = EMAIL
                .encrypt_into::<TextOnly, _>(&keyset, AeadContext::from(context()))
                .await;

            assert!(
                sealed.is_ok(),
                "text should be encrypted into a text target"
            );
        }

        // A number does not compile:
        //
        //     36u32.encrypt_into::<TextOnly, _>(&keyset, ..)
        //
        // error[E0277]: the trait bound `u32: AsRef<str>` is not satisfied
        //
        // A record whose field is a number does not compile either, when
        // the field's target is `TextOnly`:
        //
        //     field(|user: &User| &user.age)    // `User::age` is a `u32`
        //         .entry("age")
        //         .map(|age| Record { age })    // `Record::age` is a `TextOnly`
        //
        // error[E0277]: the trait bound `u32: AsRef<str>` is not satisfied
    }

    mod given_a_json_document {
        use std::collections::BTreeMap;

        use serde_json::json;

        use super::*;
        use crate::json::JsonPlaintext;

        fn profile() -> serde_json::Value {
            json!({"name": "ada", "tags": ["a", "b"], "age": 36})
        }

        fn label(path: &str) -> NonEmpty<Label> {
            NonEmpty::from(Label::parse(path).expect("a label"))
        }

        fn profile_context() -> CallerContext {
            CallerContext::from(label("users/profile"))
        }

        /// Every text value in `value`, in walk order.
        fn texts(value: &serde_json::Value, out: &mut Vec<String>) {
            match value {
                serde_json::Value::String(text) => out.push(text.clone()),
                serde_json::Value::Array(items) => items.iter().for_each(|item| texts(item, out)),
                serde_json::Value::Object(fields) => {
                    fields.values().for_each(|field| texts(field, out));
                }
                _ => {}
            }
        }

        /// The selectors of the document's selector set, in a fixed order.
        /// A document stores its selectors in a random order.
        fn selectors(document: &JsonDocument) -> Vec<String> {
            let wire = serde_json::to_value(document).expect("a document serializes");
            let mut selectors = Vec::new();
            texts(&wire["q"], &mut selectors);
            selectors.sort();
            selectors
        }

        fn entries(document: &JsonDocument) -> usize {
            let wire = serde_json::to_value(document).expect("a document serializes");
            wire["sv"].as_array().map_or(0, Vec::len)
        }

        async fn todays(keyset: &KeysetCipher<'_, FakeDataKeySource>) -> JsonDocument {
            let value = profile();
            keyset
                .run(
                    crate::target::json_document::<_, Borrowed>(JsonOptions::default()),
                    &value,
                    profile_context(),
                )
                .await
                .expect("today's JSON index seals")
        }

        #[tokio::test]
        async fn the_declaration_gives_todays_selectors_and_entries() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let new = run(
                &keyset,
                json_document(JsonOptions::default()),
                JsonPlaintext::from(profile()),
                profile_context(),
            )
            .await
            .expect("the declaration seals");
            let today = todays(&keyset).await;

            assert_eq!(
                selectors(&new),
                selectors(&today),
                "the document should have today's selectors"
            );
            assert_eq!(
                entries(&new),
                entries(&today),
                "the document should have as many entries as today's"
            );
            // name, tags, tags[0], tags[1], age, and the root: the document is
            // stored as its tree of entries, and not as one ciphertext.
            assert_eq!(
                entries(&new),
                6,
                "the document should have an entry for the root and for each node"
            );
        }

        #[tokio::test]
        async fn todays_decrypt_opens_the_document() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();

            let sealed = run(
                &keyset,
                json_document(JsonOptions::default()),
                JsonPlaintext::from(profile()),
                profile_context(),
            )
            .await
            .expect("the declaration seals");
            let opened =
                JsonPlaintext::decrypt_from_with_context(sealed, &cipher, profile_context())
                    .await
                    .expect("today's decrypt opens it");

            assert_eq!(
                opened.value(),
                &profile(),
                "the document should come back unchanged"
            );
        }

        /// The same profile as a Rust struct, walked as a map of its fields.
        struct Profile {
            name: String,
            tags: Vec<String>,
            age: u32,
        }

        impl Encrypt for &Profile {
            fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
                let mut map = sink.map(Some(3))?;
                (&self.name).visit(map.entry("name")?)?;
                (&self.tags).visit(map.entry("tags")?)?;
                (&self.age).visit(map.entry("age")?)?;
                map.end()
            }
        }

        #[tokio::test]
        async fn a_struct_walked_as_a_map_is_todays_document() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let profile_struct = Profile {
                name: String::from("ada"),
                tags: vec![String::from("a"), String::from("b")],
                age: 36,
            };

            let new = run(
                &keyset,
                json_document(JsonOptions::default()),
                &profile_struct,
                profile_context(),
            )
            .await
            .expect("the declaration seals a struct");
            let today = todays(&keyset).await;

            assert_eq!(
                selectors(&new),
                selectors(&today),
                "a struct should have the selectors of the same document as JSON"
            );
            assert_eq!(
                entries(&new),
                6,
                "the root and each node should have an entry"
            );
            let opened = JsonPlaintext::decrypt_from_with_context(new, &cipher, profile_context())
                .await
                .expect("today's decrypt opens it");
            assert_eq!(
                opened.value(),
                &profile(),
                "the struct should come back as the same document"
            );
        }

        #[tokio::test]
        async fn a_map_from_a_binding_is_todays_document() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            // The profile as a map of frames, and not as JSON text.
            let tags = vec![String::from("a"), String::from("b")];
            let fields = BTreeMap::from([
                ("name", OwnedFrame::of("ada").expect("a frame")),
                ("tags", OwnedFrame::of(&tags).expect("a frame")),
                ("age", OwnedFrame::of(36u32).expect("a frame")),
            ]);
            let map = OwnedFrame::of(&fields).expect("a frame");

            let new = run(
                &keyset,
                json_document(JsonOptions::default()),
                map,
                profile_context(),
            )
            .await
            .expect("the declaration seals a map");
            let today = todays(&keyset).await;

            assert_eq!(
                selectors(&new),
                selectors(&today),
                "a map should have the selectors of the same document as JSON"
            );
        }

        #[tokio::test]
        async fn a_json_field_of_a_record_from_a_frame_is_todays_document() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            // A record as a binding sends it: the profile is JSON text.
            let fields = BTreeMap::from([
                ("email", OwnedFrame::of(EMAIL).expect("a frame")),
                (
                    "profile",
                    OwnedFrame::of(profile().to_string().as_str()).expect("a frame"),
                ),
            ]);
            let row = OwnedFrame::of(&fields).expect("a frame");
            let declaration = indexed_equality()
                .under(label("users/email"))
                .entry("email")
                .zip(
                    json_document(JsonOptions::default())
                        .under(label("users/profile"))
                        .entry("profile"),
                )
                .record();

            let (email, document) = run(&keyset, declaration, row, DeclaredContext::default())
                .await
                .expect("the record seals");
            let today = todays(&keyset).await;

            assert_eq!(
                selectors(&document),
                selectors(&today),
                "the field's document should have today's selectors"
            );
            let opened =
                JsonPlaintext::decrypt_from_with_context(document, &cipher, profile_context())
                    .await
                    .expect("today's decrypt opens the field's document");
            assert_eq!(
                opened.value(),
                &profile(),
                "the field's document should come back unchanged"
            );
            let opened = String::decrypt_from_with_context(
                email,
                &cipher,
                CallerContext::from(label("users/email")),
            )
            .await
            .expect("the email beside it opens");
            assert_eq!(opened, EMAIL, "the email should come back unchanged");
        }
    }

    mod given_a_value_that_is_not_one_scalar {
        use super::*;

        #[tokio::test]
        async fn the_equality_term_is_refused_as_today() {
            let cipher = a_cipher().await;
            let keyset = cipher.default_keyset();
            let list = vec![String::from("a"), String::from("b")];

            let new = (&list)
                .encrypt_into::<Encrypted<EqualityTerm>, _>(&keyset, context())
                .await;
            let today = keyset
                .run(
                    indexed::<Vec<String>, _, Borrowed, _>(Equality),
                    &list,
                    context(),
                )
                .await;

            assert!(
                new.is_err(),
                "a list has no equality term, so the declaration should refuse it"
            );
            assert!(
                today.is_err(),
                "a list has no equality term, so today's combinators should refuse it"
            );
        }
    }
}
