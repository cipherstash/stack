//! SPIKE, not for merging. The decrypt half of a declaration.
//!
//! A [`Declaration`] says how a value becomes a target. [`Open`] is a second
//! trait on the same declaration: it says how that target is opened again.
//! So one declaration serves encrypt and decrypt, and a record is declared
//! once.
//!
//! Opening is the encrypt steps in reverse:
//!
//! 1. The stored target is taken apart under the one context
//!    ([`Open::retrieve`]). Each sealed tree gives its key requests. Nothing
//!    is opened yet, and no key has arrived.
//! 2. With the keys, each tree is opened and its plaintext is walked into a
//!    sink ([`Open::open_into`]). The sink is the plaintext's own: a frame
//!    writer for a language binding, or the sink of a Rust type.
//!
//! So the plaintext goes from the opened leaves straight to where it is
//! kept. A record's fields are written as the entries of one map
//! ([`Open::open_entries`]), and no field is copied into a value of its
//! own first.
//!
//! Every adapter that only arranges or names things opens what it stored:
//! `zip`, `accepting`, `under`, `entry`, `record`, `under_field`,
//! `context_from`, `Option` and [`Fields`]. `map` and `try_map` do not: a
//! function has no inverse. [`Declaration::convert`] is `map` with the
//! inverse beside it, for a target that has to open.

use stack_kms::DataKey;
use vitaminc_aead::frame::{FrameWriter, OwnedFrame};
use vitaminc_aead::plaintext::{MapSink, Sink};
use vitaminc_aead::{Context, ContextPiece, Decrypt, IntoAad as _, IntoContext as _};
use vitaminc_protected::Buffer;

use super::{
    Accepting, Ciphertext, Clear, ContextFrom, Convert, Declaration, Entry, EqualityOf, Fields,
    Record, RecordContext, Under, UnderField, Zip,
};
use crate::cipher::open_leaves;
use crate::dynamic::IntoLabel as _;
use crate::sem::EqualityTerm;
use crate::target::core::retrieve_requests;
use crate::target::{AeadContext, CallerContext, CipherRef, DeclaredContext, Pending, Request};
use crate::{Descriptor, Error, Label, NonEmpty, StackCipherText};
use stack_kms::MaybeSend;

/// A sink refused the plaintext, or the stored value has another shape
/// than the declaration. The spike keeps one error for both.
fn refused<E>(_: E) -> Error {
    Error::Aead
}

/// What taking a stored target apart gives the call: the key requests, and
/// the context of each sealed tree, which the pending call reports.
#[derive(Default)]
pub(crate) struct Retrieval {
    requests: Vec<Request>,
    contexts: Vec<(ContextPiece<'static>, ContextPiece<'static>)>,
}

/// The decrypt half of a declaration: how what it stored is opened again.
pub(crate) trait Open: Declaration {
    /// What is kept between the key request and the opening: the sealed
    /// trees, each with the AAD it opens under.
    type Sealed: MaybeSend + 'static;

    /// Take `stored` apart under `context`. Add the key requests and the
    /// context of every sealed tree to `retrieval`, and return what to open
    /// when the keys arrive. Nothing is opened here.
    fn retrieve(
        &self,
        stored: Self::Output,
        context: Self::Context,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error>;

    /// Whether `sealed` has a plaintext to give. A term has none.
    fn opens(sealed: &Self::Sealed) -> bool;

    /// Open `sealed` with the next of `keys`, in the order
    /// [`retrieve`](Self::retrieve) asked for them, and walk the plaintext
    /// into `sink` as one value.
    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error>;

    /// The same, for the fields of a record: each plaintext is walked into
    /// its entry of `map`, which is already open.
    fn open_entries<M: MapSink, I: Iterator<Item = DataKey>>(
        _sealed: Self::Sealed,
        _keys: &mut I,
        _map: &mut M,
    ) -> Result<(), Error> {
        // A value that is not a field of a record has no entry to write.
        Err(Error::Aead)
    }
}

/// Take `stored` apart and make the one key request, then hand the keys to
/// `open`.
fn opening<'a, D, T, K, F>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    declaration: &D,
    stored: D::Output,
    context: D::Context,
    open: F,
) -> Pending<'a, T, K>
where
    D: Open,
    T: 'a,
    F: FnOnce(D::Sealed, &mut dyn Iterator<Item = DataKey>) -> Result<T, Error> + MaybeSend + 'a,
{
    let cipher_ref: CipherRef<'a, K> = cipher_ref.into();
    let mut retrieval = Retrieval::default();
    let sealed = match declaration.retrieve(stored, context, &mut retrieval) {
        Ok(sealed) => sealed,
        Err(error) => return Pending::failed(cipher_ref, error),
    };
    let pending = Pending::request(cipher_ref, retrieval.requests, move |responses| {
        let mut keys = responses.drain_retrieved();
        let opened = open(sealed, &mut keys)?;
        // A key left over means the requests and the trees disagree.
        match keys.next() {
            Some(_) => Err(Error::ResponseShape),
            None => Ok(opened),
        }
    });
    retrieval
        .contexts
        .into_iter()
        .fold(pending, |pending, (query, stored)| {
            pending.under_context(query, stored)
        })
}

/// Open `stored` into a `T`, as `declaration` says: one key request, then
/// one pass that opens every leaf and walks it into `T`'s own sink.
pub(crate) fn open<'a, D, T, K>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    declaration: &D,
    stored: D::Output,
    context: D::Context,
) -> Pending<'a, T, K>
where
    D: Open,
    T: Decrypt + MaybeSend + 'a,
{
    opening(
        cipher_ref,
        declaration,
        stored,
        context,
        |sealed, mut keys| D::open_into(sealed, &mut keys, T::sink()),
    )
}

/// Open `stored` into a frame, for a language binding: one key request,
/// then one pass that opens every leaf and writes it to the frame.
pub(crate) fn open_frame<'a, D, K>(
    cipher_ref: impl Into<CipherRef<'a, K>>,
    declaration: &D,
    stored: D::Output,
    context: D::Context,
) -> Pending<'a, OwnedFrame, K>
where
    D: Open,
{
    opening(
        cipher_ref,
        declaration,
        stored,
        context,
        |sealed, mut keys| {
            let mut out = Buffer::new();
            D::open_into(sealed, &mut keys, FrameWriter::new(&mut out))?;
            OwnedFrame::from_buffer(out).map_err(refused)
        },
    )
}

// =============================================================================
// The operations
// =============================================================================

/// A ciphertext opens to the value that was sealed.
impl Open for Ciphertext {
    type Sealed = (StackCipherText, Context<'static>);

    fn retrieve(
        &self,
        stored: StackCipherText,
        context: AeadContext,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        let context = context.sealable()?.into_context();
        let descriptor = Descriptor::from_piece(&context);
        descriptor.check()?;
        retrieval
            .requests
            .extend(retrieve_requests(&stored, &descriptor));
        let piece = context.clone().into_owned();
        retrieval.contexts.push((piece.clone(), piece));
        Ok((stored, context.into_aad().into_owned()))
    }

    fn opens(_: &Self::Sealed) -> bool {
        true
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        (tree, aad): Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        let opened = open_leaves(tree, &aad, keys)?;
        vitaminc_aead::walk(opened, sink).map_err(refused)
    }
}

/// A term is one-way: it stores nothing that opens.
impl Open for EqualityOf {
    type Sealed = ();

    fn retrieve(&self, _: EqualityTerm, _: CallerContext, _: &mut Retrieval) -> Result<(), Error> {
        Ok(())
    }

    fn opens(_: &()) -> bool {
        false
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        (): (),
        _: &mut I,
        _: S,
    ) -> Result<S::Ok, Error> {
        Err(Error::Aead)
    }
}

/// A value kept in the clear is given back as it is.
impl<C: Clone + 'static> Open for Clear<C> {
    type Sealed = OwnedFrame;

    fn retrieve(&self, stored: OwnedFrame, _: C, _: &mut Retrieval) -> Result<OwnedFrame, Error> {
        Ok(stored)
    }

    fn opens(_: &OwnedFrame) -> bool {
        true
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        stored: OwnedFrame,
        _: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        vitaminc_aead::Encrypt::visit(&stored, sink).map_err(refused)
    }
}

// =============================================================================
// The adapters
// =============================================================================

/// As one value, a pair opens the side that has a plaintext: a ciphertext
/// beside its term opens the ciphertext. As the fields of a record, both
/// sides write their entries.
impl<A, B> Open for Zip<A, B>
where
    A: Open,
    B: Open<Context = A::Context>,
{
    type Sealed = (A::Sealed, B::Sealed);

    fn retrieve(
        &self,
        stored: Self::Output,
        context: Self::Context,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        Ok((
            self.0.retrieve(stored.0, context.clone(), retrieval)?,
            self.1.retrieve(stored.1, context, retrieval)?,
        ))
    }

    fn opens(sealed: &Self::Sealed) -> bool {
        A::opens(&sealed.0) || B::opens(&sealed.1)
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        match A::opens(&sealed.0) {
            true => A::open_into(sealed.0, keys, sink),
            false => B::open_into(sealed.1, keys, sink),
        }
    }

    fn open_entries<M: MapSink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        map: &mut M,
    ) -> Result<(), Error> {
        A::open_entries(sealed.0, keys, map)?;
        B::open_entries(sealed.1, keys, map)
    }
}

/// A converted declaration opens what the inverse gives back.
impl<A, U, F, G> Open for Convert<A, F, G>
where
    A: Open,
    U: MaybeSend + 'static,
    F: FnOnce(A::Output) -> U + MaybeSend + 'static,
    G: Fn(U) -> A::Output,
{
    type Sealed = A::Sealed;

    fn retrieve(
        &self,
        stored: U,
        context: Self::Context,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        self.0.retrieve((self.2)(stored), context, retrieval)
    }

    fn opens(sealed: &Self::Sealed) -> bool {
        A::opens(sealed)
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        A::open_into(sealed, keys, sink)
    }

    fn open_entries<M: MapSink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        map: &mut M,
    ) -> Result<(), Error> {
        A::open_entries(sealed, keys, map)
    }
}

impl<A, C> Open for Accepting<A, C>
where
    A: Open,
    C: Into<A::Context> + Clone + 'static,
{
    type Sealed = A::Sealed;

    fn retrieve(
        &self,
        stored: Self::Output,
        context: C,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        self.0.retrieve(stored, context.into(), retrieval)
    }

    fn opens(sealed: &Self::Sealed) -> bool {
        A::opens(sealed)
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        A::open_into(sealed, keys, sink)
    }

    fn open_entries<M: MapSink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        map: &mut M,
    ) -> Result<(), Error> {
        A::open_entries(sealed, keys, map)
    }
}

impl<A> Open for Under<A>
where
    A: Open,
    A::Context: From<CallerContext>,
{
    type Sealed = A::Sealed;

    fn retrieve(
        &self,
        stored: Self::Output,
        context: DeclaredContext,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        let context = context.checked_under(self.1.clone())?;
        self.0.retrieve(stored, context.into(), retrieval)
    }

    fn opens(sealed: &Self::Sealed) -> bool {
        A::opens(sealed)
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        A::open_into(sealed, keys, sink)
    }

    fn open_entries<M: MapSink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        map: &mut M,
    ) -> Result<(), Error> {
        A::open_entries(sealed, keys, map)
    }
}

impl<A> Open for UnderField<A>
where
    A: Open,
    A::Context: From<CallerContext>,
{
    type Sealed = A::Sealed;

    fn retrieve(
        &self,
        stored: Self::Output,
        context: RecordContext,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        let label = Label::new(context.base.segments().chain([&*self.1])).map_err(refused)?;
        let context = context.declared.checked_under(NonEmpty::from(label))?;
        self.0.retrieve(stored, context.into(), retrieval)
    }

    fn opens(sealed: &Self::Sealed) -> bool {
        A::opens(sealed)
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        A::open_into(sealed, keys, sink)
    }

    fn open_entries<M: MapSink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        map: &mut M,
    ) -> Result<(), Error> {
        A::open_entries(sealed, keys, map)
    }
}

/// An entry opens its value into the entry of that name.
impl<A: Open> Open for Entry<A> {
    type Sealed = (String, A::Sealed);

    fn retrieve(
        &self,
        stored: Self::Output,
        context: Self::Context,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        Ok((
            self.1.clone().into_owned(),
            self.0.retrieve(stored, context, retrieval)?,
        ))
    }

    fn opens((_, sealed): &Self::Sealed) -> bool {
        A::opens(sealed)
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        let mut map = sink.map(Some(1)).map_err(refused)?;
        Self::open_entries(sealed, keys, &mut map)?;
        map.end().map_err(refused)
    }

    fn open_entries<M: MapSink, I: Iterator<Item = DataKey>>(
        (key, sealed): Self::Sealed,
        keys: &mut I,
        map: &mut M,
    ) -> Result<(), Error> {
        // A field with nothing to open, such as one that is a term alone,
        // has no entry in the plaintext.
        if !A::opens(&sealed) {
            return Ok(());
        }
        A::open_into(sealed, keys, map.entry(&key).map_err(refused)?).map(|_| ())
    }
}

/// A record opens to one map, with an entry for each field.
impl<A> Open for Record<A>
where
    A: Open,
    A::Staged: super::FieldsSeen,
{
    type Sealed = A::Sealed;

    fn retrieve(
        &self,
        stored: Self::Output,
        context: Self::Context,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        self.0.retrieve(stored, context, retrieval)
    }

    fn opens(sealed: &Self::Sealed) -> bool {
        A::opens(sealed)
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        let mut map = sink.map(None).map_err(refused)?;
        A::open_entries(sealed, keys, &mut map)?;
        map.end().map_err(refused)
    }
}

/// A declaration that is not there stored nothing.
impl<A: Open> Open for Option<A> {
    type Sealed = Option<A::Sealed>;

    fn retrieve(
        &self,
        stored: Self::Output,
        context: Self::Context,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        match (self, stored) {
            (Some(declaration), Some(stored)) => {
                declaration.retrieve(stored, context, retrieval).map(Some)
            }
            (None, None) => Ok(None),
            // What is stored is not what the declaration stores.
            _ => Err(Error::Aead),
        }
    }

    fn opens(sealed: &Self::Sealed) -> bool {
        sealed.as_ref().is_some_and(A::opens)
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        match sealed {
            Some(sealed) => A::open_into(sealed, keys, sink),
            None => Err(Error::Aead),
        }
    }
}

/// The fields of a record open in their own order, each into its entry.
impl<A: Open> Open for Fields<A> {
    type Sealed = Vec<<Entry<A> as Open>::Sealed>;

    fn retrieve(
        &self,
        stored: Self::Output,
        context: Self::Context,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        if stored.len() != self.0.len() {
            return Err(Error::Aead);
        }
        self.0
            .iter()
            .zip(stored)
            .map(|(entry, stored)| entry.retrieve(stored, context.clone(), retrieval))
            .collect()
    }

    fn opens(sealed: &Self::Sealed) -> bool {
        sealed.iter().any(<Entry<A> as Open>::opens)
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        let mut map = sink.map(Some(sealed.len())).map_err(refused)?;
        Self::open_entries(sealed, keys, &mut map)?;
        map.end().map_err(refused)
    }

    fn open_entries<M: MapSink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        map: &mut M,
    ) -> Result<(), Error> {
        sealed
            .into_iter()
            .try_for_each(|entry| <Entry<A> as Open>::open_entries(entry, keys, map))
    }
}

/// The context field is in the clear, so it is read before any key is
/// asked for, and the fields' contexts come from it. It is written back as
/// an entry of the record.
impl<A> Open for ContextFrom<A>
where
    A: Open<Context = RecordContext>,
{
    type Sealed = (A::Sealed, <Entry<Clear<()>> as Open>::Sealed);

    fn retrieve(
        &self,
        (fields, context_field): Self::Output,
        context: DeclaredContext,
        retrieval: &mut Retrieval,
    ) -> Result<Self::Sealed, Error> {
        let base = (&context_field).into_label().map_err(refused)?;
        let context = RecordContext {
            declared: context,
            base,
        };
        Ok((
            self.0.retrieve(fields, context, retrieval)?,
            self.1.retrieve(context_field, (), retrieval)?,
        ))
    }

    fn opens(_: &Self::Sealed) -> bool {
        true
    }

    fn open_into<S: Sink, I: Iterator<Item = DataKey>>(
        sealed: Self::Sealed,
        keys: &mut I,
        sink: S,
    ) -> Result<S::Ok, Error> {
        let mut map = sink.map(None).map_err(refused)?;
        Self::open_entries(sealed, keys, &mut map)?;
        map.end().map_err(refused)
    }

    fn open_entries<M: MapSink, I: Iterator<Item = DataKey>>(
        (fields, context_field): Self::Sealed,
        keys: &mut I,
        map: &mut M,
    ) -> Result<(), Error> {
        A::open_entries(fields, keys, map)?;
        <Entry<Clear<()>> as Open>::open_entries(context_field, keys, map)
    }
}
