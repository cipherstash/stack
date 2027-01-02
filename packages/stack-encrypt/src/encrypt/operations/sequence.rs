//! [`sequence()`]: encrypt many values in one call, such as many rows of a
//! table.
//!
//! The value is a sequence: a value with elements, such as a `Vec`. One
//! declaration, given to [`each`](Sequence::each), encrypts every element.
//!
//! A `sequence()` is an operation: it starts a declaration, as
//! [`ciphertext()`](crate::encrypt::ciphertext) does. A `sequence()`
//! differs from a `ciphertext()` in two ways:
//!
//! - A `sequence()` writes no output of its own. Each element of the
//!   encrypted value is what the declaration given to `each(..)` writes
//!   for that element.
//! - A `sequence()` adds nothing to the context. So a `sequence()` is not
//!   an adapter, as [`path`](crate::encrypt::Declaration::path) is.

use recipher_aead::plaintext::{
    Checked, IntoSlot, Location, SeqOnly, SeqSink, Shape, Sink, Step, TakesSeq,
};
use recipher_aead::{Decrypt, EncryptError, EncryptSeq, Node, Plaintext, Refusal, Unencryptable};
use zeroize::Zeroize;

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::{
    DecryptFold, DecryptionDeclaration, Decrypts, ExpectsBind, ExpectsPartition, WalkOpened,
};
use crate::encrypt::child_sink::ChildSink;
use crate::encrypt::operations::OrderIndex;
use crate::encrypt::record::{FieldContext, Has, TakesTheBind, TakesThePartition};
use crate::encrypt::traits::StageError;
use crate::encrypt::StatedKind;
use crate::encrypt::{
    outputs, Bind, Ciphertext, Declaration, EncryptFold, EncryptionDeclaration, Encrypts,
    FieldDeclaration, IndexDeclaration, Indexed, Partition, Passthrough, Path, PathLabelling,
    Record, WalkError, WithField,
};
use crate::index::json::JsonTree;
use crate::target::Equality;
use crate::{CipherText, ContextPiece, KeysetCipher, Pending, Protected, StackCipherText};

/// What [`sequence()`] returns: a sequence declaration that is not
/// complete yet.
///
/// A `Sequence` has no declaration for its elements, so a `Sequence`
/// encrypts nothing. Call [`each`](Self::each) to give it one.
#[derive(Clone, Copy)]
pub struct Sequence;

/// Encrypt many values in one call, such as many rows of a table.
///
/// The value is a sequence: a value with elements, such as a `Vec`. The
/// declaration given to [`each`](Sequence::each) encrypts every element.
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, sequence, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, CipherText, StackCipher};
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
///
/// // The context of each tag is `(users, tags)`.
/// let tags = || sequence().each(ciphertext().path(segment!("users")).path(segment!("tags")));
///
/// // One key request, for the two tags.
/// let encrypted = tags()
///     .encrypt(vec!["admin", "staff"], &cipher.default_keyset())
///     .await?;
///
/// // The encrypted value is a sequence. Each element is what the
/// // ciphertext returns for one tag: a map with the sealed tag under `c`.
/// assert!(matches!(&encrypted, CipherText::Sequence(elements) if elements.len() == 2));
///
/// let opened: Vec<String> = tags().decrypt(encrypted, &cipher).await?;
/// assert_eq!(opened, ["admin", "staff"]);
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// # An iterator
///
/// A `sequence()` encrypts the items of an iterator when the iterator is
/// wrapped in a [`Seq`](crate::Seq). Each item is one element, in the
/// order of the iterator. So the caller needs no `collect` first:
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, sequence, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, Seq, StackCipher};
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
///
/// let tags = || sequence().each(ciphertext().path(segment!("users")).path(segment!("tags")));
///
/// // The rows as they are read, with the tags in any case.
/// let rows = ["Admin", "STAFF"];
///
/// // Each tag in lower case, with no `Vec` in between.
/// let encrypted = tags()
///     .encrypt(Seq(rows.iter().map(|tag| tag.to_lowercase())), &cipher.default_keyset())
///     .await?;
///
/// let opened: Vec<String> = tags().decrypt(encrypted, &cipher).await?;
/// assert_eq!(opened, ["admin", "staff"]);
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// The encrypted value has the form that a `Vec` of the same items gives.
/// A bare iterator is not a sequence, so a `sequence()` does not take one. The
/// docs of [`Seq`](crate::Seq) say why, and what happens to the items when
/// the call refuses an element.
///
/// # The context of an element
///
/// A `sequence()` has no context of its own. Each element is encrypted
/// under the context of the declaration given to `each(..)`. So
/// `.path(..)`, `.partition(..)`, and `.bind(..)` do not compile on a
/// `sequence()`:
///
/// ```compile_fail,E0277
/// use stack_encrypt::encrypt::{ciphertext, sequence, Declaration as _};
/// use stack_encrypt::segment;
///
/// // The path goes on the declaration given to `each(..)`.
/// let tags = sequence()
///     .each(ciphertext().path(segment!("tags")))
///     .path(segment!("users"));
/// ```
///
/// When the declaration given to `each(..)` takes a
/// [`given`](crate::context::given()) partition or bind, the caller gives
/// the value once, with the call. Every element then has that value.
///
/// # Each element is stored alone
///
/// A sequence is many values in one call, such as many rows of a table.
/// The call seals each element alone, as a single value. The declaration
/// given to `each(..)` then opens one element without the others.
///
/// So nothing in the encrypted value is about the sequence itself. An
/// element is not tied to its position, to the other elements, or to this
/// sequence. An empty sequence has no element, and no marker in it.
///
/// Anyone who can write the stored values can do these things, and
/// decryption reports no error:
///
/// - reorder the elements;
/// - remove one element, or every element;
/// - repeat an element;
/// - move an element to another sequence that has the same context, or to
///   a single value that has the same context.
///
/// No stored sequence or map has its order, its length, or its members
/// authenticated. Stored values are the rows and the columns of a
/// database. A query returns rows in any order, and often returns only
/// some of them.
///
/// A `sequence()` stores each element as a value of its own, with no
/// container. So two things differ from a tree that is sealed as one
/// value. An element is a single value, and not a sequence element. An
/// empty sequence has no sealed marker.
///
/// To tie every element to one row, add a bind to the declaration given
/// to `each(..)`, such as the ID of the row. An element then does not open
/// under the ID of another row. A bind does not tie an element to its
/// position.
///
/// A sequence never binds positions. A caller who needs a sequence
/// authenticated as a whole, with its order and its length, will ask for
/// that with a wrapper type. That type does not exist yet. Until it does,
/// put the position or the count in the value of each element.
///
/// # The error for one element
///
/// When a `sequence()` is the whole declaration, and refuses an element
/// for its shape, the error names the row.
/// [`row`](crate::error::refusal::Error::row) returns the position of the
/// element, counted from 0.
/// [`location`](crate::error::refusal::Error::location) returns the location inside
/// the row, such as the field of a record and an element of that field.
///
/// When a `sequence()` is a field, or an element of another sequence, the
/// location names the element. The first element of the field `tags` is at
/// `["tags", 0]`. The position of an element is in the error
/// only. It is not bound in what is sealed.
///
/// # The typed output
///
/// With [`typed()`](crate::encrypt::EncryptCall::typed), a sequence
/// returns a `Vec` with the typed output of each element, in the order of
/// the elements. A sequence states nothing, so nothing is stored around
/// the `Vec`. What the declaration given to `each(..)` states is stored
/// with each element. In a batch of records, `sequence().each(record()..)`,
/// each row has the labels of the record once: see
/// [the typed output of a record](crate::encrypt::record()#the-typed-output).
///
/// The declaration given to `each(..)` states its plaintext with
/// [`of`](crate::encrypt::Ciphertext::of), as one value does. Under
/// `of::<T>()`, a null element is refused with
/// [`Reason::FieldType`](crate::error::refusal::Reason::FieldType), before
/// any key is requested. A sequence of
/// [`passthrough()`](crate::encrypt::passthrough()) or of
/// [`json_tree()`](crate::encrypt::json_tree()) with no `of` has no typed
/// output.
///
/// # Where a `sequence()` can be used
///
/// | Location | Example |
/// |---|---|
/// | The whole value: many values of one kind | `sequence().each(ciphertext().path(segment!("tags")))` |
/// | A batch of records: many rows | `sequence().each(record().path(..).field(..))` |
/// | A field of a record: a sequence in one column | `record().path(..).field("tags", sequence().each(ciphertext().path(segment!("tags"))))` |
///
/// When a `sequence()` is a field of a record, the declaration given to
/// `each(..)` follows the rules of a field. See [`FieldDeclaration`].
///
/// A `sequence()` takes no [`index`](Declaration::index): the index goes on
/// the ciphertext inside `each(..)`. A [query](Declaration::query) is not
/// the declaration of an element: a query takes one value. See
/// [`ElementDeclaration`].
//
// For maintainers: two decision records give the reasons for the rule in
// "Each element is stored alone". A doc comment must not name a record, so
// the paths are here:
//
// - `packages/stack-encrypt/docs/adr/0010-what-a-stored-value-authenticates.md`
// - `packages/recipher-aead/docs/adr/0002-leaves-are-authenticated-container-membership-and-order-are-not.md`
pub fn sequence() -> Sequence {
    Sequence
}

impl Sequence {
    /// Set `each` as the declaration that encrypts every element.
    ///
    /// The value to encrypt is a sequence, such as a `Vec`. `each` reads
    /// and encrypts one element at a time. The encrypted value is a
    /// sequence too: each element of it is what `each` returns for that
    /// element.
    ///
    /// `each` takes every declaration but a
    /// [query](crate::encrypt::Declaration::query). See
    /// [`ElementDeclaration`].
    pub fn each<D>(self, each: D) -> Each<D>
    where
        D: ElementDeclaration,
    {
        Each(each)
    }
}

/// A declaration that [`each`](Sequence::each) takes: the declaration of
/// each element of a sequence.
///
/// Every declaration has this trait but a
/// [query](crate::encrypt::Declaration::query). A query takes one value,
/// and the compiler checks the type of that value against the index
/// ([`Supports`](crate::op::Supports)). The compiler does not check the
/// type of each element of a sequence. So a query is not the declaration
/// of an element, and `sequence().each(..)` of a query does not compile:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, equality, sequence, Declaration as _};
/// use stack_encrypt::{op, segment};
///
/// let tag = ciphertext().index(equality()).path(segment!("tags"));
/// let queries = sequence().each(tag.query::<op::Eq>());
/// ```
///
/// Make one query for each value.
///
/// A function that returns a declaration as `impl EncryptionDeclaration`
/// names this trait too, when the declaration is given to `each(..)`:
///
/// ```
/// use stack_encrypt::encrypt::{
///     ciphertext, sequence, Declaration as _, ElementDeclaration, EncryptionDeclaration,
///     Encrypts,
/// };
/// use stack_encrypt::segment;
///
/// fn tag() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
///        + Encrypts<String>
///        + ElementDeclaration
///        + Clone {
///     ciphertext().path(segment!("users")).path(segment!("tags"))
/// }
///
/// let tags = sequence().each(tag());
/// # let _ = tags;
/// ```
///
/// This trait is a bound of [`each`](Sequence::each). Only this crate
/// implements it. The text of the trait is what the compiler says for a
/// declaration that does not have it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be the declaration of each element of a sequence",
    label = "`each(..)` takes the declaration of one element",
    note = "a query takes one value: make one query for each value",
    note = "a function that returns `impl EncryptionDeclaration` names `ElementDeclaration` too, for `each(..)`"
)]
pub trait ElementDeclaration: Declaration {}

// Each operation but the query is the declaration of an element. A record
// and a sequence are too, with what is inside them.

impl<T: StatedKind> ElementDeclaration for Ciphertext<T> {}

impl<T> ElementDeclaration for Passthrough<T> {}

impl ElementDeclaration for Equality {}

impl<T> ElementDeclaration for JsonTree<T> {}

impl<S, T> ElementDeclaration for OrderIndex<S, T> where Self: Declaration {}

impl ElementDeclaration for Record {}

impl ElementDeclaration for Sequence {}

impl<D> ElementDeclaration for Each<D> where D: ElementDeclaration {}

impl<A, D> ElementDeclaration for WithField<A, D>
where
    A: Declaration,
    D: Declaration,
{
}

// An index and each component of a context keep what the declaration
// inside them is. So a query with a path or a partition is still a query.

impl<A, I> ElementDeclaration for Indexed<A, I>
where
    A: ElementDeclaration,
    I: IndexDeclaration,
{
}

impl<A, P> ElementDeclaration for Path<A, P>
where
    A: ElementDeclaration,
    Path<A, P>: Declaration,
{
}

impl<A, P> ElementDeclaration for Partition<A, P>
where
    A: ElementDeclaration,
    Partition<A, P>: Declaration,
{
}

impl<A, B> ElementDeclaration for Bind<A, B>
where
    A: ElementDeclaration,
    Bind<A, B>: Declaration,
{
}

impl PrivateTrait for Sequence {}

/// A `Sequence` takes no path, no partition, and no bind. The traits for
/// those calls are not implemented for a `Sequence`. So `.path(..)` on a
/// `Sequence` does not compile, and the compiler prints the message of
/// that trait.
impl Declaration for Sequence {
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// A `Sequence` takes no path. With this impl, only one trait refuses the
/// path: [`PathDeclaration`](crate::encrypt::PathDeclaration). So the
/// compiler prints one message.
impl<Segment> PathLabelling<Segment> for Sequence {}

/// A complete sequence declaration: one declaration encrypts every
/// element. [`each`](Sequence::each) returns it.
#[derive(Clone, Copy)]
pub struct Each<D>(pub(crate) D);

impl<D> PrivateTrait for Each<D> {}

/// A `sequence()` takes no value from the caller for itself. The caller
/// gives what the declaration given to `each(..)` takes, once, for every
/// element.
impl<D> Declaration for Each<D>
where
    D: Declaration,
{
    type GivenPartitions = D::GivenPartitions;
    type GivenBinds = D::GivenBinds;

    /// The data form of a sequence, with the data form of the declaration
    /// given to `each(..)`. A sequence adds no context, so that declaration
    /// has the same outer context.
    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic(
        self,
        outer: OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        self.0
            .to_dynamic(outer)
            .map(crate::dynamic::DynamicSequence::of)
            .map(crate::dynamic::DynamicDeclaration::Sequence)
    }
}

/// An `Each` takes no path. With this impl, only one trait refuses the
/// path: [`PathDeclaration`](crate::encrypt::PathDeclaration). So the
/// compiler prints one message.
impl<D, Segment> PathLabelling<Segment> for Each<D> where D: Declaration {}

/// The error for a value that a `sequence()` refuses for `reason`.
fn refused(reason: Unencryptable) -> WalkError {
    EncryptError::Shape(Refusal::new(reason, Location::new(Vec::new())))
}

/// The error for a value that is not a sequence. `found` is the shape of it.
pub(crate) fn not_a_sequence(_found: Shape) -> WalkError {
    refused(Unencryptable::NotASequence)
}

/// The error for the element at `position`, whose sink the source dropped
/// before the sink finished. The location is that element.
fn dropped(position: usize) -> WalkError {
    refused(Unencryptable::DroppedChild).under(Step::Index(position))
}

/// Receives the value that a `sequence()` encrypts. It returns what the
/// sink of each element returns, in the order of the elements.
///
/// A sink is the object that a value is read into. `SequenceSink` takes a
/// sequence, and no other shape. Each element goes to the sink of the
/// declaration given to `each(..)`.
pub struct SequenceSink<'s, D>
where
    D: EncryptFold,
{
    each: &'s D,
}

impl<'s, D> SequenceSink<'s, D>
where
    D: EncryptFold,
{
    /// The sink of a sequence whose elements are declared by `each`.
    pub(crate) fn over(each: &'s D) -> Self {
        Self { each }
    }
}

/// A `sequence()` takes a sequence. `checked()` returns a sink that
/// accepts a value of every shape when the program compiles. When the code
/// runs, that sink refuses every other shape as not a sequence.
impl<D> Sink for SequenceSink<'_, D>
where
    D: EncryptFold,
{
    type Ok = Vec<D::StagedPlaintext>;
    type Error = WalkError;
    type Checked = Checked<Self, SeqOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, not_a_sequence)
    }
}

impl<'s, D> TakesSeq for SequenceSink<'s, D>
where
    D: EncryptFold,
{
    type Seq = SequenceElements<'s, D>;

    fn seq(self, _: Option<usize>) -> Result<SequenceElements<'s, D>, WalkError> {
        Ok(SequenceElements {
            each: self.each,
            slots: Vec::new(),
        })
    }
}

/// Receives the elements of the sequence, one at a time. It has a place for
/// each element, and the sink of the element writes into it. See
/// [`SequenceSink`].
pub struct SequenceElements<'s, D>
where
    D: EncryptFold,
{
    each: &'s D,
    /// What the sink of each element returned, in order. `None` for an
    /// element whose sink has not finished.
    slots: Vec<Option<D::StagedPlaintext>>,
}

impl<D> SequenceElements<'_, D>
where
    D: EncryptFold,
{
    /// Whether the source dropped the sink of the last element before the
    /// sink finished.
    fn dropped_the_last(&self) -> bool {
        matches!(self.slots.last(), Some(None))
    }
}

impl<D> SeqSink for SequenceElements<'_, D>
where
    D: EncryptFold,
{
    type Ok = Vec<D::StagedPlaintext>;
    type Error = WalkError;
    /// The sink of the element writes into the element's slot. A source
    /// drops what the sink of an element returns, so the slot takes it.
    /// Each refusal from the element comes back with the element's
    /// position in front of its location.
    type Element<'e>
        = ChildSink<IntoSlot<<D::Sink<'e> as Sink>::Checked, &'e mut Option<D::StagedPlaintext>>>
    where
        Self: 'e;

    /// The sink of the next element.
    ///
    /// The compiler does not know the shape of an element. So the
    /// declaration given to `each(..)` checks the shape when the code
    /// runs.
    ///
    /// # Errors
    ///
    /// [`Unencryptable::DroppedChild`] when the source dropped the sink of
    /// the element before. The location is that element.
    fn element(&mut self) -> Result<Self::Element<'_>, WalkError> {
        if self.dropped_the_last() {
            return Err(dropped(self.slots.len() - 1));
        }
        self.slots.push(None);
        let position = self.slots.len() - 1;
        Ok(ChildSink::of_element(
            position,
            IntoSlot::new(self.each.sink().checked(), &mut self.slots[position]),
        ))
    }

    /// What the sink of each element returned, in order.
    ///
    /// # Errors
    ///
    /// [`Unencryptable::DroppedChild`] when the source dropped the sink of
    /// the last element before the sink finished. The location is that
    /// element.
    fn end(self) -> Result<Vec<D::StagedPlaintext>, WalkError> {
        match self.slots.iter().position(Option::is_none) {
            Some(position) => Err(dropped(position)),
            None => Ok(self.slots.into_iter().flatten().collect()),
        }
    }
}

impl<D> EncryptFold for Each<D>
where
    D: EncryptFold + Clone,
{
    /// What the call keeps for each element until the call seals it, in
    /// the order of the elements.
    type StagedPlaintext = Vec<D::StagedPlaintext>;
    type Sink<'s>
        = SequenceSink<'s, D>
    where
        Self: 's;

    fn sink(&self) -> SequenceSink<'_, D> {
        SequenceSink::over(&self.0)
    }

    /// Seal every element.
    ///
    /// The method calls `fold_encrypt` of the declaration given to
    /// `each(..)` once for each element, with the same outer context. The
    /// result is a sequence of what each call returns, in the order of the
    /// elements.
    ///
    /// The returned `Pending` has the key requests of every element. So
    /// the call makes one request for them all. When an element fails,
    /// the `Pending` fails with the error of the first such element. No
    /// key is requested.
    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        let Each(each) = self;
        let elements = staged
            .into_iter()
            .map(|staged| each.clone().fold_encrypt(staged, cipher, outer.clone()));
        Pending::collect(cipher, elements).map(CipherText::Sequence)
    }
}

/// A `sequence()` can encrypt when the declaration given to `each(..)`
/// can: every ciphertext in that declaration has a context.
impl<D> EncryptionDeclaration for Each<D> where D: EncryptionDeclaration + Clone {}

/// A `sequence()` encrypts a sequence, such as a `Vec`. The compiler
/// refuses a value of any other shape: `visit_seq` reads the value into a
/// sink that takes a sequence and nothing else.
///
/// The compiler does not check the shape of each element. The declaration
/// given to `each(..)` checks each element when the code runs.
// The compiler reports this impl's own bound, with the text of the trait,
// and does not go on to the bound inside it.
#[diagnostic::do_not_recommend]
impl<D, V> Encrypts<V> for Each<D>
where
    D: EncryptFold + Clone,
    V: EncryptSeq,
{
    /// Walk each row, and return what each row staged.
    ///
    /// The walk reads one element at a time, and stops at the first element
    /// that it refuses. The location of a refusal starts at that element. So
    /// the refusal names the element as its row.
    fn stage(&self, value: V) -> Result<Vec<D::StagedPlaintext>, StageError> {
        value.visit_seq(self.sink()).map_err(StageError::of_batch)
    }
}

/// Build the decrypted sequence from `elements`, in order.
///
/// When there is no element, the result is the marker of an empty
/// sequence, with nothing in the marker. The code that builds the caller's
/// type reads that marker as a sequence with no element.
pub(crate) fn sequence_of(elements: Vec<Node<Plaintext>>) -> Node<Plaintext> {
    match elements.is_empty() {
        true => CipherText::EmptySequence(Protected::new(Vec::new())),
        false => CipherText::Sequence(elements),
    }
}

impl<D> DecryptFold for Each<D>
where
    D: DecryptFold + Clone,
{
    type DecryptPartitions = D::DecryptPartitions;
    type DecryptBinds = D::DecryptBinds;

    /// Open every element.
    ///
    /// The method calls `fold_decrypt` of the declaration given to
    /// `each(..)` once for each element of the encrypted sequence, with the
    /// same outer context. The result is a sequence of the plaintext of
    /// each element, in the order of the elements.
    ///
    /// The returned `Pending` fails, before any key is requested, with:
    ///
    /// - `not_an_array` when the encrypted value is not a sequence;
    /// - the error of the first element that fails.
    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let Each(each) = self;
        outputs::into_elements(encrypted)
            .map(|elements| {
                let opened = elements.into_iter().map(|element| {
                    each.clone()
                        .fold_decrypt(element, cipher.clone(), outer.clone())
                });
                Pending::collect(cipher.clone(), opened).map(sequence_of)
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// A `sequence()` can decrypt when the declaration given to `each(..)`
/// can.
impl<D> DecryptionDeclaration for Each<D> where D: DecryptionDeclaration + Clone {}

/// A `sequence()` decrypts into a type that is built from a sequence,
/// such as a `Vec`.
///
/// The compiler does not check the type of each element. The code that
/// builds the caller's type checks each element when the code runs.
// The compiler reports this impl's own bound, with the text of the trait,
// and does not go on to the bound inside it.
#[diagnostic::do_not_recommend]
impl<D, T> Decrypts<T> for Each<D>
where
    D: DecryptFold + Clone,
    T: Decrypt + Zeroize,
    T::Sink: TakesSeq,
{
    type Opened = WalkOpened;
}

/// A `sequence()` can be a field of a record when the declaration given
/// to `each(..)` can.
impl<D, PathLabel> FieldDeclaration<PathLabel> for Each<D> where D: FieldDeclaration<PathLabel> {}

/// When a field is a `sequence()`, the field's context is the context of
/// the declaration given to `each(..)`. Every element is sealed under that
/// context. So a record refuses two such fields that have one context, as
/// a record refuses two ciphertext fields that have one context.
impl<D> FieldContext for Each<D>
where
    D: FieldContext,
{
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        self.0.field_context(outer)
    }
}

/// A `sequence()` in a record takes the record's partition when the
/// declaration given to `each(..)` does. Every element then has that
/// partition.
impl<D> TakesThePartition<Has> for Each<D> where D: TakesThePartition<Has> {}

/// A `sequence()` in a record takes the record's bind when the
/// declaration given to `each(..)` does. Every element then has that
/// bind.
impl<D> TakesTheBind<Has> for Each<D> where D: TakesTheBind<Has> {}

/// With `expect(..)`, the caller says what the labelled partition must
/// be. The label belongs to the declaration given to `each(..)`. Every
/// element must have the expected value.
impl<D, V> ExpectsPartition<V> for Each<D>
where
    D: ExpectsPartition<V>,
    Each<D>: DecryptFold,
{
    type Expected = D::Expected;
}

/// With `expect(..)`, the caller says what the labelled bind must be.
/// The label belongs to the declaration given to `each(..)`. Every
/// element must have the expected value.
impl<D, V> ExpectsBind<V> for Each<D>
where
    D: ExpectsBind<V>,
    Each<D>: DecryptFold,
{
    type Expected = D::Expected;
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use recipher_aead::plaintext::{AnySink, Step};

    use super::*;
    use crate::encrypt::{ciphertext, passthrough};
    use crate::{segment, Controlled as _, Encrypt, EncryptNull};

    /// A value that is stored in the clear: a passthrough.
    struct InTheClear;

    impl Encrypt for InTheClear {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            7u64.visit(sink.passthrough()?)
        }
    }

    impl EncryptNull for InTheClear {}

    /// Why the `sequence()` refuses `value`, if it does: the reason, and
    /// the location in the value. Each element of the sequence is one
    /// ciphertext.
    fn refusal_of(value: impl Encrypt) -> Option<(Unencryptable, Vec<Step>)> {
        let tags = sequence().each(ciphertext().path(segment!("tags")));
        match value.visit(EncryptFold::sink(&tags).checked()) {
            Err(EncryptError::Shape(refusal)) => {
                Some((refusal.reason(), refusal.location().steps().to_vec()))
            }
            _ => None,
        }
    }

    /// How many elements the `sequence()` keeps after it reads `value`.
    fn staged_by(value: impl Encrypt) -> Option<usize> {
        let values = sequence().each(passthrough());
        value
            .visit(EncryptFold::sink(&values).checked())
            .ok()
            .map(|staged| staged.len())
    }

    mod given_a_sequence {
        use super::*;

        #[test]
        fn takes_the_walk() {
            assert_eq!(
                refusal_of(vec!["admin", "staff"]),
                None,
                "a sequence should be taken"
            );
        }

        #[test]
        fn stages_one_value_for_each_element() {
            assert_eq!(
                staged_by(vec![1u64, 2, 3]),
                Some(3),
                "each element should have a staged value of its own"
            );
        }

        #[test]
        fn stages_nothing_for_a_sequence_with_no_element() {
            assert_eq!(
                staged_by(Vec::<u64>::new()),
                Some(0),
                "a sequence with no element should stage nothing"
            );
        }
    }

    /// What a source does with the sink of one element.
    #[derive(Clone, Copy)]
    enum Odd {
        /// It drops the sink unwritten.
        Dropped,
        /// It gives the sink a sequence.
        Sequence,
    }

    /// A sequence of `len` elements. The element at `row` is `odd`. Every
    /// other element is the value 7.
    struct Rows {
        len: usize,
        row: usize,
        odd: Odd,
    }

    impl Encrypt for Rows {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.visit_seq(sink)
        }
    }

    impl EncryptSeq for Rows {
        fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(Some(self.len))?;
            for row in 0..self.len {
                let element = seq.element()?;
                match (row == self.row, self.odd) {
                    (false, _) => 7u64.visit(element).map(drop)?,
                    (true, Odd::Dropped) => drop(element),
                    (true, Odd::Sequence) => vec![7u64].visit(element).map(drop)?,
                }
            }
            seq.end()
        }
    }

    impl EncryptNull for Rows {}

    mod given_a_walk_that_stopped {
        use super::*;
        use crate::error::refusal::Reason;
        use crate::Error;

        /// The reason and the row of the refusal, when a `sequence()` of
        /// ciphertexts stages `value`.
        fn refused(value: impl EncryptSeq) -> Option<(Option<Reason>, Option<usize>)> {
            let tags = sequence().each(ciphertext().path(segment!("tags")));
            match tags.stage(value).map_err(Error::from) {
                Err(Error::Input(refusal)) => Some((refusal.reason(), refusal.row())),
                _ => None,
            }
        }

        #[test]
        fn is_in_the_row_of_the_element_that_it_refused() {
            let rows = Rows {
                len: 3,
                row: 2,
                odd: Odd::Sequence,
            };

            assert_eq!(
                refused(rows),
                Some((Some(Reason::NotAScalar), Some(2))),
                "the third element is not a scalar, and is the row of the refusal"
            );
        }

        #[test]
        fn is_in_the_row_of_an_element_that_the_source_dropped() {
            assert_eq!(
                refused(Rows {
                    len: 3,
                    row: 1,
                    odd: Odd::Dropped,
                }),
                Some((Some(Reason::Unframeable), Some(1))),
                "the second element was dropped unwritten, and is the row of the refusal"
            );
        }

        #[test]
        fn is_in_the_last_row_when_the_source_dropped_the_last_element() {
            assert_eq!(
                refused(Rows {
                    len: 3,
                    row: 2,
                    odd: Odd::Dropped,
                }),
                Some((Some(Reason::Unframeable), Some(2))),
                "the last element was dropped unwritten, and is the row of the refusal"
            );
        }

        #[test]
        fn is_in_the_row_of_the_outer_element_when_an_inner_sequence_dropped_one() {
            let tags = sequence().each(sequence().each(ciphertext().path(segment!("tags"))));
            let rows = vec![
                Rows {
                    len: 1,
                    row: 1,
                    odd: Odd::Dropped,
                },
                Rows {
                    len: 3,
                    row: 2,
                    odd: Odd::Dropped,
                },
            ];

            let refused = match tags.stage(rows).map_err(Error::from) {
                Err(Error::Input(refusal)) => Some((
                    refusal.reason(),
                    refusal.row(),
                    refusal.location().map(|location| location.steps().to_vec()),
                )),
                _ => None,
            };

            assert_eq!(
                refused,
                Some((
                    Some(Reason::Unframeable),
                    Some(1),
                    Some(vec![Step::Index(2)])
                )),
                "the second sequence dropped its third element: the row is the second, and the location the third"
            );
        }
    }

    mod given_a_value_that_is_not_a_sequence {
        use super::*;

        #[test]
        fn refuses_a_scalar() {
            assert_eq!(
                refusal_of(7u64),
                Some((Unencryptable::NotASequence, Vec::new())),
                "a scalar should be refused as not a sequence"
            );
        }

        #[test]
        fn refuses_a_map() {
            assert_eq!(
                refusal_of(BTreeMap::from([("tag", "admin")])),
                Some((Unencryptable::NotASequence, Vec::new())),
                "a map should be refused as not a sequence"
            );
        }

        #[test]
        fn refuses_a_null() {
            assert_eq!(
                refusal_of(None::<u64>),
                Some((Unencryptable::NotASequence, Vec::new())),
                "a null should be refused as not a sequence"
            );
        }

        #[test]
        fn refuses_a_value_in_the_clear() {
            assert_eq!(
                refusal_of(InTheClear),
                Some((Unencryptable::NotASequence, Vec::new())),
                "a value in the clear should be refused as not a sequence"
            );
        }
    }

    mod given_the_plaintext_of_the_elements {
        use super::*;

        #[test]
        fn is_the_marker_of_an_empty_sequence_when_there_is_none() {
            let opened = sequence_of(Vec::new());

            assert!(
                matches!(&opened, CipherText::EmptySequence(marker) if marker.risky_ref().is_empty()),
                "no element should be the empty marker, which the walk reads as an empty sequence"
            );
        }

        #[test]
        fn is_a_sequence_of_the_elements_when_there_is_one() {
            let opened = sequence_of(vec![sequence_of(Vec::new())]);

            assert!(
                matches!(&opened, CipherText::Sequence(elements) if elements.len() == 1),
                "one element should be a sequence of one"
            );
        }
    }
}
