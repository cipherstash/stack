//! The fields of a record: the [`WithField`] adapter, and
//! [`FieldDeclaration`].

use recipher_aead::decrypt::{Either, Nothing};
use recipher_aead::plaintext::__private::discard_one;
use recipher_aead::plaintext::{AnySink, IntoSlot, Location, Sink, Slot, Step, TakesMap};
use recipher_aead::{Decrypt, EncryptError, EncryptMap, Node, Plaintext, Refusal, Unencryptable};
use zeroize::Zeroize;

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{
    AtMostFour, FieldValue, FieldValues, FromField, Given, IntoBind, IntoPartition, IntoPath,
    Labelled, OuterContext, PathSegment, TenantId, UniqueId,
};
use crate::decrypt::{
    DecryptFold, DecryptionDeclaration, Decrypts, ExpectsBind, ExpectsPartition, WalkOpened,
};
use crate::encrypt::child_sink::ChildSink;
use crate::encrypt::outputs::{StoredFields, StoredRecord};
use crate::encrypt::record::sink::RecordSink;
use crate::encrypt::record::{
    DeclaredRecord, Has, HasNot, IsALabel, NotALabel, RecordBase, RecordPaths, TakesAField,
};
use crate::encrypt::traits::StageError;
use crate::encrypt::StatedKind;
use crate::encrypt::{
    Bind, BindDeclaration, Ciphertext, Declaration, EncryptFold, EncryptionDeclaration, Encrypts,
    OutputLabels, Partition, PartitionDeclaration, Passthrough, Path, PathLabelling, WalkError,
};
use crate::index::json::JsonTree;
use crate::{CipherText, ContextPiece, Error, KeysetCipher, Pending, StackCipherText};

/// A record with one more field.
/// [`field`](crate::encrypt::RecordDeclaration::field) returns it.
///
/// It has the record before the field, the name of the field, and the
/// declaration of the field.
#[derive(Clone, Copy)]
pub struct WithField<A, D>(pub(crate) A, pub(crate) &'static str, pub(crate) D);

/// A record with one more field in the clear.
/// [`passthrough`](crate::encrypt::RecordDeclaration::passthrough) returns it.
pub type WithPassthrough<A> = WithField<A, Passthrough>;

impl<A, D> PrivateTrait for WithField<A, D> {}

/// A field has no value from the caller of its own. So a record with a
/// field takes what the record takes.
impl<A, D> Declaration for WithField<A, D>
where
    A: Declaration,
    D: Declaration,
{
    type GivenPartitions = A::GivenPartitions;
    type GivenBinds = A::GivenBinds;
}

/// A record with a field takes no path. So only
/// [`PathDeclaration`](crate::encrypt::PathDeclaration) refuses one.
impl<A, D, Segment> PathLabelling<Segment> for WithField<A, D>
where
    A: Declaration,
    D: Declaration,
{
}

/// A record with a field takes another field.
impl<A, D> TakesAField for WithField<A, D>
where
    A: TakesAField,
    D: Declaration,
{
    type PathLabel = A::PathLabel;
    type Partition = A::Partition;
    type Bind = A::Bind;
}

/// A declaration that can be a field of a record. `PathLabel` says
/// whether the path of the record is a label.
///
/// | Declaration | A field |
/// |---|---|
/// | [`passthrough()`](crate::encrypt::passthrough) | Yes |
/// | [`ciphertext()`](crate::encrypt::ciphertext) or [`json_tree()`](crate::encrypt::json_tree) with no path | No. Two such fields of one record would have one context |
/// | With a path | When its path is a label and the path of the record is one, or when neither is |
/// | With a partition or a bind | When the value is in the declaration |
/// | With a [`given`](crate::context::given()) partition or bind | No. The record takes the `given` one |
/// | A record | No |
/// | An index alone, such as [`equality()`](crate::encrypt::equality()) or [`ore()`](crate::encrypt::ore()), or a [query](crate::encrypt::Declaration::query) | No |
/// | [`sequence().each(a)`](crate::encrypt::sequence()) | Yes, when `a` can be a field. The path of `a` is then the path of the field |
///
/// A field must also take the partition and the bind of its record: see
/// [`TakesThePartition`] and [`TakesTheBind`].
///
/// The value of a partition or a bind of a field can be cloned. The record
/// clones it to compare the contexts of its fields before the value is
/// walked.
///
/// A path is a label as a whole, or not at all. The path of a field is
/// the path of its record, then its own. So a field with a labelled path
/// does not go into a record with a path that is not labelled:
///
/// ```compile_fail
/// use stack_encrypt::context::label;
/// use stack_encrypt::encrypt::{ciphertext, record};
/// use stack_encrypt::encrypt::{Declaration as _, RecordDeclaration as _};
/// use stack_encrypt::segment;
///
/// let user = record()
///     .path(segment!("users"))
///     .field("email", ciphertext().path(label(segment!("email"))));
/// ```
///
/// This trait is a bound of
/// [`field`](crate::encrypt::RecordDeclaration::field). Only this crate
/// implements it. The text of the trait is what the compiler says for a
/// declaration that does not have it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be a field of this record",
    note = "a path is a label as a whole, or not at all",
    note = "label the path of the field when the path of the record is a label, and only then",
    note = "a ciphertext field, or a JSON document, needs a path of its own: `ciphertext().path(segment!(\"email\"))`",
    note = "a record is not a field of a record"
)]
pub trait FieldDeclaration<PathLabel>: Declaration + FieldContext {}

/// A field in the clear has no context. So it needs no path.
impl<T, PathLabel> FieldDeclaration<PathLabel> for Passthrough<T> {}

/// What the path of a field is over: a
/// [`ciphertext()`](crate::encrypt::ciphertext), a
/// [`json_tree()`](crate::encrypt::json_tree), or an earlier path
/// of the same kind. Only this crate implements it.
///
/// The text of the trait is what the compiler says for a path over
/// another declaration, such as a record or a query.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "`{Self}` with a path cannot be a field of a record",
    label = "a field with a path is a JSON document, or a ciphertext with or without an index",
    note = "a record, a term alone, and a query are not fields of a record"
)]
pub trait UnderAFieldPath<PathLabel>: Declaration + FieldContext {}

/// The context of a field, from the components that the field has: its
/// paths, its partition and its bind. The components of the record are
/// the same for each field, so they are not in it.
///
/// A record reads it before the value is walked. So it takes the field
/// by reference, and clones each component.
///
/// Only this crate implements this trait, and only this crate calls its
/// method.
#[doc(hidden)]
pub trait FieldContext {
    /// Whether the field is a passthrough field. A partition or a bind of
    /// the record reads its value from a passthrough field only.
    const PASSTHROUGH: bool = false;

    /// The context of the ciphertext of this field, under `outer`. `None`
    /// for a field in the clear: it has no context.
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>>;
}

impl<T> FieldContext for Passthrough<T> {
    const PASSTHROUGH: bool = true;

    fn field_context(&self, _: OuterContext) -> Option<ContextPiece<'static>> {
        None
    }
}

impl<T: StatedKind> FieldContext for Ciphertext<T> {
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        outer.ciphertext()
    }
}

/// The entries of a JSON tree are sealed under the context of a
/// ciphertext.
impl FieldContext for JsonTree {
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        outer.ciphertext()
    }
}

impl<A, P> FieldContext for Path<A, P>
where
    A: FieldContext,
    P: IntoPath + Clone,
{
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        let (_, outer) = Path((), self.1.clone()).inside(outer);
        self.0.field_context(outer)
    }
}

impl<A, P> FieldContext for Partition<A, P>
where
    A: FieldContext,
    P: IntoPartition + Clone,
{
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        let (_, outer) = Partition((), self.1.clone()).inside(outer);
        self.0.field_context(outer)
    }
}

impl<A, B> FieldContext for Bind<A, B>
where
    A: FieldContext,
    B: IntoBind + Clone,
{
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        let (_, outer) = Bind((), self.1.clone()).inside(outer);
        self.0.field_context(outer)
    }
}

impl<T: StatedKind, PathLabel> UnderAFieldPath<PathLabel> for Ciphertext<T> {}

impl<PathLabel> UnderAFieldPath<PathLabel> for JsonTree {}

impl<A> UnderAFieldPath<NotALabel> for Path<A, PathSegment> where A: UnderAFieldPath<NotALabel> {}

impl<A> UnderAFieldPath<IsALabel> for Path<A, Labelled<PathSegment>> where
    A: UnderAFieldPath<IsALabel>
{
}

// Each impl for a path names its types. So a field with a path of the
// other kind is a trait that is not implemented, and the compiler says
// the text of `FieldDeclaration`.

/// A path that is not a label follows a path that is not a label.
impl<A> FieldDeclaration<NotALabel> for Path<A, PathSegment> where A: UnderAFieldPath<NotALabel> {}

/// A path that is a label follows a path that is a label.
impl<A> FieldDeclaration<IsALabel> for Path<A, Labelled<PathSegment>> where
    A: UnderAFieldPath<IsALabel>
{
}

impl<A, P, PathLabel> FieldDeclaration<PathLabel> for Partition<A, P>
where
    A: FieldDeclaration<PathLabel>,
    P: IntoPartition + InTheDeclaration + Clone,
    Self: Declaration,
{
}

impl<A, B, PathLabel> FieldDeclaration<PathLabel> for Bind<A, B>
where
    A: FieldDeclaration<PathLabel>,
    B: IntoBind + InTheDeclaration + Clone,
    Self: Declaration,
{
}

/// A partition or a bind whose value is in the declaration: one that is
/// not [`given`](crate::context::given()).
///
/// A field of a record takes this kind only. The record takes the `given`
/// one, and the caller gives its value once, for every field.
///
/// Only this crate implements this trait. The text of the trait is what
/// the compiler says for a field with a `given` value.
#[diagnostic::on_unimplemented(
    message = "a field of a record has no `given` value of its own",
    label = "this value is `given`",
    note = "put the `given` partition or bind on the record, before its fields"
)]
pub trait InTheDeclaration: PrivateTrait {}

impl<T> InTheDeclaration for TenantId<T> {}

impl<T> InTheDeclaration for UniqueId<T> {}

impl<V> InTheDeclaration for Labelled<V> where V: InTheDeclaration {}

/// A value read from a field is not `given`. A field of a record never
/// has one: [`PartOf`](crate::context::PartOf) refuses it on the
/// declaration of the field, with its own text.
impl<K> InTheDeclaration for FromField<K> {}

/// A field that takes the partition of its record. `Partition` says
/// whether the record has one.
///
/// A partition on a record is the partition of every field. So each
/// field must take one. A field with a path does. A field with a
/// partition or a bind of its own does not. A field in the clear has no
/// context, so it goes into any record.
///
/// This trait is a bound of
/// [`field`](crate::encrypt::RecordDeclaration::field). Only this crate
/// implements it. The text of the trait is what the compiler says for a
/// field that does not have it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take the partition of this record",
    note = "a partition on a record is the partition of every field, after the path of the field",
    note = "a field with a partition or a bind of its own takes no partition from its record"
)]
pub trait TakesThePartition<Partition> {}

/// A record with no partition gives none.
impl<D> TakesThePartition<HasNot> for D {}

impl<D> TakesThePartition<Has> for D where D: PartitionDeclaration {}

/// A field in the clear has no context. So it goes into a record with a
/// partition.
impl<T> TakesThePartition<Has> for Passthrough<T> {}

/// A field that takes the bind of its record. `Bind` says whether the
/// record has one.
///
/// A bind on a record is the bind of every field. So each field must
/// take one. A field with a path or with a partition does. A field with a
/// bind of its own does not. A field in the clear has no context, so it
/// goes into any record.
///
/// This trait is a bound of
/// [`field`](crate::encrypt::RecordDeclaration::field). Only this crate
/// implements it. The text of the trait is what the compiler says for a
/// field that does not have it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take the bind of this record",
    note = "a bind on a record is the bind of every field, after the path and the partition of the field",
    note = "a field with a bind of its own takes no bind from its record"
)]
pub trait TakesTheBind<Bind> {}

/// A record with no bind gives none.
impl<D> TakesTheBind<HasNot> for D {}

impl<D> TakesTheBind<Has> for D where D: BindDeclaration {}

/// A field in the clear has no context. So it goes into a record with a
/// bind.
impl<T> TakesTheBind<Has> for Passthrough<T> {}

/// What the fold of the fields of a record returns: each field that it
/// folded, and the outer context that each field got.
///
/// It is public only because the methods of `RecordEncryptFold` and
/// `RecordDecryptFold` return it. This module is private, so no code
/// outside this crate can name it.
pub struct FoldedFields<'a, T, K> {
    /// The outer context, with the partition, the bind, and the paths of
    /// the record.
    pub(crate) outer: OuterContext,
    /// The name of each folded field, in the order of the declaration.
    names: Vec<&'static str>,
    /// What is pending for each folded field, in the same order.
    pending: Vec<Pending<'a, T, K>>,
}

impl<'a, T, K> FoldedFields<'a, T, K> {
    /// No field yet, under `outer`.
    pub(crate) fn empty(outer: OuterContext) -> Self {
        Self {
            outer,
            names: Vec::new(),
            pending: Vec::new(),
        }
    }

    /// These fields and one more, after the others.
    pub(crate) fn with_field(mut self, name: &'static str, pending: Pending<'a, T, K>) -> Self {
        self.names.push(name);
        self.pending.push(pending);
        self
    }
}

impl<'a, K> FoldedFields<'a, StackCipherText, K> {
    /// The stored record: the outputs of each field under its name, once
    /// every field is sealed.
    fn into_stored(self, cipher: impl Into<CipherRef<'a, K>>) -> Pending<'a, StackCipherText, K> {
        let Self { names, pending, .. } = self;
        Pending::collect(cipher, pending).map(move |outputs| map_of(names, outputs))
    }
}

impl<'a, K> FoldedFields<'a, Node<Plaintext>, K> {
    /// The opened record: each opened field under its name, once every
    /// field is opened. See [`opened_map_of`].
    pub(crate) fn into_opened(
        self,
        cipher: impl Into<CipherRef<'a, K>>,
    ) -> Pending<'a, Node<Plaintext>, K> {
        let Self { names, pending, .. } = self;
        Pending::collect(cipher, pending).map(move |opened| opened_map_of(names, opened))
    }
}

/// The steps of encryption for a record. Only this crate implements this
/// trait, and only this crate calls its methods.
#[doc(hidden)]
pub trait RecordEncryptFold: Declaration {
    /// A place for each field, empty until the walk gives the field.
    type Slots: Default + 'static;

    /// What the walk staged for each field. It has every field.
    type Staged: 'static;

    /// The sink of one entry of the record: the sink of one of its fields.
    type Entry<'s>: AnySink<Error = WalkError>
    where
        Self: 's;

    /// The sink of the field `key`. It writes what it stages into the place
    /// of the field in `slots`.
    ///
    /// # Errors
    ///
    /// - `UnknownKey` when the record has no field `key`.
    /// - `DuplicateKey` when the walk gave the field `key` already.
    fn entry<'s>(
        &'s self,
        slots: &'s mut Self::Slots,
        key: &str,
    ) -> Result<Self::Entry<'s>, Unencryptable>;

    /// What the walk staged for each field, once the walk has ended.
    ///
    /// # Errors
    ///
    /// [`FieldNotStaged`] for the first field with nothing staged.
    fn staged(&self, slots: Self::Slots) -> Result<Self::Staged, FieldNotStaged>;

    /// Fold each field, in the order of the declaration. `fields` has the
    /// staged value of each field after this record, for a partition or a
    /// bind that is read from a field.
    ///
    /// The folded fields have `outer` as each field gets it: with the
    /// partition, the bind, and the paths of the record.
    ///
    /// # Errors
    ///
    /// The refusal of a value read from a field, before any field is
    /// folded.
    fn fold_encrypt_fields<'a, K>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
        fields: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, StackCipherText, K>, Error>
    where
        K: 'static;
}

/// A record with no field yet takes no entry.
impl<R> RecordEncryptFold for R
where
    R: RecordBase,
{
    type Slots = ();
    type Staged = ();
    type Entry<'s>
        = Nothing<WalkError>
    where
        Self: 's;

    fn entry<'s>(&'s self, (): &'s mut (), _: &str) -> Result<Nothing<WalkError>, Unencryptable> {
        Err(Unencryptable::UnknownKey)
    }

    fn staged(&self, (): ()) -> Result<(), FieldNotStaged> {
        Ok(())
    }

    fn fold_encrypt_fields<'a, K>(
        self,
        (): (),
        _: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
        fields: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, StackCipherText, K>, Error>
    where
        K: 'static,
    {
        let outer = self.with_field_values(outer, &fields)?;
        Ok(FoldedFields::empty(self.for_a_field(outer)))
    }
}

/// The field of a record that has nothing staged when the walk ends. The
/// walk gave no entry for it, or the source dropped the sink of its entry
/// before the sink finished.
#[derive(Debug, PartialEq, Eq)]
pub struct FieldNotStaged(&'static str);

impl FieldNotStaged {
    /// The refusal of the walk: `MissingKey`, with the name of the field
    /// as its location.
    pub(crate) fn into_walk_error(self) -> WalkError {
        let location = Location::new(vec![Step::Key(self.0.to_owned())]);
        EncryptError::Shape(Refusal::new(Unencryptable::MissingKey, location))
    }
}

/// The place of one field of a record, as the walk fills it.
#[derive(Default)]
pub enum FieldSlot<S> {
    /// The walk has given no entry for the field.
    #[default]
    Empty,
    /// The walk gave an entry for the field, and the sink of the entry has
    /// not finished. A second entry of the field is a repeated key, even
    /// when the first wrote nothing.
    Entered,
    /// What the sink of the entry returned.
    Staged(S),
}

/// The sink of an entry writes what it staged into the place of its field.
impl<S> Slot<S> for &mut FieldSlot<S> {
    type Ok = ();

    fn put(self, staged: S) {
        *self = FieldSlot::Staged(staged);
    }
}

impl<A, D> RecordEncryptFold for WithField<A, D>
where
    A: RecordEncryptFold,
    D: EncryptFold + FieldContext,
{
    type Slots = (A::Slots, FieldSlot<D::StagedPlaintext>);
    type Staged = (A::Staged, D::StagedPlaintext);
    /// The sink of the field writes into the field's place. A source drops
    /// what the sink of an entry returns, so the place takes it.
    type Entry<'s>
        = Either<
        A::Entry<'s>,
        ChildSink<IntoSlot<<D::Sink<'s> as Sink>::Checked, &'s mut FieldSlot<D::StagedPlaintext>>>,
    >
    where
        Self: 's;

    fn entry<'s>(
        &'s self,
        slots: &'s mut Self::Slots,
        key: &str,
    ) -> Result<Self::Entry<'s>, Unencryptable> {
        let (before, field) = slots;
        if key != self.1 {
            return self.0.entry(before, key).map(Either::Left);
        }
        if !matches!(field, FieldSlot::Empty) {
            return Err(Unencryptable::DuplicateKey);
        }
        *field = FieldSlot::Entered;
        // The compiler does not check the shape of a field's value. So the
        // field's declaration checks the value when the code runs. A
        // ciphertext field refuses a value that is not a scalar or a null.
        // A passthrough field takes every shape. `ChildSink` puts the
        // field's name in front of the location of each refusal from the
        // field's value.
        Ok(Either::Right(ChildSink::of_field(
            self.1,
            IntoSlot::new(self.2.sink().checked(), field),
        )))
    }

    fn staged(&self, slots: Self::Slots) -> Result<Self::Staged, FieldNotStaged> {
        let (before, field) = slots;
        let before = self.0.staged(before)?;
        match field {
            FieldSlot::Staged(staged) => Ok((before, staged)),
            FieldSlot::Empty | FieldSlot::Entered => Err(FieldNotStaged(self.1)),
        }
    }

    fn fold_encrypt_fields<'a, K>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
        fields: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, StackCipherText, K>, Error>
    where
        K: 'static,
    {
        let WithField(record, name, field) = self;
        let (before, staged) = staged;
        let fields = fields.with_field(name, FieldValue::staged(D::PASSTHROUGH, &staged));
        let folded = record.fold_encrypt_fields(before, cipher, outer, fields)?;
        let pending = field.fold_encrypt(staged, cipher, folded.outer.clone());
        Ok(folded.with_field(name, pending))
    }
}

/// The step of decryption for a record. Only this crate implements this
/// trait, and only this crate calls its method.
#[doc(hidden)]
pub trait RecordDecryptFold: Declaration {
    /// The partitions that the caller gives to decrypt.
    type DecryptPartitions: AtMostFour;

    /// The binds that the caller gives to decrypt.
    type DecryptBinds: AtMostFour;

    /// Fold each field of the declaration that `stored` has, in the order
    /// of the declaration. `stored` has the outputs of each field, in that
    /// order. A field that `stored` lacks is not folded. So no key is
    /// requested for it. The opened map has no entry for it either.
    ///
    /// The folded fields have `outer` as each field gets it. `fields` has
    /// the stored outputs of each field after this record, for a partition
    /// or a bind that is read from a field.
    ///
    /// # Errors
    ///
    /// The refusal of a value read from a field, before any field is
    /// folded.
    fn fold_decrypt_fields<'a, K>(
        self,
        stored: StoredFields,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
        fields: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, Node<Plaintext>, K>, Error>
    where
        K: 'a;
}

impl<R> RecordDecryptFold for R
where
    R: RecordBase,
{
    type DecryptPartitions = R::DecryptPartitions;
    type DecryptBinds = R::DecryptBinds;

    fn fold_decrypt_fields<'a, K>(
        self,
        _: StoredFields,
        _: CipherRef<'a, K>,
        outer: OuterContext,
        fields: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, Node<Plaintext>, K>, Error>
    where
        K: 'a,
    {
        // A tenant read from a field that the caller does not expect is
        // refused here. A stored record can lack every ciphertext field,
        // so no field may check it later.
        let outer = self.with_field_values(outer, &fields)?;
        outer.check_refusal()?;
        Ok(FoldedFields::empty(self.for_a_field(outer)))
    }
}

impl<A, D> RecordDecryptFold for WithField<A, D>
where
    A: RecordDecryptFold,
    D: DecryptFold + FieldContext,
{
    type DecryptPartitions = A::DecryptPartitions;
    type DecryptBinds = A::DecryptBinds;

    fn fold_decrypt_fields<'a, K>(
        self,
        stored: StoredFields,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
        fields: FieldValues<'_>,
    ) -> Result<FoldedFields<'a, Node<Plaintext>, K>, Error>
    where
        K: 'a,
    {
        let WithField(record, name, field) = self;
        let (before, outputs) = stored.split_last();
        let fields = fields.with_field(name, FieldValue::stored(D::PASSTHROUGH, outputs.as_ref()));
        let folded = record.fold_decrypt_fields(before, cipher.clone(), outer, fields)?;
        // A database query can select some of the columns of a row. So a
        // stored record can lack a field. The record opens the fields that
        // it has. The type that the caller names decides what a missing
        // field means.
        Ok(match outputs {
            Some(outputs) => {
                let pending = field.fold_decrypt(outputs, cipher, folded.outer.clone());
                folded.with_field(name, pending)
            }
            None => folded,
        })
    }
}

/// What a record declares: the name and the context of each field, and
/// the labels of the record.
///
/// Only this crate implements this trait, and only this crate calls its
/// method.
#[doc(hidden)]
pub trait RecordFields {
    /// What this record declares, in the order of the declaration. A field
    /// in the clear has no context. A labelled partition or bind that one
    /// field declares is not a label of the record.
    fn declared(&self) -> DeclaredRecord;
}

/// A path is not a partition or a bind. The label of a path is not the
/// same for every field, so it is not a label of the record.
impl<A, P> RecordFields for Path<A, P>
where
    Self: RecordPaths,
{
    fn declared(&self) -> DeclaredRecord {
        DeclaredRecord::empty()
    }
}

impl<A, P> RecordFields for Partition<A, P>
where
    A: RecordFields,
    P: IntoPartition,
{
    fn declared(&self) -> DeclaredRecord {
        self.0.declared().with_label(self.1.label())
    }
}

impl<A, B> RecordFields for Bind<A, B>
where
    A: RecordFields,
    B: IntoBind,
{
    fn declared(&self) -> DeclaredRecord {
        self.0.declared().with_label(self.1.label())
    }
}

impl<A, D> RecordFields for WithField<A, D>
where
    A: RecordFields,
    D: FieldContext,
{
    fn declared(&self) -> DeclaredRecord {
        let context = self.2.field_context(OuterContext::empty());
        self.0.declared().with_field(self.1, context)
    }
}

/// A map of each node under the name of its field.
fn map_of<L>(
    names: Vec<&'static str>,
    nodes: Vec<CipherText<L, crate::PassthroughFrame>>,
) -> CipherText<L, crate::PassthroughFrame> {
    let entries = names.into_iter().map(str::to_owned).zip(nodes);
    CipherText::Map(entries.collect())
}

/// The opened map of a record: each opened field under its name.
///
/// A stored record with no field of the declaration opens no field. The
/// opened map is then the empty map, in the form that the walk of an
/// opened value takes: [`CipherText::EmptyMap`], with an empty marker. The
/// type that the caller names decides what an empty map means.
fn opened_map_of(names: Vec<&'static str>, opened: Vec<Node<Plaintext>>) -> Node<Plaintext> {
    if opened.is_empty() {
        CipherText::EmptyMap(Plaintext::new(Vec::new()))
    } else {
        map_of(names, opened)
    }
}

impl<A, D> EncryptFold for WithField<A, D>
where
    Self: RecordEncryptFold + RecordFields,
{
    type StagedPlaintext = <Self as RecordEncryptFold>::Staged;
    type Sink<'s>
        = RecordSink<'s, Self>
    where
        Self: 's;

    fn sink(&self) -> RecordSink<'_, Self> {
        RecordSink::new(self)
    }

    /// Fold each field under the context of the record. The outputs of
    /// each field go under the name of the field.
    ///
    /// The returned `Pending` fails, before any key is requested, with:
    ///
    /// - `shared_identity` when two ciphertext fields have one context;
    /// - what a field fails with.
    ///
    /// Two fields of one name never reach this fold. Staging the value
    /// refuses them first: a record alone with `duplicate_field`, and each
    /// row of a sequence because no row can fill both fields.
    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        self.declared()
            .check_fields()
            .map_err(Error::from)
            .and_then(|()| self.fold_encrypt_fields(staged, cipher, outer, FieldValues::none()))
            .map(|folded| folded.into_stored(cipher))
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// A record has a path. So each ciphertext in it has a context.
impl<A, D> EncryptionDeclaration for WithField<A, D> where Self: EncryptFold + RecordFields {}

/// A record encrypts a map: a struct with named fields, or a map of names
/// to values. The compiler checks the walk of the value against a sink
/// that takes a map, and nothing else.
///
/// The compiler does not check the value of each field. The declaration
/// of a field checks the field's value when the code runs. A ciphertext
/// field refuses a value that is not a scalar or a null. A passthrough
/// field takes every shape.
// The compiler reports this impl's own bound, with the text of the trait,
// and does not go on to the bound inside it.
#[diagnostic::do_not_recommend]
impl<A, D, V> Encrypts<V> for WithField<A, D>
where
    Self: RecordEncryptFold + RecordFields,
    V: EncryptMap,
{
    /// A record whose fields repeat a name, or that has two ciphertext
    /// fields of one context, is refused first. The value is then not
    /// walked into the sink of the record, so nothing is staged. It is
    /// walked into a sink that keeps nothing instead, so that it is wiped
    /// as a walk wipes it.
    fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError> {
        match self.declared().check_fields() {
            Err(refused) => {
                discard_one(value);
                Err(StageError::of_declaration(refused))
            }
            Ok(()) => value.visit_map(self.sink()).map_err(StageError::of),
        }
    }
}

impl<A, D> DecryptFold for WithField<A, D>
where
    Self: RecordDecryptFold + RecordFields,
{
    type DecryptPartitions = <Self as RecordDecryptFold>::DecryptPartitions;
    type DecryptBinds = <Self as RecordDecryptFold>::DecryptBinds;

    /// Fold each field of the declaration, under the context of the
    /// record. The plaintext of each field goes under the name of the
    /// field.
    ///
    /// The returned `Pending` fails, before any key is requested, with:
    ///
    /// - `duplicate_field` when two fields have one name;
    /// - `shared_identity` when two ciphertext fields have one context;
    /// - [`Error::ContextMismatch`] when two
    ///   copies of one label of the record differ;
    /// - `not_an_object` when the encrypted value is not a map;
    /// - `repeated_key` when the map has a field twice;
    /// - what a field fails with.
    ///
    /// The record does not open a field that the map lacks. The record
    /// does not refuse the map for it either. The opened map has no entry
    /// for that field.
    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let declared = self.declared();
        declared
            .check_fields()
            .map_err(crate::Error::from)
            .and_then(|()| StoredRecord::new(encrypted).check_label_copies(&declared))
            .and_then(|checked| checked.into_fields(&declared))
            .and_then(|stored| {
                self.fold_decrypt_fields(stored, cipher.clone(), outer, FieldValues::none())
            })
            .map(|folded| folded.into_opened(cipher.clone()))
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

impl<A, D> DecryptionDeclaration for WithField<A, D> where Self: DecryptFold {}

/// A record decrypts into a type that is built from a map: a struct with
/// named fields, or a map of names to values.
// The compiler reports this impl's own bound, with the text of the trait,
// and does not go on to the bound inside it.
#[diagnostic::do_not_recommend]
impl<A, D, T> Decrypts<T> for WithField<A, D>
where
    Self: RecordDecryptFold + RecordFields,
    T: Decrypt + Zeroize,
    T::Sink: TakesMap,
{
    type Opened = WalkOpened;
}

/// A record with a labelled partition of the type `V`. The caller can say
/// what it expects that label to be, with
/// [`expect`](crate::decrypt::DecryptCall::expect).
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait RecordExpectsPartition<V> {
    /// The labels that a typed decrypt call must expect for this
    /// partition, as [`ExpectsPartition::Expected`] says.
    type Expected;
}

impl<A, T> RecordExpectsPartition<TenantId<T>> for Partition<A, Labelled<TenantId<T>>>
where
    A: RecordBase,
{
    type Expected = <Labelled<TenantId<T>> as OutputLabels>::Expected;
}

impl<A, T> RecordExpectsPartition<TenantId<T>> for Partition<A, Labelled<Given<TenantId<T>>>>
where
    A: RecordBase,
{
    type Expected = <Labelled<Given<TenantId<T>>> as OutputLabels>::Expected;
}

/// A tenant read from a field. The call expects the tenant of each stored
/// record.
impl<A, T> RecordExpectsPartition<TenantId<T>> for Partition<A, FromField<TenantId<T>>>
where
    A: RecordBase,
{
    type Expected = <FromField<TenantId<T>> as OutputLabels>::Expected;
}

impl<A, T> RecordExpectsPartition<TenantId<T>> for Partition<A, Labelled<FromField<TenantId<T>>>>
where
    A: RecordBase,
{
    type Expected = <Labelled<FromField<TenantId<T>>> as OutputLabels>::Expected;
}

/// The bind of a record is after its partition.
impl<A, B, V> RecordExpectsPartition<V> for Bind<A, B>
where
    A: RecordExpectsPartition<V>,
{
    type Expected = A::Expected;
}

impl<A, D, V> RecordExpectsPartition<V> for WithField<A, D>
where
    A: RecordExpectsPartition<V>,
{
    type Expected = A::Expected;
}

impl<A, D, V> ExpectsPartition<V> for WithField<A, D>
where
    Self: DecryptFold,
    A: RecordExpectsPartition<V>,
{
    type Expected = A::Expected;
}

/// A record with a labelled bind of the type `V`. See
/// [`RecordExpectsPartition`].
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait RecordExpectsBind<V> {
    /// The labels that a typed decrypt call must expect for this bind, as
    /// [`ExpectsBind::Expected`] says.
    type Expected;
}

impl<A, T> RecordExpectsBind<UniqueId<T>> for Bind<A, Labelled<UniqueId<T>>>
where
    A: RecordBase,
{
    type Expected = <Labelled<UniqueId<T>> as OutputLabels>::Expected;
}

impl<A, T> RecordExpectsBind<UniqueId<T>> for Bind<A, Labelled<Given<UniqueId<T>>>>
where
    A: RecordBase,
{
    type Expected = <Labelled<Given<UniqueId<T>>> as OutputLabels>::Expected;
}

impl<A, D, V> RecordExpectsBind<V> for WithField<A, D>
where
    A: RecordExpectsBind<V>,
{
    type Expected = A::Expected;
}

impl<A, D, V> ExpectsBind<V> for WithField<A, D>
where
    Self: DecryptFold,
    A: RecordExpectsBind<V>,
{
    type Expected = A::Expected;
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::{MapSink as _, SeqSink as _, TakesSeq as _};

    use super::*;
    use crate::cipher::walk_opened;
    use crate::context::label;
    use crate::encrypt::{ciphertext, record, sequence, RecordDeclaration as _};
    use crate::error::refusal::Reason;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, sealed_node};
    use crate::Error;
    use crate::{segment, Encrypt, StackCipher};

    /// A value with the two fields `email` and `id`.
    struct User {
        email: &'static str,
        id: u64,
    }

    impl Encrypt for User {
        fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: AnySink,
        {
            let mut map = sink.map(Some(2))?;
            self.email.visit(map.entry("email")?).map(drop)?;
            self.id.visit(map.entry("id")?).map(drop)?;
            map.end()
        }
    }

    impl crate::EncryptNull for User {}

    fn ada() -> User {
        User {
            email: "ada@example.com",
            id: 7,
        }
    }

    /// A value with the one field `email`.
    struct OnlyEmail;

    impl Encrypt for OnlyEmail {
        fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: AnySink,
        {
            self.visit_map(sink)
        }
    }

    impl crate::EncryptNull for OnlyEmail {}

    /// The value is a map, so a record encrypts it.
    impl EncryptMap for OnlyEmail {
        fn visit_map<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: TakesMap,
        {
            let mut map = sink.map(Some(1))?;
            "ada@example.com".visit(map.entry("email")?).map(drop)?;
            map.end()
        }
    }

    /// The record `users`, with `email` as a ciphertext under the path
    /// `email`, and `id` in the clear.
    fn users() -> impl EncryptFold + DecryptFold {
        record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .passthrough("id")
    }

    /// Walk `value` into `declaration`, and fold it with no outer context.
    /// A walk that is refused gives the error that `encrypt` gives for it.
    async fn encrypt<D>(
        cipher: &StackCipher<FakeDataKeySource>,
        declaration: D,
        value: impl Encrypt,
    ) -> Result<StackCipherText, Error>
    where
        D: EncryptFold,
    {
        let staged = value
            .visit(declaration.sink().checked())
            .map_err(StageError::of)?;
        declaration
            .fold_encrypt(staged, &cipher.default_keyset(), OuterContext::empty())
            .await
    }

    /// What `declaration` opens from `encrypted`, with no outer context:
    /// each field and its plaintext.
    async fn decrypt<D>(
        cipher: &StackCipher<FakeDataKeySource>,
        declaration: D,
        encrypted: StackCipherText,
    ) -> Result<Vec<(String, Node<Plaintext>)>, Error>
    where
        D: DecryptFold,
    {
        let outer = OuterContext::empty().at_decryption();
        let opened = declaration
            .fold_decrypt(encrypted, cipher.into(), outer)
            .await?;
        Ok(entries(opened))
    }

    /// The entries of a map. A node that is not a map has none.
    fn entries<L>(node: CipherText<L, crate::PassthroughFrame>) -> Vec<(String, Node<L>)> {
        match node {
            CipherText::Map(entries) => entries,
            _ => Vec::new(),
        }
    }

    /// The keys of a map, in order.
    fn keys(node: StackCipherText) -> Vec<String> {
        entries(node).into_iter().map(|(key, _)| key).collect()
    }

    /// The outputs of the field `name` of an encrypted record.
    fn field_of(encrypted: StackCipherText, name: &str) -> StackCipherText {
        entries(encrypted)
            .into_iter()
            .find(|(field, _)| field == name)
            .map(|(_, outputs)| outputs)
            .expect("the encrypted record should have the field")
    }

    /// The outputs of each field of `names` of an encrypted record, in the
    /// order of `names`.
    fn fields_of<const N: usize>(
        encrypted: StackCipherText,
        names: [&str; N],
    ) -> [StackCipherText; N] {
        let mut fields = entries(encrypted);
        names.map(|name| {
            let place = fields
                .iter()
                .position(|(field, _)| field == name)
                .expect("the encrypted record should have the field");
            fields.remove(place).1
        })
    }

    /// An encrypted record without its field `name`.
    fn without_field(encrypted: StackCipherText, name: &str) -> StackCipherText {
        CipherText::Map(
            entries(encrypted)
                .into_iter()
                .filter(|(field, _)| field != name)
                .collect(),
        )
    }

    /// The reason of a refusal of the caller's input.
    fn reason_of<T>(result: &Result<T, Error>) -> Option<Reason> {
        match result {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        }
    }

    mod given_a_record_with_a_ciphertext_and_a_field_in_the_clear {
        use super::*;

        #[tokio::test]
        async fn writes_each_field_under_its_name_in_the_order_of_the_declaration() {
            let cipher = cipher().await;

            let encrypted = encrypt(&cipher, users(), ada()).await;

            assert_eq!(
                keys(encrypted.expect("the record should encrypt")),
                ["email", "id"],
                "each field should be under its name, in the order of the declaration"
            );
        }

        #[tokio::test]
        async fn writes_the_outputs_of_each_field() {
            let cipher = cipher().await;

            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let [email, id] = fields_of(encrypted, ["email", "id"]).map(keys);
            assert_eq!(
                email,
                ["c"],
                "a ciphertext field should have the output `c`"
            );
            assert_eq!(
                id,
                ["passthrough"],
                "a field in the clear should have the output `passthrough`"
            );
        }

        #[tokio::test]
        async fn seals_a_field_under_the_path_of_the_record_then_its_own() {
            let cipher = cipher().await;

            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let opened: Result<String, _> = cipher
                .decrypt(
                    sealed_node(field_of(encrypted, "email")),
                    ("users", "email"),
                )
                .await;
            assert_eq!(
                opened.expect("`(users, email)` should open the field"),
                "ada@example.com",
                "the field should be sealed under `(users, email)`"
            );
        }

        #[tokio::test]
        async fn decrypts_each_field_that_it_encrypted() {
            let cipher = cipher().await;
            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let opened = decrypt(&cipher, users(), encrypted)
                .await
                .expect("the record should decrypt");

            let mut opened = opened.into_iter();
            let email = opened.next().expect("the record should have `email`");
            let id = opened.next().expect("the record should have `id`");
            assert_eq!(email.0, "email", "the first field should be `email`");
            assert_eq!(
                walk_opened::<String>(email.1).expect("`email` should be text"),
                "ada@example.com",
                "the opened `email` should be the value that was sealed"
            );
            assert_eq!(id.0, "id", "the second field should be `id`");
            assert_eq!(
                walk_opened::<u64>(id.1).expect("`id` should be an integer"),
                7,
                "the `id` in the clear should be read back"
            );
        }
    }

    mod given_a_record_with_two_paths {
        use super::*;

        #[tokio::test]
        async fn puts_the_paths_of_the_record_before_the_path_of_the_field() {
            let cipher = cipher().await;
            let users = record()
                .path(segment!("org"))
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")));

            let encrypted = encrypt(&cipher, users, OnlyEmail)
                .await
                .expect("the record should encrypt");

            let opened: Result<String, _> = cipher
                .decrypt(
                    sealed_node(field_of(encrypted, "email")),
                    (("org", "users"), "email"),
                )
                .await;
            assert!(
                opened.is_ok(),
                "the field should be sealed under `((org, users), email)`"
            );
        }
    }

    mod given_a_record_with_a_partition_and_a_bind {
        use super::*;

        fn users() -> impl EncryptFold + DecryptFold {
            record()
                .path(segment!("users"))
                .partition(TenantId(42u64))
                .bind(UniqueId(9u64))
                .field("email", ciphertext().path(segment!("email")))
                .passthrough("id")
        }

        #[tokio::test]
        async fn puts_them_after_the_path_of_each_field() {
            // The record says its partition and its bind before its fields.
            // In the context, they are after the path of the field.
            let cipher = cipher().await;

            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let opened: Result<String, _> = cipher
                .decrypt(
                    sealed_node(field_of(encrypted, "email")),
                    (
                        (("users", "email"), ("tenant_id", 42u64)),
                        ("unique_id", 9u64),
                    ),
                )
                .await;
            assert!(
                opened.is_ok(),
                "the field should be sealed under the path, then the partition, then the bind"
            );
        }

        #[tokio::test]
        async fn decrypts_what_it_encrypted() {
            let cipher = cipher().await;
            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let opened = decrypt(&cipher, users(), encrypted).await;

            assert_eq!(
                opened.map(|fields| fields.len()).ok(),
                Some(2),
                "the record should open both of its fields"
            );
        }
    }

    mod given_a_record_with_a_labelled_partition_and_bind {
        use super::*;

        fn users() -> impl EncryptFold + DecryptFold {
            record()
                .path(segment!("users"))
                .partition(label(TenantId(42u64)))
                .bind(label(UniqueId(9u64)))
                .field("email", ciphertext().path(segment!("email")))
                .passthrough("id")
        }

        #[tokio::test]
        async fn writes_each_label_in_the_outputs_of_each_ciphertext_field() {
            let cipher = cipher().await;

            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let [email, id] = fields_of(encrypted, ["email", "id"]).map(keys);
            assert_eq!(
                email,
                ["c", "tenant_id", "unique_id"],
                "the field should have its ciphertext and both labels"
            );
            assert_eq!(
                id,
                ["passthrough"],
                "a field in the clear has no context, so it should have no label"
            );
        }

        #[tokio::test]
        async fn decrypts_what_it_encrypted() {
            let cipher = cipher().await;
            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let opened = decrypt(&cipher, users(), encrypted).await;

            assert_eq!(
                opened.map(|fields| fields.len()).ok(),
                Some(2),
                "each field should read the labels from its own outputs"
            );
        }

        #[tokio::test]
        async fn does_not_decrypt_as_a_record_of_another_tenant() {
            let cipher = cipher().await;
            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");
            let another = record()
                .path(segment!("users"))
                .partition(label(TenantId(43u64)))
                .bind(label(UniqueId(9u64)))
                .field("email", ciphertext().path(segment!("email")))
                .passthrough("id");

            let opened = decrypt(&cipher, another, encrypted).await;

            assert!(
                matches!(opened, Err(Error::ContextMismatch { .. })),
                "a label that differs from the declaration should be refused, got: {:?}",
                opened.map(|fields| fields.len())
            );
        }
    }

    mod given_a_field_with_a_bind_of_its_own {
        use super::*;

        #[tokio::test]
        async fn gives_the_bind_to_that_field_only() {
            let cipher = cipher().await;
            let users = record()
                .path(segment!("users"))
                .field(
                    "email",
                    ciphertext().path(segment!("email")).bind(UniqueId(9u64)),
                )
                .field("name", ciphertext().path(segment!("name")));

            let encrypted = encrypt(
                &cipher,
                users,
                std::collections::BTreeMap::from([("email", "ada@example.com"), ("name", "Ada")]),
            )
            .await
            .expect("the record should encrypt");

            let [email, name] = fields_of(encrypted, ["email", "name"]);
            let email: Result<String, _> = cipher
                .decrypt(
                    sealed_node(email),
                    (("users", "email"), ("unique_id", 9u64)),
                )
                .await;
            let name: Result<String, _> =
                cipher.decrypt(sealed_node(name), ("users", "name")).await;
            assert!(email.is_ok(), "`email` should be under its own bind");
            assert!(name.is_ok(), "`name` should be under no bind");
        }
    }

    mod given_a_record_with_a_labelled_path {
        use super::*;

        fn users() -> impl EncryptFold + DecryptFold {
            record()
                .path(label(segment!("users")))
                .field("email", ciphertext().path(label(segment!("email"))))
        }

        #[tokio::test]
        async fn writes_the_whole_path_as_a_label_of_the_field() {
            let cipher = cipher().await;

            let encrypted = encrypt(&cipher, users(), OnlyEmail)
                .await
                .expect("the record should encrypt");

            assert_eq!(
                keys(field_of(encrypted, "email")),
                ["c", "path"],
                "the field should have its ciphertext and the label of its path"
            );
        }

        #[tokio::test]
        async fn decrypts_what_it_encrypted() {
            let cipher = cipher().await;
            let encrypted = encrypt(&cipher, users(), OnlyEmail)
                .await
                .expect("the record should encrypt");

            let opened = decrypt(&cipher, users(), encrypted).await;

            assert_eq!(
                opened.map(|fields| fields.len()).ok(),
                Some(1),
                "the record should open the field under the labelled path"
            );
        }

        #[tokio::test]
        async fn does_not_decrypt_as_a_record_with_another_path() {
            let cipher = cipher().await;
            let encrypted = encrypt(&cipher, users(), OnlyEmail)
                .await
                .expect("the record should encrypt");
            let teams = record()
                .path(label(segment!("teams")))
                .field("email", ciphertext().path(label(segment!("email"))));

            let opened = decrypt(&cipher, teams, encrypted).await;

            assert!(
                matches!(opened, Err(Error::ContextMismatch { .. })),
                "a record with another path should be refused, got: {:?}",
                opened.map(|fields| fields.len())
            );
        }
    }

    mod given_a_value_that_lacks_a_field {
        use super::*;

        #[tokio::test]
        async fn does_not_encrypt() {
            let cipher = cipher().await;

            let encrypted = encrypt(&cipher, users(), OnlyEmail).await;

            assert_eq!(
                reason_of(&encrypted),
                Some(Reason::FieldMissing),
                "a value with no `id` should be refused"
            );
        }
    }

    mod given_a_value_with_an_entry_that_no_field_takes {
        use super::*;

        #[tokio::test]
        async fn does_not_encrypt() {
            let cipher = cipher().await;
            let only_email = record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")));

            let encrypted = encrypt(&cipher, only_email, ada()).await;

            assert_eq!(
                reason_of(&encrypted),
                Some(Reason::UnknownField),
                "a value with an entry that no field takes should be refused"
            );
        }
    }

    /// The reason why `record` cannot run, and the field that it names.
    fn refusal_of<R>(record: &R) -> Option<(Option<Reason>, Option<String>)>
    where
        R: RecordFields,
    {
        record
            .declared()
            .check_fields()
            .err()
            .map(|refused| (refused.reason(), refused.field().map(str::to_owned)))
    }

    mod given_two_fields_of_one_name {
        use super::*;

        fn twice() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
               + Encrypts<OnlyEmail>
               + Encrypts<std::collections::BTreeMap<&'static str, &'static str>>
               + DecryptFold
               + RecordFields {
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
                .field("id", ciphertext().path(segment!("id")))
                .passthrough("email")
        }

        #[test]
        fn names_the_second_field() {
            assert_eq!(
                refusal_of(&twice()),
                Some((Some(Reason::DuplicateField), Some("email".to_owned()))),
                "two fields of one name should be refused by that name"
            );
        }

        #[tokio::test]
        async fn does_not_encrypt() {
            let cipher = cipher().await;

            let encrypted = twice().encrypt(OnlyEmail, &cipher.default_keyset()).await;

            assert_eq!(
                reason_of(&encrypted),
                Some(Reason::DuplicateField),
                "a record with two fields of one name should be refused"
            );
        }

        #[tokio::test]
        async fn refuses_it_before_the_value_is_walked() {
            // A walk of this map into the record would be refused for the
            // entry `name`, which no field takes. The record is refused
            // first.
            let cipher = cipher().await;
            let value = std::collections::BTreeMap::from([("name", "Ada")]);

            let encrypted = twice().encrypt(value, &cipher.default_keyset()).await;

            assert_eq!(
                reason_of(&encrypted),
                Some(Reason::DuplicateField),
                "the record should be refused before its sink sees the value"
            );
        }

        #[tokio::test]
        async fn does_not_decrypt() {
            let cipher = cipher().await;
            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let opened = decrypt(&cipher, twice(), encrypted).await;

            assert_eq!(
                reason_of(&opened),
                Some(Reason::DuplicateField),
                "a record with two fields of one name should not decrypt"
            );
        }
    }

    mod given_two_ciphertext_fields_of_one_context {
        use super::*;

        /// Two fields under the path `pii`. With the path of the record,
        /// both have the context `(users, pii)`.
        fn one_context() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
               + Encrypts<std::collections::BTreeMap<&'static str, &'static str>>
               + DecryptFold
               + RecordFields {
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("pii")))
                .field("ssn", ciphertext().path(segment!("pii")))
        }

        #[test]
        fn names_the_second_field() {
            assert_eq!(
                refusal_of(&one_context()),
                Some((Some(Reason::SharedIdentity), Some("ssn".to_owned()))),
                "two fields of one context should be refused by the second name"
            );
        }

        #[test]
        fn refuses_one_context_from_a_bind_of_the_same_value() {
            let one_context = record()
                .path(segment!("users"))
                .field(
                    "email",
                    ciphertext().path(segment!("pii")).bind(UniqueId(9u64)),
                )
                .field(
                    "ssn",
                    ciphertext().path(segment!("pii")).bind(UniqueId(9u64)),
                );

            assert_eq!(
                refusal_of(&one_context).map(|(reason, _)| reason),
                Some(Some(Reason::SharedIdentity)),
                "a bind of the same value should give one context"
            );
        }

        #[test]
        fn takes_fields_of_one_path_and_two_binds() {
            let two_contexts = record()
                .path(segment!("users"))
                .field(
                    "email",
                    ciphertext().path(segment!("pii")).bind(UniqueId(9u64)),
                )
                .field(
                    "ssn",
                    ciphertext().path(segment!("pii")).bind(UniqueId(10u64)),
                );

            assert_eq!(
                refusal_of(&two_contexts),
                None,
                "two binds of other values should give two contexts"
            );
        }

        #[test]
        fn takes_two_fields_in_the_clear() {
            let in_the_clear = record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
                .passthrough("id")
                .passthrough("name");

            assert_eq!(
                refusal_of(&in_the_clear),
                None,
                "a field in the clear has no context to share"
            );
        }

        #[tokio::test]
        async fn does_not_encrypt() {
            let cipher = cipher().await;
            let value = std::collections::BTreeMap::from([
                ("email", "ada@example.com"),
                ("ssn", "078-05-1120"),
            ]);

            let encrypted = one_context().encrypt(value, &cipher.default_keyset()).await;

            assert_eq!(
                reason_of(&encrypted),
                Some(Reason::SharedIdentity),
                "a record with two fields of one context should be refused"
            );
        }

        #[tokio::test]
        async fn does_not_decrypt() {
            let cipher = cipher().await;
            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let opened = decrypt(&cipher, one_context(), encrypted).await;

            assert_eq!(
                reason_of(&opened),
                Some(Reason::SharedIdentity),
                "a record with two fields of one context should not decrypt"
            );
        }
    }

    mod given_an_encrypted_record_that_lacks_a_field {
        use super::*;

        #[tokio::test]
        async fn opens_the_fields_that_it_has() {
            let cipher = cipher().await;
            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");
            let encrypted = without_field(encrypted, "id");

            let opened = decrypt(&cipher, users(), encrypted)
                .await
                .expect("a record that lacks a field should decrypt");

            let names: Vec<&str> = opened.iter().map(|(name, _)| name.as_str()).collect();
            assert_eq!(
                names,
                ["email"],
                "the opened map should have an entry for `email` only"
            );
        }

        #[tokio::test]
        async fn opens_nothing_when_it_has_no_field() {
            let cipher = cipher().await;

            let opened = decrypt(&cipher, users(), CipherText::Map(Vec::new()))
                .await
                .expect("a record with no field should decrypt");

            assert!(
                opened.is_empty(),
                "the opened map should have no entry, got {} entries",
                opened.len()
            );
        }
    }

    mod given_an_encrypted_value_that_is_not_a_record {
        use super::*;

        #[tokio::test]
        async fn does_not_decrypt_a_value_that_is_not_a_map() {
            let cipher = cipher().await;
            let encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");
            let not_a_map = sealed_node(field_of(encrypted, "email"));

            let opened = decrypt(&cipher, users(), not_a_map).await;

            assert_eq!(
                reason_of(&opened),
                Some(Reason::NotAnObject),
                "an encrypted value that is not a map should be refused"
            );
        }

        #[tokio::test]
        async fn does_not_decrypt_a_record_with_a_field_twice() {
            let cipher = cipher().await;
            let first = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");
            let second = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt a second time");
            let twice =
                CipherText::Map(entries(first).into_iter().chain(entries(second)).collect());

            let opened = decrypt(&cipher, users(), twice).await;

            assert_eq!(
                reason_of(&opened),
                Some(Reason::RepeatedKey),
                "an encrypted record with a field twice should be refused"
            );
        }
    }

    mod given_a_record_with_no_field_yet {
        use super::*;

        #[test]
        fn takes_no_entry() {
            let users = record().path(segment!("users"));

            let entry = RecordEncryptFold::entry(&users, &mut (), "email");

            assert_eq!(
                entry.err(),
                Some(Unencryptable::UnknownKey),
                "a record with no field should take no entry"
            );
        }
    }

    mod given_a_field_that_the_walk_did_not_give {
        use super::*;

        #[test]
        fn names_the_first_field_that_is_missing() {
            let users = record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
                .passthrough("id");
            let none_walked = RecordEncryptFold::staged(&users, Default::default()).err();
            let mut slots = Default::default();

            let walked = RecordEncryptFold::entry(&users, &mut slots, "email")
                .map(|entry| "ada@example.com".visit(entry).is_ok());
            let one_walked = RecordEncryptFold::staged(&users, slots).err();

            assert_eq!(walked, Ok(true), "the entry of a field should be taken");
            assert_eq!(
                none_walked,
                Some(FieldNotStaged("email")),
                "the first field of the declaration should be the first that is missing"
            );
            assert_eq!(
                one_walked,
                Some(FieldNotStaged("id")),
                "a field that the walk gave should not be missing"
            );
        }

        #[test]
        fn names_no_field_when_the_walk_gave_each() {
            let users = record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")));
            let mut slots = Default::default();

            let walked = RecordEncryptFold::entry(&users, &mut slots, "email")
                .map(|entry| "ada@example.com".visit(entry).is_ok());

            assert_eq!(walked, Ok(true), "the entry of a field should be taken");
            assert!(
                RecordEncryptFold::staged(&users, slots).is_ok(),
                "no field should be missing"
            );
        }

        #[test]
        fn names_a_field_whose_entry_wrote_nothing() {
            let users = record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")));
            let mut slots = Default::default();

            let entered = RecordEncryptFold::entry(&users, &mut slots, "email").map(drop);

            assert_eq!(entered, Ok(()), "the entry of a field should be taken");
            assert_eq!(
                RecordEncryptFold::staged(&users, slots).err(),
                Some(FieldNotStaged("email")),
                "a field whose entry was dropped unwritten has nothing staged"
            );
        }
    }

    mod given_a_value_that_drops_the_entry_of_a_field {
        use super::*;

        /// A map with the entries `email` and `id`. The source drops the
        /// sink of `email` unwritten.
        struct DropsTheEmail;

        impl Encrypt for DropsTheEmail {
            fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
            where
                S: AnySink,
            {
                let mut map = sink.map(Some(2))?;
                drop(map.entry("email")?);
                7u64.visit(map.entry("id")?).map(drop)?;
                map.end()
            }
        }

        impl crate::EncryptNull for DropsTheEmail {}

        #[tokio::test]
        async fn refuses_the_value_and_names_the_field() {
            let cipher = cipher().await;

            let encrypted = encrypt(&cipher, users(), DropsTheEmail).await;

            assert_eq!(
                reason_of(&encrypted),
                Some(Reason::FieldMissing),
                "a field whose entry was dropped unwritten should be refused as missing, got: {encrypted:?}"
            );
            assert!(
                matches!(&encrypted, Err(Error::Input(refusal)) if refusal.field() == Some("email")),
                "the refusal should name the field, got: {encrypted:?}"
            );
        }

        /// A map with the entry `tags`: a sequence of one element. The
        /// source drops the sink of the element unwritten.
        struct DropsATag;

        impl Encrypt for DropsATag {
            fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
            where
                S: AnySink,
            {
                let mut map = sink.map(Some(1))?;
                let mut tags = map.entry("tags")?.seq(Some(1))?;
                drop(tags.element()?);
                tags.end().map(drop)?;
                map.end()
            }
        }

        impl crate::EncryptNull for DropsATag {}

        /// The steps of the location of the first tag.
        fn first_tag() -> Vec<Step> {
            vec![Step::Key(String::from("tags")), Step::Index(0)]
        }

        #[tokio::test]
        async fn refuses_an_element_of_a_sequence_in_a_field_and_names_both() {
            let cipher = cipher().await;
            let user = record()
                .path(segment!("users"))
                .field("tags", sequence().each(ciphertext().path(segment!("tags"))));

            let encrypted = encrypt(&cipher, user, DropsATag).await;

            assert!(
                matches!(
                    &encrypted,
                    Err(Error::Input(refusal))
                        if refusal.reason() == Some(Reason::Unframeable)
                            && refusal.field() == Some("tags")
                            && refusal.location().map(Location::steps) == Some(&first_tag()[..])
                            && refusal.row().is_none()
                ),
                "the refusal should name the field and the element, got: {encrypted:?}"
            );
        }

        /// A map with the entry `tags`: a sequence of one tag. When
        /// `drops` is `true`, the source drops the sink of the tag
        /// unwritten.
        struct Tagged {
            drops: bool,
        }

        impl Encrypt for Tagged {
            fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
            where
                S: AnySink,
            {
                let mut map = sink.map(Some(1))?;
                let mut tags = map.entry("tags")?.seq(Some(1))?;
                match self.drops {
                    true => drop(tags.element()?),
                    false => "admin".visit(tags.element()?).map(drop)?,
                }
                tags.end().map(drop)?;
                map.end()
            }
        }

        impl crate::EncryptNull for Tagged {}

        #[test]
        fn names_the_row_the_field_and_the_element_in_a_batch() {
            let users = sequence().each(
                record()
                    .path(segment!("users"))
                    .field("tags", sequence().each(ciphertext().path(segment!("tags")))),
            );
            let rows = vec![Tagged { drops: false }, Tagged { drops: true }];

            let refused = match users.stage(rows).map_err(Error::from) {
                Err(Error::Input(refusal)) => Some((
                    refusal.reason(),
                    refusal.row(),
                    refusal.field().map(str::to_owned),
                    refusal.location().map(|location| location.steps().to_vec()),
                )),
                _ => None,
            };
            assert_eq!(
                refused,
                Some((
                    Some(Reason::Unframeable),
                    Some(1),
                    Some(String::from("tags")),
                    Some(first_tag())
                )),
                "the second row dropped its first tag"
            );
        }
    }

    mod given_a_field_that_the_walk_gave_already {
        use super::*;

        #[test]
        fn refuses_the_second_entry() {
            let users = record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")));
            let mut slots = Default::default();

            let first = RecordEncryptFold::entry(&users, &mut slots, "email").is_ok();
            let second = RecordEncryptFold::entry(&users, &mut slots, "email").err();

            assert!(first, "the first entry of a field should be taken");
            assert_eq!(
                second,
                Some(Unencryptable::DuplicateKey),
                "the second entry of a field should be refused"
            );
        }
    }
}
