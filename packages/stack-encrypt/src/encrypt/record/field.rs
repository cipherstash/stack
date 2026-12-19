//! The fields of a record: the [`WithField`] adapter, and
//! [`FieldDeclaration`].

use recipher_aead::decrypt::{Either, Nothing};
use recipher_aead::plaintext::__private::discard_one;
use recipher_aead::plaintext::{
    AnySink, FixedType, Logical, Path as PlacePath, Physical, Sink, Step, TakesMap, TakesNull,
    TakesPassthrough, TakesScalar, TakesSeq,
};
use recipher_aead::{Decrypt, EncryptError, EncryptMap, Node, Plaintext, Refusal, Unencryptable};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{
    label_differs, value_in, AtMostFour, Given, IntoBind, IntoPartition, IntoPath, Labelled,
    OuterContext, PathSegment, TenantId, UniqueId,
};
use crate::decrypt::{DecryptFold, DecryptionDeclaration, Decrypts, ExpectsBind, ExpectsPartition};
use crate::encrypt::record::sink::RecordSink;
use crate::encrypt::record::{Has, HasNot, IsALabel, NotALabel, RecordBase, TakesAField};
use crate::encrypt::traits::walk;
use crate::encrypt::{
    outputs, Bind, BindDeclaration, Ciphertext, Declaration, EncryptCall, EncryptFold,
    EncryptionDeclaration, Encrypts, Partition, PartitionDeclaration, Passthrough, Path,
    PathLabelling, WalkError,
};
use crate::error::refusal::{self, Reason};
use crate::{CipherText, ContextPiece, Encrypt, Error, KeysetCipher, Pending, StackCipherText};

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
/// | [`ciphertext()`](crate::encrypt::ciphertext) with no path | No. Two such fields of one record would have one context |
/// | With a path | When its path is a label and the path of the record is one, or when neither is |
/// | With a partition or a bind | When the value is in the declaration |
/// | With a [`given`](crate::context::given()) partition or bind | No. The record takes the `given` one |
/// | A record | No |
/// | [`equality()`](crate::encrypt::equality()) alone, or a [query](crate::encrypt::Declaration::query) | No |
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
    note = "a ciphertext field needs a path of its own: `ciphertext().path(segment!(\"email\"))`",
    note = "a record is not a field of a record"
)]
pub trait FieldDeclaration<PathLabel>: Declaration + FieldContext {}

/// A field in the clear has no context. So it needs no path.
impl<PathLabel> FieldDeclaration<PathLabel> for Passthrough {}

/// What the path of a field is over: a
/// [`ciphertext()`](crate::encrypt::ciphertext), or an earlier path of
/// the same kind. Only this crate implements it.
///
/// The text of the trait is what the compiler says for a path over
/// another declaration, such as a record or a query.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "`{Self}` with a path cannot be a field of a record",
    label = "a field with a path is a ciphertext, with or without an index",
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
    /// The context of the ciphertext of this field, under `outer`. `None`
    /// for a field in the clear: it has no context.
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>>;
}

impl FieldContext for Passthrough {
    fn field_context(&self, _: OuterContext) -> Option<ContextPiece<'static>> {
        None
    }
}

impl FieldContext for Ciphertext {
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

impl<PathLabel> UnderAFieldPath<PathLabel> for Ciphertext {}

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
impl TakesThePartition<Has> for Passthrough {}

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
impl TakesTheBind<Has> for Passthrough {}

/// One field of a record, as the fold has it: its name, and its pending
/// outputs or its pending plaintext.
type Folded<'a, T, K> = (&'static str, Pending<'a, T, K>);

/// The steps of encryption for a record. Only this crate implements this
/// trait, and only this crate calls its methods.
#[doc(hidden)]
pub trait RecordEncryptFold: Declaration {
    /// What the walk stages for each field.
    type Staged: Default + 'static;

    /// The sink of one entry of the record: the sink of one of its fields.
    type Entry<'s>: AnySink<Error = WalkError>
    where
        Self: 's;

    /// The sink of the field `key`.
    ///
    /// # Errors
    ///
    /// - `UnknownKey` when the record has no field `key`.
    /// - `DuplicateKey` when the walk gave the field `key` already.
    fn entry<'s>(
        &'s self,
        staged: &'s mut Self::Staged,
        key: &str,
    ) -> Result<Self::Entry<'s>, Unencryptable>;

    /// The first field that the walk gave no entry for.
    fn missing(&self, staged: &Self::Staged) -> Option<&'static str>;

    /// Fold each field, in the order of the declaration. Each field is
    /// added to `fields`.
    ///
    /// Returns `outer` as each field gets it: with the partition, the
    /// bind and the paths of the record.
    fn fold_encrypt_fields<'a, K>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
        fields: &mut Vec<Folded<'a, StackCipherText, K>>,
    ) -> OuterContext
    where
        K: 'static;
}

/// A record with no field yet takes no entry.
impl<R> RecordEncryptFold for R
where
    R: RecordBase,
{
    type Staged = ();
    type Entry<'s>
        = Nothing<WalkError>
    where
        Self: 's;

    fn entry<'s>(&'s self, (): &'s mut (), _: &str) -> Result<Nothing<WalkError>, Unencryptable> {
        Err(Unencryptable::UnknownKey)
    }

    fn missing(&self, (): &()) -> Option<&'static str> {
        None
    }

    fn fold_encrypt_fields<'a, K>(
        self,
        (): (),
        _: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
        _: &mut Vec<Folded<'a, StackCipherText, K>>,
    ) -> OuterContext
    where
        K: 'static,
    {
        self.for_a_field(outer)
    }
}

/// What the walk stages for one field, and whether the walk gave the
/// field.
pub struct FieldStaged<S> {
    staged: S,
    walked: bool,
}

impl<S> Default for FieldStaged<S>
where
    S: Default,
{
    fn default() -> Self {
        Self {
            staged: S::default(),
            walked: false,
        }
    }
}

/// Adds the name of a field to an error about that field's value.
///
/// A record gives the value of each field to the declaration of that
/// field. The declaration does not know the field's name. So when the
/// declaration refuses the value for its shape, the error names no field.
/// `InField` receives the value first and passes it on. When that error
/// comes back, `InField` adds the field's name to it.
///
/// Two examples are a sequence in a field with a
/// [`ciphertext()`](crate::encrypt::ciphertext), and a scalar in a field
/// with a [`sequence()`](crate::encrypt::sequence()).
///
/// Only an error about the whole value of the field gets the name. An
/// error from further inside the value, such as for one element of a
/// sequence, comes back unchanged.
pub struct InField<S> {
    name: &'static str,
    sink: S,
}

impl<S> InField<S> {
    /// Return `result`. If `result` is an error about the shape of the
    /// field's whole value, add the field's name to the error first.
    fn named<T>(name: &'static str, result: Result<T, WalkError>) -> Result<T, WalkError> {
        result.map_err(|error| match error {
            EncryptError::Shape(refusal) if is_a_wrong_shape(&refusal) => {
                let place = PlacePath::new(vec![Step::Key(name.to_owned())]);
                EncryptError::Shape(Refusal::new(refusal.reason(), place))
            }
            other => other,
        })
    }
}

/// Whether `refusal` is about the shape of a whole value: the value is
/// not a scalar, not a sequence, or not a map. Such a refusal has an empty
/// path, because nothing has added a place to it yet.
fn is_a_wrong_shape(refusal: &Refusal) -> bool {
    let wrong_shape = matches!(
        refusal.reason(),
        Unencryptable::NotAScalar | Unencryptable::NotASequence | Unencryptable::NotAMap
    );
    wrong_shape && refusal.path().steps().is_empty()
}

/// `InField` accepts a value of every shape, as the sink that it wraps
/// does. So `checked()` returns `InField` itself.
impl<S> Sink for InField<S>
where
    S: AnySink<Error = WalkError>,
{
    type Ok = S::Ok;
    type Error = WalkError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<S> TakesScalar for InField<S>
where
    S: AnySink<Error = WalkError>,
{
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<S::Ok, WalkError> {
        Self::named(self.name, self.sink.scalar(ty, value))
    }
}

impl<S> TakesNull for InField<S>
where
    S: AnySink<Error = WalkError>,
{
    fn null(self) -> Result<S::Ok, WalkError> {
        Self::named(self.name, self.sink.null())
    }

    fn omitted_null(self) -> Result<S::Ok, WalkError> {
        Self::named(self.name, self.sink.omitted_null())
    }

    fn typed_null(self, ty: FixedType) -> Result<S::Ok, WalkError> {
        Self::named(self.name, self.sink.typed_null(ty))
    }
}

impl<S> TakesSeq for InField<S>
where
    S: AnySink<Error = WalkError>,
{
    type Seq = S::Seq;

    fn seq(self, len: Option<usize>) -> Result<S::Seq, WalkError> {
        Self::named(self.name, self.sink.seq(len))
    }
}

impl<S> TakesMap for InField<S>
where
    S: AnySink<Error = WalkError>,
{
    type Map = S::Map;

    fn map(self, len: Option<usize>) -> Result<S::Map, WalkError> {
        Self::named(self.name, self.sink.map(len))
    }
}

impl<S> TakesPassthrough for InField<S>
where
    S: AnySink<Error = WalkError>,
{
    type Passthrough = S::Passthrough;

    fn passthrough(self) -> Result<S::Passthrough, WalkError> {
        Self::named(self.name, self.sink.passthrough())
    }
}

impl<A, D> RecordEncryptFold for WithField<A, D>
where
    A: RecordEncryptFold,
    D: EncryptFold,
{
    type Staged = (A::Staged, FieldStaged<D::StagedPlaintext>);
    type Entry<'s>
        = Either<A::Entry<'s>, InField<<D::Sink<'s> as Sink>::Checked>>
    where
        Self: 's;

    fn entry<'s>(
        &'s self,
        staged: &'s mut Self::Staged,
        key: &str,
    ) -> Result<Self::Entry<'s>, Unencryptable> {
        let (before, field) = staged;
        if key != self.1 {
            return self.0.entry(before, key).map(Either::Left);
        }
        if field.walked {
            return Err(Unencryptable::DuplicateKey);
        }
        field.walked = true;
        // The compiler does not check the shape of a field's value. So the
        // field's declaration checks the value when the code runs. A
        // ciphertext field refuses a value that is not a scalar or a null.
        // A passthrough field takes every shape. `InField` adds the
        // field's name to an error about the shape.
        Ok(Either::Right(InField {
            name: self.1,
            sink: self.2.sink(&mut field.staged).checked(),
        }))
    }

    fn missing(&self, staged: &Self::Staged) -> Option<&'static str> {
        let (before, field) = staged;
        self.0.missing(before).or((!field.walked).then_some(self.1))
    }

    fn fold_encrypt_fields<'a, K>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
        fields: &mut Vec<Folded<'a, StackCipherText, K>>,
    ) -> OuterContext
    where
        K: 'static,
    {
        let WithField(record, name, field) = self;
        let (before, staged) = staged;
        let outer = record.fold_encrypt_fields(before, cipher, outer, fields);
        // A field whose value is a null that is not stored has no entry. A
        // database query that selects some of the columns of a row leaves
        // out a field in the same way. So the field reads back as `None`.
        if !D::is_omitted(&staged.staged) {
            fields.push((
                name,
                field.fold_encrypt(staged.staged, cipher, outer.clone()),
            ));
        }
        outer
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

    /// Fold each field of the declaration that `encrypted` has, in the
    /// order of the declaration. Each of those fields is added to
    /// `fields`. A field that `encrypted` lacks is not added. So no key is
    /// requested for it, and the opened map has no entry for it.
    ///
    /// Returns `outer` as each field gets it.
    ///
    /// # Errors
    ///
    /// - `not_an_object` when `encrypted` is not a map.
    /// - `repeated_key` when `encrypted` has a field twice.
    fn fold_decrypt_fields<'a, K>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
        fields: &mut Vec<Folded<'a, Node<Plaintext>, K>>,
    ) -> Result<OuterContext, Error>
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
        _: &mut StackCipherText,
        _: CipherRef<'a, K>,
        outer: OuterContext,
        _: &mut Vec<Folded<'a, Node<Plaintext>, K>>,
    ) -> Result<OuterContext, Error>
    where
        K: 'a,
    {
        Ok(self.for_a_field(outer))
    }
}

impl<A, D> RecordDecryptFold for WithField<A, D>
where
    A: RecordDecryptFold,
    D: DecryptFold,
{
    type DecryptPartitions = A::DecryptPartitions;
    type DecryptBinds = A::DecryptBinds;

    fn fold_decrypt_fields<'a, K>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
        fields: &mut Vec<Folded<'a, Node<Plaintext>, K>>,
    ) -> Result<OuterContext, Error>
    where
        K: 'a,
    {
        let WithField(record, name, field) = self;
        let outer = record.fold_decrypt_fields(encrypted, cipher.clone(), outer, fields)?;
        // A database query can select some of the columns of a row. So a
        // stored record can lack a field. The record opens the fields that
        // it has. The type that the caller names decides what a missing
        // field means.
        if let Some(mut outputs) = outputs::take_field(encrypted, name)? {
            fields.push((
                name,
                field.fold_decrypt(&mut outputs, cipher, outer.clone()),
            ));
        }
        Ok(outer)
    }
}

/// The fields of a record, by reference: the name and the context of each.
/// Also the labels of the record.
///
/// Only this crate implements this trait, and only this crate calls its
/// methods.
#[doc(hidden)]
pub trait RecordFields {
    /// Add the name and the context of each field to `fields`, in the order
    /// of the declaration. A field in the clear has no context.
    fn fields(&self, fields: &mut Vec<(&'static str, Option<ContextPiece<'static>>)>);

    /// Add the key of each partition and each bind of the record that is a
    /// label to `keys`. A label of a field's own is not added.
    fn labels(&self, keys: &mut Vec<&'static str>);
}

/// A record with no field yet has none to add.
impl<R> RecordFields for R
where
    R: RecordBase,
{
    fn fields(&self, _: &mut Vec<(&'static str, Option<ContextPiece<'static>>)>) {}

    fn labels(&self, keys: &mut Vec<&'static str>) {
        RecordBase::labels(self, keys);
    }
}

impl<A, D> RecordFields for WithField<A, D>
where
    A: RecordFields,
    D: FieldContext,
{
    fn fields(&self, fields: &mut Vec<(&'static str, Option<ContextPiece<'static>>)>) {
        self.0.fields(fields);
        fields.push((self.1, self.2.field_context(OuterContext::empty())));
    }

    fn labels(&self, keys: &mut Vec<&'static str>) {
        self.0.labels(keys);
    }
}

/// Why `record` cannot run, if it cannot.
///
/// The components of a record are the same for each field. So two fields
/// have one context when the components that each field has are the same.
/// A sealed value of one field would then open as the value of the other.
///
/// # Errors
///
/// - `duplicate_field` when two fields have one name. It names the second
///   field;
/// - `shared_identity` when two ciphertext fields have one context. It
///   names the second field.
fn refusal<R>(record: &R) -> Option<Error>
where
    R: RecordFields,
{
    let mut fields = Vec::new();
    record.fields(&mut fields);
    let earlier = |place: usize| fields[..place].iter();
    let named_twice = fields
        .iter()
        .enumerate()
        .find(|(place, (name, _))| earlier(*place).any(|(other, _)| other == name));
    if let Some((_, (name, _))) = named_twice {
        return Some(refused(Reason::DuplicateField, name));
    }
    let one_context = fields.iter().enumerate().find(|(place, (_, context))| {
        context.is_some() && earlier(*place).any(|(_, other)| other == context)
    });
    one_context.map(|(_, (name, _))| refused(Reason::SharedIdentity, name))
}

/// Why the stored record `encrypted` cannot be opened as `record`: two
/// copies of one label of the record differ.
///
/// A partition or a bind of a record is the partition or the bind of
/// every field. So each ciphertext field stores a copy of each label of
/// the record. A field that is a `sequence()` stores a copy in each
/// element. A field in the clear stores none. A label of a field's own is
/// not compared.
///
/// The copies are compared as values, not as bytes. A copy whose bytes
/// are not the value of a label is left out. The field that reads that
/// copy refuses it with `not_label`.
///
/// # Errors
///
/// [`Error::ContextMismatch`] when two copies of one label have two
/// values. The error has the first copy that differs from the first copy
/// that is read as a value.
///
/// The copies are read in the order of the declaration. A field in the
/// clear, a field with no copy, and a copy that is not a value are
/// skipped. So the copy that the others must equal is not always the copy
/// of the first field.
fn copies_differ<R>(record: &R, encrypted: &StackCipherText) -> Option<Error>
where
    R: RecordFields,
{
    let mut keys = Vec::new();
    record.labels(&mut keys);
    if keys.is_empty() {
        return None;
    }
    let mut fields = Vec::new();
    record.fields(&mut fields);
    let with_a_context = fields
        .iter()
        .filter(|(_, context)| context.is_some())
        .map(|(name, _)| *name);
    let mut copies = Vec::new();
    for name in with_a_context {
        outputs::label_copies(encrypted, name, &keys, &mut copies);
    }
    keys.into_iter().find_map(|key| {
        let mut values = copies
            .iter()
            .filter(|(copy, _)| *copy == key)
            .filter_map(|(_, frame)| value_in(frame));
        let first = values.next()?;
        values
            .find(|value| *value != first)
            .map(|value| label_differs(key, value))
    })
}

/// The refusal of a record for `reason`, about the field `name`.
fn refused(reason: Reason, name: &str) -> Error {
    refusal::Error::bad_plan(reason).in_field(name).into_crate()
}

/// The names of `fields`, and what is pending for each, in the same order.
fn names_and_pending<T>(fields: Vec<(&'static str, T)>) -> (Vec<&'static str>, Vec<T>) {
    fields.into_iter().unzip()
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

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        RecordSink::new(self, staged)
    }

    /// Fold each field under the context of the record. The outputs of
    /// each field go under the name of the field.
    ///
    /// The returned `Pending` fails, before any key is requested, with:
    ///
    /// - `duplicate_field` when two fields have one name;
    /// - `shared_identity` when two ciphertext fields have one context;
    /// - what a field fails with.
    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        if let Some(error) = refusal(&self) {
            return Pending::failed(cipher, error);
        }
        let mut fields = Vec::new();
        drop(self.fold_encrypt_fields(staged, cipher, outer, &mut fields));
        let (names, pending) = names_and_pending(fields);
        Pending::collect(cipher, pending).map(move |outputs| map_of(names, outputs))
    }

    /// A record is always stored, even with no entry.
    fn is_omitted(_: &Self::StagedPlaintext) -> bool {
        false
    }
}

/// A record has a path. So each ciphertext in it has a context.
impl<A, D> EncryptionDeclaration for WithField<A, D>
where
    Self: EncryptFold + RecordFields,
{
    /// Encrypt `value` as this record says. See
    /// [`EncryptionDeclaration::encrypt`].
    ///
    /// A record whose fields repeat a name, or that has two ciphertext
    /// fields of one context, is refused first. The value is then not
    /// walked into the sink of the record, so nothing is staged. It is
    /// walked into a sink that keeps nothing instead, so that it is wiped
    /// as a walk wipes it.
    fn encrypt<'a, V, K>(
        self,
        value: V,
        cipher: &'a KeysetCipher<'_, K>,
    ) -> EncryptCall<'a, Self, K, Self::GivenPartitions, Self::GivenBinds, V>
    where
        Self: Encrypts<V>,
        V: Encrypt,
        K: 'static,
    {
        match refusal(&self) {
            Some(error) => {
                discard_one(value);
                EncryptCall::new(self, Err(error), cipher)
            }
            None => walk(self, value, cipher),
        }
    }
}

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
    type Encrypted = StackCipherText;

    fn stage(&self, value: V, staged: &mut Self::StagedPlaintext) -> Result<(), WalkError> {
        value.visit_map(self.sink(staged))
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
    /// - [`Error::ContextMismatch`] when two copies of one label of the
    ///   record differ;
    /// - `not_an_object` when the encrypted value is not a map;
    /// - `repeated_key` when the map has a field twice;
    /// - what a field fails with.
    ///
    /// The record does not open a field that the map lacks. The record
    /// does not refuse the map for it either. The opened map has no entry
    /// for that field.
    fn fold_decrypt<'a, K>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        if let Some(error) = refusal(&self).or_else(|| copies_differ(&self, encrypted)) {
            return Pending::failed(cipher, error);
        }
        let mut fields = Vec::new();
        let folded = self
            .fold_decrypt_fields(encrypted, cipher.clone(), outer, &mut fields)
            .map(|_| fields);
        match folded.map(names_and_pending) {
            Ok((names, pending)) => {
                Pending::collect(cipher, pending).map(move |opened| opened_map_of(names, opened))
            }
            Err(error) => Pending::failed(cipher, error),
        }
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
    T: Decrypt,
    T::Sink: TakesMap,
{
}

/// A record with a labelled partition of the type `V`. The caller can say
/// what it expects that label to be, with
/// [`expect`](crate::decrypt::DecryptCall::expect).
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait RecordExpectsPartition<V> {}

impl<A, T> RecordExpectsPartition<TenantId<T>> for Partition<A, Labelled<TenantId<T>>> where
    A: RecordBase
{
}

impl<A, T> RecordExpectsPartition<TenantId<T>> for Partition<A, Labelled<Given<TenantId<T>>>> where
    A: RecordBase
{
}

/// The bind of a record is after its partition.
impl<A, B, V> RecordExpectsPartition<V> for Bind<A, B> where A: RecordExpectsPartition<V> {}

impl<A, D, V> RecordExpectsPartition<V> for WithField<A, D> where A: RecordExpectsPartition<V> {}

impl<A, D, V> ExpectsPartition<V> for WithField<A, D>
where
    Self: DecryptFold,
    A: RecordExpectsPartition<V>,
{
}

/// A record with a labelled bind of the type `V`. See
/// [`RecordExpectsPartition`].
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait RecordExpectsBind<V> {}

impl<A, T> RecordExpectsBind<UniqueId<T>> for Bind<A, Labelled<UniqueId<T>>> where A: RecordBase {}

impl<A, T> RecordExpectsBind<UniqueId<T>> for Bind<A, Labelled<Given<UniqueId<T>>>> where
    A: RecordBase
{
}

impl<A, D, V> RecordExpectsBind<V> for WithField<A, D> where A: RecordExpectsBind<V> {}

impl<A, D, V> ExpectsBind<V> for WithField<A, D>
where
    Self: DecryptFold,
    A: RecordExpectsBind<V>,
{
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::MapSink as _;

    use super::*;
    use crate::cipher::walk_opened;
    use crate::context::label;
    use crate::encrypt::traits::walk_refusal;
    use crate::encrypt::{ciphertext, record, RecordDeclaration as _};
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, sealed_node};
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
        let mut staged = D::StagedPlaintext::default();
        value
            .visit(declaration.sink(&mut staged).checked())
            .map(drop)
            .map_err(|error| walk_refusal(error, None))?;
        declaration
            .fold_encrypt(staged, &cipher.default_keyset(), OuterContext::empty())
            .await
    }

    /// What `declaration` opens from `encrypted`, with no outer context:
    /// each field and its plaintext.
    async fn decrypt<D>(
        cipher: &StackCipher<FakeDataKeySource>,
        declaration: D,
        mut encrypted: StackCipherText,
    ) -> Result<Vec<(String, Node<Plaintext>)>, Error>
    where
        D: DecryptFold,
    {
        let outer = OuterContext::empty().at_decryption();
        let opened = declaration
            .fold_decrypt(&mut encrypted, cipher.into(), outer)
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
    fn field_of(encrypted: &mut StackCipherText, name: &str) -> StackCipherText {
        outputs::take_field(encrypted, name)
            .expect("the encrypted record should be a map")
            .expect("the encrypted record should have the field")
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

            let mut encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let email = keys(field_of(&mut encrypted, "email"));
            let id = keys(field_of(&mut encrypted, "id"));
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

            let mut encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let opened: Result<String, _> = cipher
                .decrypt(
                    sealed_node(field_of(&mut encrypted, "email")),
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

            let mut encrypted = encrypt(&cipher, users, OnlyEmail)
                .await
                .expect("the record should encrypt");

            let opened: Result<String, _> = cipher
                .decrypt(
                    sealed_node(field_of(&mut encrypted, "email")),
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

            let mut encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            let opened: Result<String, _> = cipher
                .decrypt(
                    sealed_node(field_of(&mut encrypted, "email")),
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

            let mut encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");

            assert_eq!(
                keys(field_of(&mut encrypted, "email")),
                ["c", "tenant_id", "unique_id"],
                "the field should have its ciphertext and both labels"
            );
            assert_eq!(
                keys(field_of(&mut encrypted, "id")),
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

            let mut encrypted = encrypt(
                &cipher,
                users,
                std::collections::BTreeMap::from([("email", "ada@example.com"), ("name", "Ada")]),
            )
            .await
            .expect("the record should encrypt");

            let email: Result<String, _> = cipher
                .decrypt(
                    sealed_node(field_of(&mut encrypted, "email")),
                    (("users", "email"), ("unique_id", 9u64)),
                )
                .await;
            let name: Result<String, _> = cipher
                .decrypt(
                    sealed_node(field_of(&mut encrypted, "name")),
                    ("users", "name"),
                )
                .await;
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

            let mut encrypted = encrypt(&cipher, users(), OnlyEmail)
                .await
                .expect("the record should encrypt");

            assert_eq!(
                keys(field_of(&mut encrypted, "email")),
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
        match refusal(record) {
            Some(Error::Input(refused)) => {
                Some((refused.reason(), refused.field().map(str::to_owned)))
            }
            _ => None,
        }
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
            let mut encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");
            drop(outputs::take_field(&mut encrypted, "id"));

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
            let mut encrypted = encrypt(&cipher, users(), ada())
                .await
                .expect("the record should encrypt");
            let not_a_map = sealed_node(field_of(&mut encrypted, "email"));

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
            let mut staged = Default::default();

            let none_walked = RecordEncryptFold::missing(&users, &staged);
            let walked = RecordEncryptFold::entry(&users, &mut staged, "email").is_ok();
            let one_walked = RecordEncryptFold::missing(&users, &staged);

            assert!(walked, "the entry of a field should be taken");
            assert_eq!(
                none_walked,
                Some("email"),
                "the first field of the declaration should be the first that is missing"
            );
            assert_eq!(
                one_walked,
                Some("id"),
                "a field that the walk gave should not be missing"
            );
        }

        #[test]
        fn names_no_field_when_the_walk_gave_each() {
            let users = record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")));
            let mut staged = Default::default();

            let walked = RecordEncryptFold::entry(&users, &mut staged, "email").is_ok();

            assert!(walked, "the entry of a field should be taken");
            assert_eq!(
                RecordEncryptFold::missing(&users, &staged),
                None,
                "no field should be missing"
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
            let mut staged = Default::default();

            let first = RecordEncryptFold::entry(&users, &mut staged, "email").is_ok();
            let second = RecordEncryptFold::entry(&users, &mut staged, "email").err();

            assert!(first, "the first entry of a field should be taken");
            assert_eq!(
                second,
                Some(Unencryptable::DuplicateKey),
                "the second entry of a field should be refused"
            );
        }
    }
}
