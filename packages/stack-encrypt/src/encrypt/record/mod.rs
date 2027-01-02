//! A record: a value with named fields, where each field has a declaration
//! of its own.
//!
//! | File | What it has |
//! |---|---|
//! | `mod` | [`record()`], and [`RecordDeclaration`]: the calls that add a field |
//! | `only_field` | [`OnlyField`]: one field of a record, alone |
//! | `field_declaration` | The three traits that say what can be a field: [`FieldDeclaration`], [`TakesThePartition`], and [`TakesTheBind`] |
//! | `sink` | The sink of the walk of a record |
//! | `with_field` | [`WithField`]: a record with one more field |
//!
//! A record is an operation: [`record()`] starts a declaration. A record
//! writes no output of its own. The encrypted record is a map of what the
//! declaration of each field writes, under the name of the field.
//!
//! A record is not an adapter: a record has several declarations inside
//! it, one for each field.

mod declared;
mod field_declaration;
mod only_field;
mod sink;
mod with_field;

pub(crate) use only_field::LabelsToExpect;
pub use only_field::OnlyField;

pub(crate) use declared::DeclaredRecord;
pub(crate) use field_declaration::{FieldContext, UnderAFieldPath};
pub use field_declaration::{FieldDeclaration, TakesTheBind, TakesThePartition};
#[cfg(feature = "dynamic")]
pub(crate) use sink::RecordSink;
#[cfg(feature = "dynamic")]
pub(crate) use with_field::{stage_record, FieldNotStaged, FieldSlot};
pub(crate) use with_field::{FoldedFields, RecordEncryptFold, RecordFields};
pub use with_field::{WithField, WithPassthrough};

use crate::__private::PrivateTrait;
use crate::context::{
    AtMostFour, FieldValues, ForAnOnlyField, IntoBind, IntoPartition, IntoPath, Labelled,
    OuterContext, PathSegment,
};
use crate::encrypt::{
    passthrough, Bind, BindDeclaration, Declaration, Partition, PartitionDeclaration, Path,
    PathDeclaration, PathLabelling,
};
use crate::Error;

/// The start of a record. [`record()`] returns it.
///
/// A `Record` has no field yet, so it encrypts nothing. It takes a path.
/// A record with a path takes a partition, a bind, and a field: see
/// [`RecordDeclaration`].
#[derive(Clone, Copy)]
pub struct Record;

/// A record: a value with named fields, such as a struct. Each field has
/// a name and a declaration of its own.
///
/// A record has a path of its own. A field does not name the record, so
/// the same field can go into another record.
///
/// ```
/// use stack_encrypt::context::{given, TenantId};
/// use stack_encrypt::encrypt::{ciphertext, passthrough, record};
/// use stack_encrypt::encrypt::{Declaration as _, RecordDeclaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().path(segment!("email"));
///
/// // The context of `email` is `((users, email), (tenant_id, tenant))`.
/// let user = record()
///     .path(segment!("users"))
///     .partition(given::<TenantId<u64>>())
///     .field("email", email)
///     .field("id", passthrough());
/// # let _ = user;
/// ```
///
/// The calls go in one order: the paths of the record, then its
/// partition, then its bind, then its fields. What is before the first
/// field belongs to the record. A call out of that order does not
/// compile:
///
/// ```compile_fail
/// use stack_encrypt::context::TenantId;
/// use stack_encrypt::encrypt::{ciphertext, record};
/// use stack_encrypt::encrypt::{Declaration as _, RecordDeclaration as _};
/// use stack_encrypt::segment;
///
/// // The partition of a record goes before its fields.
/// let user = record()
///     .path(segment!("users"))
///     .field("email", ciphertext().path(segment!("email")))
///     .partition(TenantId(42u64));
/// ```
///
/// # The partition and the bind of a record
///
/// A record has no ciphertext of its own. So a partition or a bind on a
/// record is a short form. It is the partition or the bind of every field.
/// In the context of a field, it goes after the path of the field, as it
/// does when the field says it:
///
/// ```
/// use stack_encrypt::context::TenantId;
/// use stack_encrypt::encrypt::{ciphertext, record};
/// use stack_encrypt::encrypt::{Declaration as _, RecordDeclaration as _};
/// use stack_encrypt::segment;
///
/// // In both records, the context of `email` is
/// // `((users, email), (tenant_id, 42))`.
/// let on_the_record = record()
///     .path(segment!("users"))
///     .partition(TenantId(42u64))
///     .field("email", ciphertext().path(segment!("email")));
///
/// let on_the_field = record().path(segment!("users")).field(
///     "email",
///     ciphertext()
///         .path(segment!("email"))
///         .partition(TenantId(42u64)),
/// );
/// # let _ = (on_the_record, on_the_field);
/// ```
///
/// A field in the clear has no context. It takes no partition and no
/// bind.
///
/// # Decryption
///
/// To decrypt, a record opens the fields that the stored record has. A
/// stored record that lacks a field is not refused, because a database
/// query can select some of the columns of a row. The type that the caller
/// names decides what a missing field means. See
/// [A record](crate::encrypt#a-record).
///
/// # A label of a record
///
/// A partition or a bind of a record can be a
/// [label](crate::context::label()). Each ciphertext field then stores a
/// copy of the label, so that one field can be read without the others. A
/// field that is a [`sequence()`](crate::encrypt::sequence()) stores a
/// copy in each element. A field in the clear stores none.
///
/// To decrypt, the record compares the copies of each of its labels,
/// before any key is requested. A stored record with two values for one
/// label is refused with
/// [`Error::ContextMismatch`]. So a field
/// that was moved from the record of another tenant does not open, also
/// when the caller says no tenant. The record must have another copy of
/// the label for that: in another ciphertext field, or in another element
/// of a sequence field.
///
/// The check has limits:
///
/// - A labelled partition or bind that one field declares is not
///   compared. Only that field stores it. So two fields can each declare a
///   labelled bind, with two values.
/// - A record with one ciphertext field has one copy, so it has nothing to
///   compare. A field moved into it opens. For a `given` label, only
///   [`expect`](crate::decrypt::DecryptCall::expect) refuses that field.
///   A label with its value in the declaration refuses it already.
/// - A batch, `sequence().each(record()..)`, checks each row alone. Two
///   rows of two tenants in one batch are not refused.
/// - A whole stored record of another tenant has copies that agree. For a
///   [`given`](crate::context::given()) label, only
///   [`expect`](crate::decrypt::DecryptCall::expect) refuses that record. A
///   label with its value in the declaration refuses it already.
///
/// # The typed output
///
/// With [`typed()`](crate::encrypt::EncryptCall::typed), a record returns
/// a [`Map`](crate::output::Map) with one [`Entry`](crate::output::Entry)
/// for each field, in the order of the declaration. Each entry has the
/// typed output of its field.
///
/// Each field states its plaintext with
/// [`of`](crate::encrypt::Ciphertext::of), and the type of its entry names
/// it: the field `ciphertext().of::<String>()` has an
/// `Entry<Encrypted<String>>`. A record with a field that states no
/// plaintext has no typed output. A field of `of::<Option<T>>()` takes a
/// null, and an order index or a match index gives it no term. A field of
/// `of::<T>()` refuses a null with
/// [`Reason::FieldType`](crate::error::refusal::Reason::FieldType), before
/// any key is requested. The compiler does not check the value of a field.
///
/// A passthrough field states its plaintext with
/// [`of`](crate::encrypt::Passthrough::of) too. The field
/// `passthrough().of::<u64>()` has an
/// `Entry<output::Passthrough<u64>>`: the value itself, with no encryption
/// and no frame. A visitor is given the value through
/// [`Visitor::passthrough`](crate::output::Visitor::passthrough). The short
/// form [`passthrough`](RecordDeclaration::passthrough) states no
/// plaintext, so a record with it has no typed output.
///
/// The typed output has an entry for every field of the declaration. So a
/// stored record that lacks a field has no typed output. The tree route
/// opens such a record, with no entry for the field.
///
/// A labelled path segment or a label that the record states before its
/// first field is stored once, in an
/// [`UnderContext`](crate::output::UnderContext) around the map. A field stores only what it states itself. A record that
/// states no labelled segment and no label has an `UnderContext` too, with
/// an empty path and an empty list of labels.
///
/// A visitor of the output is still given the full path of each value. It
/// is given every label too: the labels stored around the value first,
/// then its own. The key descriptor and the AAD of each field are the ones
/// of the tree route.
///
/// ```
/// use stack_encrypt::context::{given, label, TenantId};
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{
///     ciphertext, record, sequence, Declaration as _, EncryptionDeclaration as _,
///     RecordDeclaration as _,
/// };
/// use stack_encrypt::output::{Encrypted, Entry, Get as _, HList, Map, UnderContext};
/// use stack_encrypt::{segment, Decrypt, Encrypt, StackCipher};
/// use vitaminc_protected::OpaqueDebug;
/// use zeroize::Zeroize;
///
/// #[derive(Encrypt, Decrypt, Zeroize, OpaqueDebug, PartialEq)]
/// struct User {
///     email: String,
///     name: String,
/// }
///
/// // One row: the tenant once, around the map of the two fields.
/// type Row = UnderContext<
///     HList![TenantId<u64>],
///     Map<HList![Entry<Encrypted<String>>, Entry<Encrypted<String>>]>,
/// >;
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let users = || {
///     sequence().each(
///         record()
///             .path(segment!("users"))
///             .partition(label(given::<TenantId<u64>>()))
///             .field("email", ciphertext().of::<String>().path(segment!("email")))
///             .field("name", ciphertext().of::<String>().path(segment!("name"))),
///     )
/// };
/// let ada = || User {
///     email: "ada@example.com".into(),
///     name: "Ada".into(),
/// };
///
/// let rows: Vec<Row> = users()
///     .encrypt(vec![ada()], &cipher.default_keyset())
///     .typed()
///     .with_partition(TenantId(42))
///     .await?;
///
/// // Each row has the tenant once. Its fields have no copy of it.
/// let tenant: &TenantId<u64> = rows[0].labels().get();
/// assert_eq!(tenant, &TenantId(42), "each row should have the tenant of the call");
///
/// // The caller gave the tenant, so the call must expect it. The caller
/// // is the tenant 42. A row of another tenant is refused.
/// let opened: Vec<User> = users()
///     .decrypt_typed(rows, &cipher)
///     .expect(TenantId(42u64))
///     .await?;
/// assert!(opened == [ada()], "the rows should open to the values that were sealed");
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// The typed output of a record has costs that the tree route does not:
///
/// - It has every field. A `Map` cannot lack an entry, so it cannot be a
///   database row of which a query selected some of the columns.
/// - A value taken out of a record has only what is stated on it. The path
///   and the labels of the record are in the `UnderContext` around the map,
///   not in the value. To open a field, open the record that it is in.
/// - Each label of the record is stored once, so there are no copies to
///   compare. A field moved from the row of another tenant is not refused
///   with [`Error::ContextMismatch`] before
///   any key is requested. It does not open: the AAD of the field has the
///   tenant, so it fails with [`Error::Aead`], after
///   the key is requested.
/// - A [`passthrough()`](crate::encrypt::passthrough()) field with no
///   `of`, and a [`json_tree()`](crate::encrypt::json_tree()) field, have
///   no typed output. So a record with such a field has none.
pub fn record() -> Record {
    Record
}

impl PrivateTrait for Record {}

impl Declaration for Record {
    type GivenPartitions = ();
    type GivenBinds = ();

    /// The data of a record with no field. Each field adds itself to it.
    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic(
        self,
        outer: OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        crate::dynamic::DynamicRecord::with_no_field(&outer)
            .map(crate::dynamic::DynamicDeclaration::Record)
    }
}

/// A record takes a path.
impl PathDeclaration for Record {}

/// The first segment of the path of a record can be a label, or not.
impl<Segment> PathLabelling<Segment> for Record {}

/// A record with a path takes a partition.
impl<P> PartitionDeclaration for Path<Record, P> where P: IntoPath {}

/// A record with a path takes a bind.
impl<P> BindDeclaration for Path<Record, P> where P: IntoPath {}

/// A declaration that takes a field: a record with a path.
///
/// | Declaration | Takes a field |
/// |---|---|
/// | [`record()`] | No. It has no path yet |
/// | A record with a path | Yes |
/// | A record with a partition, or with a bind | Yes |
/// | A record with a field | Yes |
/// | Every other declaration | No |
///
/// [`RecordDeclaration`] has the methods. Every type with this trait has
/// them.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take a field",
    label = "this is not a record with a path",
    note = "a record takes a field once it has a path: `record().path(..).field(..)`",
    note = "only a record takes a field"
)]
pub trait TakesAField: Declaration {
    /// Whether the path of the record is a label: [`IsALabel`] or
    /// [`NotALabel`].
    #[doc(hidden)]
    type PathLabel;

    /// Whether the record has a partition: [`Has`] or [`HasNot`].
    #[doc(hidden)]
    type Partition;

    /// Whether the record has a bind: [`Has`] or [`HasNot`].
    #[doc(hidden)]
    type Bind;
}

/// The methods of a record that takes a field: [`field`](Self::field)
/// and [`passthrough`](Self::passthrough).
///
/// A record takes a field once it has a path. Its partition and its bind,
/// if it has them, go before its first field. A record with a field takes
/// another field, and nothing else.
///
/// The encrypted value of a record is a map. Each field is under its
/// name, as the outputs of its declaration:
///
/// | Field | Under its name |
/// |---|---|
/// | `.field("email", ciphertext()..)` | `c`: the sealed value. Then one node for each label |
/// | `.field("id", passthrough())`, or `.passthrough("id")` | `passthrough`: the value in the clear, not authenticated |
///
/// Only a type with [`TakesAField`] has this trait. So the methods are
/// not there for a declaration that takes no field.
pub trait RecordDeclaration: TakesAField {
    /// This record with the field `name`. The field is encrypted as
    /// `field` says.
    ///
    /// The value to encrypt is a map, such as a struct. The entry `name`
    /// of that map is walked into the sink of `field`.
    ///
    /// The context of the field starts with the paths of the record. The
    /// components of `field` follow. The partition and the bind of the
    /// record follow those.
    ///
    /// A record with two fields of one name, or with two ciphertext fields
    /// of one context, is refused when it runs. Each of two fields of one
    /// context would open the sealed value of the other. The refusal comes
    /// before the value is walked, and before any key is requested.
    ///
    /// When the field's value has a shape or a type that `field` does not
    /// take, the record refuses the value when the code runs. No key is
    /// requested. The error names the field. An error from further inside
    /// the value names its location. For one element of a sequence, the
    /// location is the field, then the element.
    ///
    /// To decrypt, the record opens the field when the stored record has
    /// it. A stored record that lacks the field is not refused. The opened
    /// value then has no entry for the field. See
    /// [A record](crate::encrypt#a-record).
    fn field<D>(self, name: &'static str, field: D) -> WithField<Self, D>
    where
        D: FieldDeclaration<Self::PathLabel>
            + TakesThePartition<Self::Partition>
            + TakesTheBind<Self::Bind>,
    {
        WithField(self, name, field)
    }

    /// This record with the field `name`. The field stays in the clear.
    ///
    /// It is a short form of `.field(name, passthrough())`. The field has
    /// no context. Nothing authenticates its value.
    fn passthrough(self, name: &'static str) -> WithPassthrough<Self> {
        WithField(self, name, passthrough())
    }

    /// One field of this record, alone. The field is encrypted as `field`
    /// says. Its path is the path that `field` states.
    ///
    /// The field has the context that it has in the whole record. The paths
    /// of the record come first. The components of `field` follow, and then
    /// the partition and the bind of the record. So a value of the field sealed
    /// alone opens as that field of the whole record. A field of the whole
    /// record opens alone too.
    ///
    /// The value to encrypt is the value of the field, and not a map. The
    /// caller gives what the record takes, as for the whole record: a
    /// [`given`](crate::context::given()) partition or bind.
    ///
    /// A field alone is the only field of its record. So this method
    /// follows the path, the partition, or the bind of the record, and no
    /// field.
    ///
    /// # A value that the record reads from a field
    ///
    /// A record can read its partition or its bind from one of its fields,
    /// as [`from_field`](crate::context::from_field()) says. A field alone
    /// has no other field to read it from. So the caller gives that value,
    /// as for a [`given`](crate::context::given()) value:
    ///
    /// | The whole record | The field alone |
    /// |---|---|
    /// | `from_field::<K>(..)` | `given::<K>()` |
    /// | `label(from_field::<K>(..))` | `label(given::<K>())` |
    ///
    /// At encryption, the caller gives the value with `with_partition(..)`
    /// or `with_bind(..)`. A call without it does not compile. At
    /// decryption, the caller gives a value that is not a label, and
    /// expects a label with `expect(..)`. A query has no bind.
    ///
    /// The whole record compares a labelled value with its field. The field
    /// alone has no field to compare it with, so the caller must expect the
    /// label. A call with no `expect(..)` for it is refused with
    /// [`Error::ContextMismatch`] before any key is requested. A typed call
    /// with no `expect(..)` does not compile.
    ///
    /// So one record value gives the whole record and each field alone. A
    /// value sealed alone with the bind 7 opens as the field of the whole
    /// record that reads 7 from its field. A field of that record opens
    /// alone with the bind 7.
    ///
    /// ```
    /// use stack_encrypt::context::{from_field, given, label, TenantId, UniqueId};
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, passthrough, record, Declaration as _, EncryptionDeclaration as _,
    ///     RecordDeclaration as _,
    /// };
    /// use stack_encrypt::{segment, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // `with_detected_credentials` reads the credentials from the environment,
    /// // or from the profile that `npx stash auth login` writes.
    /// # #[cfg(feature = "http")]
    /// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
    /// let cipher = StackCipher::with_detected_credentials().await?;
    /// # drop(cipher); Ok(()) }
    /// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
    /// let users = record()
    ///     .path(segment!("users"))
    ///     .partition(label(given::<TenantId<u64>>()))
    ///     .bind(from_field::<UniqueId<u64>>("id"));
    /// let email = ciphertext().of::<String>().path(segment!("email"));
    ///
    /// // The whole record reads the bind from its field `id`.
    /// let _whole = users
    ///     .field("id", passthrough().of::<u64>())
    ///     .field("email", email);
    /// // The field alone takes the bind from the caller.
    /// let email_alone = users.only(email);
    ///
    /// // The email of the user 7, as the whole record of the user 7 seals it.
    /// let sealed = email_alone
    ///     .encrypt(String::from("ada@example.com"), &cipher.default_keyset())
    ///     .with_partition(TenantId(42u64))
    ///     .with_bind(UniqueId(7u64))
    ///     .await?;
    /// let opened: String = email_alone
    ///     .decrypt(sealed, &cipher)
    ///     .expect(TenantId(42u64))
    ///     .with_bind(UniqueId(7u64))
    ///     .await?;
    /// assert_eq!(opened, "ada@example.com", "the email should open alone");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    fn only<D>(self, field: D) -> OnlyField<<Self as RecordOfAnOnlyField>::Record, D>
    where
        Self: RecordOfAnOnlyField,
        D: FieldDeclaration<Self::PathLabel>
            + TakesThePartition<Self::Partition>
            + TakesTheBind<Self::Bind>,
    {
        let labels = self.labels_to_expect();
        OnlyField(self.record_of_an_only_field(), field, labels)
    }
}

impl<T> RecordDeclaration for T where T: TakesAField {}

/// The path of a record is a label.
#[doc(hidden)]
pub enum IsALabel {}

/// The path of a record is not a label.
#[doc(hidden)]
pub enum NotALabel {}

/// The record has a partition, or a bind.
#[doc(hidden)]
pub enum Has {}

/// The record has no partition, or no bind.
#[doc(hidden)]
pub enum HasNot {}

/// A record with a path takes a field.
impl<A> TakesAField for Path<A, PathSegment>
where
    A: RecordPaths,
{
    type PathLabel = NotALabel;
    type Partition = HasNot;
    type Bind = HasNot;
}

/// A record with a labelled path takes a field.
impl<A> TakesAField for Path<A, Labelled<PathSegment>>
where
    A: RecordPaths,
{
    type PathLabel = IsALabel;
    type Partition = HasNot;
    type Bind = HasNot;
}

/// A record with a partition takes a field.
impl<A, P> TakesAField for Partition<A, P>
where
    A: TakesAField + RecordBase,
    P: IntoPartition,
    Self: Declaration,
{
    type PathLabel = A::PathLabel;
    type Partition = Has;
    type Bind = A::Bind;
}

/// A record with a bind takes a field.
impl<A, B> TakesAField for Bind<A, B>
where
    A: TakesAField + RecordBase,
    B: IntoBind,
    Self: Declaration,
{
    type PathLabel = A::PathLabel;
    type Partition = A::Partition;
    type Bind = Has;
}

/// A record before its fields. It has a record of a field alone.
///
/// The record of a field alone is this record with a change to each part
/// that it reads from a field. The caller gives that part.
/// [`ForAnOnlyField`] says how. A record that reads no value from a field
/// is its own record of a field alone.
///
/// A record with a field does not have this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a field alone is the only field of its record",
    label = "this record has a field already",
    note = "call `only(..)` after the path, the partition, or the bind of the record, and \
            before any field"
)]
pub trait RecordOfAnOnlyField: RecordBase {
    /// The record of a field alone.
    type Record;

    /// This record as the record of a field alone.
    fn record_of_an_only_field(self) -> Self::Record;

    /// The keys of the labels of this record that a decryption of a field
    /// alone must expect. [`ForAnOnlyField`] gives the key of each part.
    fn labels_to_expect(&self) -> LabelsToExpect;
}

/// The paths of a record are the paths of the record of a field alone.
impl<A, P> RecordOfAnOnlyField for Path<A, P>
where
    Self: RecordBase,
{
    type Record = Self;

    fn record_of_an_only_field(self) -> Self {
        self
    }

    /// A path is not a label that a call expects.
    fn labels_to_expect(&self) -> LabelsToExpect {
        LabelsToExpect::none()
    }
}

impl<A, P> RecordOfAnOnlyField for Partition<A, P>
where
    A: RecordOfAnOnlyField,
    P: IntoPartition,
    P::Source: ForAnOnlyField<P>,
    Self: RecordBase,
{
    type Record = Partition<A::Record, <P::Source as ForAnOnlyField<P>>::Part>;

    fn record_of_an_only_field(self) -> Self::Record {
        let Partition(record, partition) = self;
        Partition(record.record_of_an_only_field(), P::Source::part(partition))
    }

    fn labels_to_expect(&self) -> LabelsToExpect {
        let key = P::Source::label_to_expect(&self.1);
        self.0.labels_to_expect().with_partition(key)
    }
}

impl<A, B> RecordOfAnOnlyField for Bind<A, B>
where
    A: RecordOfAnOnlyField,
    B: IntoBind,
    B::Source: ForAnOnlyField<B>,
    Self: RecordBase,
{
    type Record = Bind<A::Record, <B::Source as ForAnOnlyField<B>>::Part>;

    fn record_of_an_only_field(self) -> Self::Record {
        let Bind(record, bind) = self;
        Bind(record.record_of_an_only_field(), B::Source::part(bind))
    }

    fn labels_to_expect(&self) -> LabelsToExpect {
        let key = B::Source::label_to_expect(&self.1);
        self.0.labels_to_expect().with_bind(key)
    }
}

/// The paths of a record: a [`Record`], or a path over one.
///
/// Only this crate implements this trait, and only this crate calls its
/// method.
#[doc(hidden)]
pub trait RecordPaths: Declaration {
    /// `paths` with the paths of this record before every path that it
    /// has.
    fn preceding(self, paths: OuterContext) -> OuterContext;
}

impl RecordPaths for Record {
    fn preceding(self, paths: OuterContext) -> OuterContext {
        paths
    }
}

/// A path over the paths of a record is the next path of that record.
impl<A, P> RecordPaths for Path<A, P>
where
    A: RecordPaths,
    P: IntoPath,
{
    fn preceding(self, paths: OuterContext) -> OuterContext {
        self.0.preceding(self.1.preceding(paths))
    }
}

/// A record before its first field: its paths, then its partition, then
/// its bind.
///
/// Only this crate implements this trait, and only this crate calls its
/// methods.
#[doc(hidden)]
pub trait RecordBase: Declaration {
    /// The partitions that the caller gives to decrypt.
    type DecryptPartitions: AtMostFour;

    /// The binds that the caller gives to decrypt.
    type DecryptBinds: AtMostFour;

    /// This record for a query: its paths and its partition, and no bind.
    /// A term is never derived under a bind.
    type Query;

    /// This record for a query. Only a query of a field alone calls it.
    fn into_query(self) -> Self::Query;

    /// `outer` for a field of this record: with the partition and the
    /// bind of the record, and with its paths.
    fn for_a_field(self, outer: OuterContext) -> OuterContext;

    /// `outer` with the value of each partition and bind of this record
    /// that is read from a field, from `fields`. The fold calls it before
    /// [`for_a_field`](Self::for_a_field). Then `for_a_field` takes each
    /// value.
    ///
    /// # Errors
    ///
    /// The refusal of a value, as
    /// [`from_field`](crate::context::from_field()) lists them.
    fn with_field_values(
        &self,
        outer: OuterContext,
        fields: &FieldValues<'_>,
    ) -> Result<OuterContext, Error>;
}

impl<A, P> RecordBase for Path<A, P>
where
    Self: RecordPaths,
{
    type DecryptPartitions = ();
    type DecryptBinds = ();
    type Query = Self;

    fn into_query(self) -> Self {
        self
    }

    fn for_a_field(self, outer: OuterContext) -> OuterContext {
        outer.in_record(self.preceding(OuterContext::empty()))
    }

    /// A path is not read from a field.
    fn with_field_values(
        &self,
        outer: OuterContext,
        _: &FieldValues<'_>,
    ) -> Result<OuterContext, Error> {
        Ok(outer)
    }
}

impl<A, P> RecordBase for Partition<A, P>
where
    A: RecordBase,
    P: IntoPartition,
    Self: Declaration,
    P::GivenAtDecryption<A::DecryptPartitions>: AtMostFour,
{
    type DecryptPartitions = P::GivenAtDecryption<A::DecryptPartitions>;
    type DecryptBinds = A::DecryptBinds;
    type Query = Partition<A::Query, P>;

    fn into_query(self) -> Self::Query {
        Partition(self.0.into_query(), self.1)
    }

    fn for_a_field(self, outer: OuterContext) -> OuterContext {
        let (record, outer) = self.inside(outer);
        record.for_a_field(outer)
    }

    fn with_field_values(
        &self,
        outer: OuterContext,
        fields: &FieldValues<'_>,
    ) -> Result<OuterContext, Error> {
        let outer = self.0.with_field_values(outer, fields)?;
        Ok(match self.1.read_from(fields)? {
            Some(value) => outer.with_partition_from_a_field(value, self.1.label()),
            None => outer,
        })
    }
}

impl<A, B> RecordBase for Bind<A, B>
where
    A: RecordBase,
    B: IntoBind,
    Self: Declaration,
    B::GivenAtDecryption<A::DecryptBinds>: AtMostFour,
{
    type DecryptPartitions = A::DecryptPartitions;
    type DecryptBinds = B::GivenAtDecryption<A::DecryptBinds>;
    /// A query has no bind.
    type Query = A::Query;

    fn into_query(self) -> Self::Query {
        self.0.into_query()
    }

    fn for_a_field(self, outer: OuterContext) -> OuterContext {
        let (record, outer) = self.inside(outer);
        record.for_a_field(outer)
    }

    fn with_field_values(
        &self,
        outer: OuterContext,
        fields: &FieldValues<'_>,
    ) -> Result<OuterContext, Error> {
        let outer = self.0.with_field_values(outer, fields)?;
        Ok(match self.1.read_from(fields)? {
            Some(value) => outer.with_bind_from_a_field(value, self.1.label()),
            None => outer,
        })
    }
}
