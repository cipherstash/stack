//! A record: a value with named fields, where each field has a declaration
//! of its own.
//!
//! | File | What it has |
//! |---|---|
//! | `mod` | [`record()`], and [`RecordDeclaration`]: the calls that add a field |
//! | `field` | [`WithField`], and the three traits that say what can be a field |
//! | `sink` | The sink of the walk of a record |
//!
//! A record is an operation: [`record()`] starts a declaration. A record
//! writes no output of its own. The encrypted record is a map of what the
//! declaration of each field writes, under the name of the field.
//!
//! A record is not an adapter: a record has several declarations inside
//! it, one for each field.

mod declared;
mod field;
mod sink;

pub(crate) use declared::DeclaredRecord;
pub(crate) use field::{
    FieldContext, FoldedFields, RecordDecryptFold, RecordEncryptFold, RecordFields, UnderAFieldPath,
};
pub use field::{FieldDeclaration, TakesTheBind, TakesThePartition, WithField, WithPassthrough};

use crate::__private::PrivateTrait;
use crate::context::{
    AtMostFour, IntoBind, IntoPartition, IntoPath, Labelled, OuterContext, PathSegment,
};
use crate::encrypt::{
    Bind, BindDeclaration, Declaration, Partition, PartitionDeclaration, Passthrough, Path,
    PathDeclaration, PathLabelling,
};

/// The start of a record. [`record()`] returns it.
///
/// A `Record` has no field, so it encrypts nothing. A `Record` takes a
/// path, a partition, a bind, and a field: see [`RecordDeclaration`]. A
/// record with no path adds no path to its fields. Each field then states
/// its whole path.
#[derive(Clone, Copy)]
pub struct Record;

/// A record: a value with named fields, such as a struct. Each field has
/// a name and a declaration of its own.
///
/// A record can have a path of its own. A field does not name the record,
/// so the same field can go into another record.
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
/// partition, then its bind, then its fields. Each call before the first
/// field can be left out. What is before the first field belongs to the
/// record. A call out of that order does not compile:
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
/// # A record with no path
///
/// A record can state no path. Each field then states its whole path. The
/// key context of a field is the same in both forms below: the same key
/// descriptor and the same additional authenticated data (AAD).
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
/// let on_the_field = record().partition(TenantId(42u64)).field(
///     "email",
///     ciphertext().path(segment!("users")).path(segment!("email")),
/// );
/// # let _ = (on_the_record, on_the_field);
/// ```
///
/// On the tree route, a value sealed by one form opens under the other. On
/// the typed route, it does so only when no segment of the path is a label.
/// With a labelled path, the record with a path stores its own segments
/// around its map. The record with no path stores the whole path on each
/// field. So each form refuses the typed output of the other.
///
/// In a record with no path,
/// `.field("email", ciphertext().path(segment!("email")))` has the context
/// `(email)`. A field with the path `email` in any other record with no
/// path has the same context. So state the table in the path of each
/// field, as `users` is above.
///
/// A field of a record with no path can label its path, or not. A
/// ciphertext field needs a path of its own:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, record, RecordDeclaration as _};
///
/// // The field would have no path at all.
/// let user = record().field("email", ciphertext());
/// ```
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
/// [`Error::ContextMismatch`](crate::Error::ContextMismatch). So a field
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
/// A labelled path segment or a label that the record states before its
/// first field is stored once, in an
/// [`UnderContext`](crate::output::UnderContext) around the map. A field
/// stores only what it states itself. A record that states no labelled
/// segment and no label has an `UnderContext` too, with an empty path and
/// an empty list of labels. A record with no path has an empty path around
/// its map. The value of each field then has the whole path, when the path
/// is a label.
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
///   with [`Error::ContextMismatch`](crate::Error::ContextMismatch) before
///   any key is requested. It does not open: the AAD of the field has the
///   tenant, so it fails with [`Error::Aead`](crate::Error::Aead), after
///   the key is requested.
/// - A [`passthrough()`](crate::encrypt::passthrough()) field and a
///   [`json_tree()`](crate::encrypt::json_tree()) field have no typed
///   output. So a record with such a field has none.
pub fn record() -> Record {
    Record
}

impl PrivateTrait for Record {}

impl Declaration for Record {
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// A record takes a path.
impl PathDeclaration for Record {}

/// The first segment of the path of a record can be a label, or not.
impl<Segment> PathLabelling<Segment> for Record {}

/// A record with no path takes a partition. Each field has a path of its
/// own, so the context of each field has a path before the partition.
impl PartitionDeclaration for Record {}

/// A record with no path takes a bind. Each field has a path of its own,
/// so the context of each field has a path before the bind.
impl BindDeclaration for Record {}

/// A record with a path takes a partition.
impl<P> PartitionDeclaration for Path<Record, P> where P: IntoPath {}

/// A record with a path takes a bind.
impl<P> BindDeclaration for Path<Record, P> where P: IntoPath {}

/// A declaration that takes a field: a record.
///
/// | Declaration | Takes a field |
/// |---|---|
/// | [`record()`] | Yes. Each field then states its whole path |
/// | A record with a path | Yes |
/// | A record with a partition, or with a bind | Yes |
/// | A record with a field | Yes |
/// | Every other declaration | No |
///
/// [`RecordDeclaration`] has the methods. Every type with this trait has
/// them.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take a field",
    label = "this is not a record",
    note = "only a record takes a field: `record().field(..)`"
)]
pub trait TakesAField: Declaration {
    /// Whether the path of the record is a label: [`IsALabel`] or
    /// [`NotALabel`]. [`NoPath`] for a record with no path.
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
/// A record takes a field with or without a path of its own. Its paths,
/// its partition, and its bind, if it has them, go before its first field.
/// A record with a field takes another field, and nothing else.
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
    /// The context of the field starts with the paths of the record, if it
    /// has any. The components of `field` follow. The partition and the
    /// bind of the record follow those. In a record with no path, `field`
    /// states the whole path.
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
        WithField(self, name, Passthrough)
    }
}

impl<T> RecordDeclaration for T where T: TakesAField {}

/// The path of a record is a label.
#[doc(hidden)]
pub enum IsALabel {}

/// The path of a record is not a label.
#[doc(hidden)]
pub enum NotALabel {}

/// The record has no path. The path of a field can then be a label, or
/// not.
#[doc(hidden)]
pub enum NoPath {}

/// The record has a partition, or a bind.
#[doc(hidden)]
pub enum Has {}

/// The record has no partition, or no bind.
#[doc(hidden)]
pub enum HasNot {}

/// A record with no path takes a field. Each field states its whole path.
impl TakesAField for Record {
    type PathLabel = NoPath;
    type Partition = HasNot;
    type Bind = HasNot;
}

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

    /// `outer` for a field of this record: with the partition and the
    /// bind of the record, and with its paths.
    fn for_a_field(self, outer: OuterContext) -> OuterContext;
}

/// A record with no path, or with paths: the paths of the record, if it
/// has any, go before the paths of each field.
impl<RECORD> RecordBase for RECORD
where
    RECORD: RecordPaths,
{
    type DecryptPartitions = ();
    type DecryptBinds = ();

    fn for_a_field(self, outer: OuterContext) -> OuterContext {
        outer.in_record(self.preceding(OuterContext::empty()))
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

    fn for_a_field(self, outer: OuterContext) -> OuterContext {
        let (record, outer) = self.inside(outer);
        record.for_a_field(outer)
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

    fn for_a_field(self, outer: OuterContext) -> OuterContext {
        let (record, outer) = self.inside(outer);
        record.for_a_field(outer)
    }
}
