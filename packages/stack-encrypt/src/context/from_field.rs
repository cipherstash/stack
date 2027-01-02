//! A partition or a bind of a record whose value is a field of the
//! plaintext: [`from_field`].

use core::any::Any;
#[cfg(all(feature = "dynamic", feature = "test-support"))]
use core::any::TypeId;
use core::marker::PhantomData;

use recipher_aead::{Decrypt, OwnedFrame};

use crate::__private::PrivateTrait;
use crate::context::{
    given, Given, IntoBind, IntoPartition, Label, LabelValue, Labelled, TenantId, UniqueId,
};
use crate::encrypt::operations::value_in_frame;
use crate::encrypt::outputs::passthrough_in;
use crate::encrypt::record::RecordBase;
use crate::error::refusal::{self, Reason};
use crate::{ContextPiece, Error, IntoContext, IntoNonEmpty, PassthroughFrame, StackCipherText};

/// A partition or a bind of a record, whose value is a passthrough field of
/// the record. [`from_field`] returns it.
///
/// `K` is the kind of the partition or the bind, such as `UniqueId<u64>`.
pub struct FromField<K> {
    /// The name of the passthrough field.
    field: &'static str,
    /// The kind of the partition or the bind.
    kind: PhantomData<fn() -> K>,
}

impl<K> Clone for FromField<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K> Copy for FromField<K> {}

impl<K> PrivateTrait for FromField<K> {}

/// The partition or the bind of a record whose value is the passthrough
/// field `field` of each plaintext.
///
/// A record binds each value to its own ID with it. The caller gives no
/// value, so a batch of records takes it too:
///
/// ```
/// use stack_encrypt::context::{from_field, given, TenantId, UniqueId};
/// use stack_encrypt::encrypt::{ciphertext, passthrough, record};
/// use stack_encrypt::encrypt::{Declaration as _, RecordDeclaration as _};
/// use stack_encrypt::segment;
///
/// // For the account with the `id` 7, the context of `email` is
/// // `((accounts, email), (tenant_id, tenant), (unique_id, 7))`.
/// let account = record()
///     .path(segment!("accounts"))
///     .partition(given::<TenantId<u64>>())
///     .bind(from_field::<UniqueId<u64>>("id"))
///     .field("id", passthrough().of::<u64>())
///     .field("email", ciphertext().of::<String>().path(segment!("email")));
/// # let _ = account;
/// ```
///
/// # The type of the value
///
/// The value is an integer, or text or bytes that are not empty. The field
/// states the same type as the kind. For a text ID, that type is
/// `NonEmpty<String>`. For bytes, it is `NonEmpty<Vec<u8>>`:
///
/// ```
/// use stack_encrypt::context::{from_field, UniqueId};
/// use stack_encrypt::encrypt::{ciphertext, passthrough, record};
/// use stack_encrypt::encrypt::{Declaration as _, RecordDeclaration as _};
/// use stack_encrypt::{segment, NonEmpty};
///
/// let user = record()
///     .path(segment!("users"))
///     .bind(from_field::<UniqueId<NonEmpty<String>>>("id"))
///     .field("id", passthrough().of::<NonEmpty<String>>())
///     .field("email", ciphertext().of::<String>().path(segment!("email")));
/// # let _ = user;
/// ```
///
/// A `NonEmpty<String>` is kept in the clear as the same bytes as a `String`.
/// In a record written by hand, the `id` of the caller's own type can be a
/// `String`. A row with an empty `id` is refused with the reason `field_type`,
/// before any key is requested.
///
/// # Where the value comes from
///
/// | Step | The value |
/// |---|---|
/// | Encryption | The field `id` of the plaintext |
/// | Decryption | The passthrough field `id` of the stored record |
///
/// For the account with the `id` 7, each field has the key context and the
/// AAD of the same record with
/// `.bind(given::<UniqueId<u64>>())` and `.with_bind(UniqueId(7u64))`.
///
/// The record reads the value after the walk of the plaintext, and before
/// it seals its first field. At decryption, it reads the value before any
/// key is requested. A [`label`](crate::context::label()) in front stores
/// the value beside each sealed field too. Decryption then compares that
/// label with the passthrough field.
///
/// # What the caller gives
///
/// - At encryption, the caller gives no value. A call with
///   `with_partition(..)` or `with_bind(..)` for this part does not
///   compile.
/// - At decryption, a bind takes no `expect(..)`, because each record has
///   its own value.
/// - At decryption, a partition takes `expect(..)` with the tenant that
///   the caller expects, such as `expect(TenantId(42u64))`. A record of
///   another tenant is refused with [`Error::ContextMismatch`] before any
///   key is requested. A call with no `expect(..)` for the tenant is
///   refused the same way. A typed call with no `expect(..)` does not
///   compile.
///
/// # A field alone
///
/// A [field alone](crate::encrypt::RecordDeclaration::only) of the
/// record has no other field to read the value from. In the field alone,
/// the part is [`given::<K>()`](crate::context::given()), and the caller
/// gives the value at each call. A labelled part is `label(given::<K>())`.
/// So a field alone of the account 7 takes `with_bind(UniqueId(7u64))`. It
/// has the key context of the field of the account 7.
///
/// The whole record compares a labelled part with its field. The field
/// alone has no field to compare the label with. So a decryption of the
/// field alone must expect the label, for a partition and for a bind, such
/// as `expect(UniqueId(7u64))`. A call with no `expect(..)` for the label
/// is refused with [`Error::ContextMismatch`] before any key is requested.
/// A typed call with no `expect(..)` does not compile.
///
/// # What a bind read from a field protects
///
/// A passthrough field is not encrypted and not authenticated. The bind
/// puts its value in the key context of each sealed field. So:
///
/// - A sealed field moved to a record with another `id` does not open.
/// - A changed `id`, or two `id`s that change places, stop the sealed
///   fields from opening.
/// - A whole record copied over another record opens as the record that it
///   copies. It has the `id` and the sealed fields of that record.
/// - Two records with one `id` have one key context. So read the bind from
///   a unique field, such as the primary key.
///
/// # Refusals
///
/// A record refuses these values before any key is requested. Each refusal
/// names the field.
///
/// These are refusals of the declaration:
///
/// - `field_missing` when the record has no field of the name;
/// - `not_passthrough` when the field is encrypted;
/// - `field_type` when the value is not of the type of the kind, or is
///   empty.
///
/// The derive checks the name, the passthrough, and the type when the code
/// compiles. So a stored record that the derive writes never meets these
/// three.
///
/// On the tree route, decryption reads the value from the encrypted
/// record. These are refusals of the record to decrypt:
///
/// - `field_missing` when the record to decrypt lacks the field;
/// - `outputs_not_map` when the field is not a map of outputs;
/// - `no_passthrough_node` when the field has no node under `passthrough`;
/// - `repeated_key` when the field has more than one node under
///   `passthrough`;
/// - `not_passthrough` when that node is not a value in the clear, or is
///   not the frame of one value;
/// - `field_type` when the value is not of the type of the kind, or is
///   empty.
///
/// # Only in a record
///
/// A value read from a field goes on a record. It goes after the paths of
/// the record and before its fields. That record can be the declaration
/// inside `sequence().each(..)`. Then each record of the sequence reads
/// its own field.
///
/// It does not compile with `partition(..)` or `bind(..)` anywhere else. A
/// ciphertext alone has no fields to read. A JSON document has none
/// either. A field of a record takes the partition and the bind of its
/// record:
///
/// ```compile_fail
/// use stack_encrypt::context::{from_field, UniqueId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let note = ciphertext()
///     .of::<String>()
///     .path(segment!("notes"))
///     .bind(from_field::<UniqueId<u64>>("id"));
/// ```
///
/// The compiler says "a value read from a field is for the partition or
/// the bind of a record".
pub fn from_field<K>(field: &'static str) -> FromField<K> {
    FromField {
        field,
        kind: PhantomData,
    }
}

impl<K> FromField<K> {
    /// The kind, with the value of the field from `fields`.
    ///
    /// # Errors
    ///
    /// As [`FieldValues::value_of`] refuses the value.
    pub(crate) fn read<V>(&self, fields: &FieldValues<'_>, kind: fn(V) -> K) -> Result<K, Error>
    where
        V: Decrypt + Clone + 'static,
    {
        fields.value_of(self.field).map(kind)
    }
}

/// A tenant read from a field. The caller gives none.
impl<V> IntoPartition for FromField<TenantId<V>>
where
    V: IntoNonEmpty + IntoContext<'static> + Decrypt + Clone + 'static,
{
    type Given<Inner> = Inner;
    type Source = ReadFromAField;
    type GivenAtDecryption<Inner> = Inner;

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        None
    }

    fn read_from(&self, fields: &FieldValues<'_>) -> Result<Option<ContextPiece<'static>>, Error> {
        self.read(fields, TenantId)
            .map(|tenant| Some(tenant.into_context()))
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn field_to_read(&self) -> Option<(&'static str, TypeId)> {
        Some((self.field, TypeId::of::<V>()))
    }
}

/// A unique ID read from a field. The caller gives none.
impl<V> IntoBind for FromField<UniqueId<V>>
where
    V: IntoNonEmpty + IntoContext<'static> + Decrypt + Clone + 'static,
{
    type Given<Inner> = Inner;
    type Source = ReadFromAField;
    type GivenAtDecryption<Inner> = Inner;

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        None
    }

    fn read_from(&self, fields: &FieldValues<'_>) -> Result<Option<ContextPiece<'static>>, Error> {
        self.read(fields, UniqueId)
            .map(|id| Some(id.into_context()))
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn field_to_read(&self) -> Option<(&'static str, TypeId)> {
        Some((self.field, TypeId::of::<V>()))
    }
}

/// Where the value of a partition or a bind comes from: a field of the
/// record. [`from_field`] makes such a part.
#[doc(hidden)]
pub struct ReadFromAField;

/// Where the value of a partition or a bind comes from: the declaration,
/// or the caller.
#[doc(hidden)]
pub struct NotReadFromAField;

/// A source of the value of a partition or a bind that the declaration `D`
/// takes.
///
/// Every declaration that takes a partition or a bind takes a value from
/// the declaration or the caller. Only a record before its fields takes a
/// value read from a field. A ciphertext alone has no fields to read. A
/// field of a record takes the partition and the bind of its record.
///
/// `partition(..)` and `bind(..)` are bounded by this trait, for the
/// [`IntoPartition::Source`] or the [`IntoBind::Source`] of the part. So
/// the compiler refuses `from_field` anywhere else, with the text of this
/// trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a value read from a field is for the partition or the bind of a record",
    label = "this value is read from a field, and this declaration has no fields",
    note = "put it on the record, before its fields: `record().path(..).bind(from_field::<UniqueId<u64>>(\"id\"))`",
    note = "a ciphertext alone has no fields, and a field of a record takes the partition and the bind of its record"
)]
pub trait PartOf<D> {}

impl<D> PartOf<D> for NotReadFromAField {}

/// A value read from a field is a part of a record before its fields.
#[diagnostic::do_not_recommend]
impl<D> PartOf<D> for ReadFromAField where D: RecordBase {}

/// The partition or the bind `P` in the record of a field alone, by the
/// source of its value.
///
/// A field alone is the only field of its record. So it has no other
/// field to read a value from, and the caller gives the value.
/// [`only`](crate::encrypt::RecordDeclaration::only) gives each partition
/// and bind of the record to this trait, for the source of its value:
///
/// | Part of the record | Part of the record of the field alone |
/// |---|---|
/// | A value not read from a field | The same part |
/// | `from_field::<K>(..)` | `given::<K>()` |
/// | `label(from_field::<K>(..))` | `label(given::<K>())` |
///
/// The caller gives the value of a `given` part at each call. So the field
/// alone has the context of the field of the whole record whose field has
/// that value.
///
/// The whole record compares a labelled part with its field. The field
/// alone has no field for that. So a decryption of the field alone must
/// expect the label. [`label_to_expect`](Self::label_to_expect) gives its
/// key, and the field alone refuses a call that does not expect it.
#[doc(hidden)]
pub trait ForAnOnlyField<P> {
    /// The part in the record of the field alone.
    type Part;

    /// `part` in the record of the field alone.
    fn part(part: P) -> Self::Part;

    /// The key of the label of `part` that a decryption of the field alone
    /// must expect, or `None` when it has none.
    fn label_to_expect(part: &P) -> Option<&'static str>;
}

/// A value not read from a field is the same part in a field alone.
impl<P> ForAnOnlyField<P> for NotReadFromAField {
    type Part = P;

    fn part(part: P) -> P {
        part
    }

    fn label_to_expect(_: &P) -> Option<&'static str> {
        None
    }
}

/// The caller gives a value that the whole record reads from a field.
impl<K> ForAnOnlyField<FromField<K>> for ReadFromAField
where
    K: IntoContext<'static>,
{
    type Part = Given<K>;

    fn part(_: FromField<K>) -> Given<K> {
        given()
    }

    /// The part is not a label.
    fn label_to_expect(_: &FromField<K>) -> Option<&'static str> {
        None
    }
}

/// The caller gives a labelled value that the whole record reads from a
/// field. It is a label in the field alone too.
///
/// The whole record compares the label with its field. The field alone has
/// no field to compare it with, so a decryption must expect the label.
impl<K> ForAnOnlyField<Labelled<FromField<K>>> for ReadFromAField
where
    K: IntoContext<'static>,
    Labelled<FromField<K>>: Label,
{
    type Part = Labelled<Given<K>>;

    fn part(_: Labelled<FromField<K>>) -> Labelled<Given<K>> {
        Labelled(given())
    }

    fn label_to_expect(_: &Labelled<FromField<K>>) -> Option<&'static str> {
        Some(<Labelled<FromField<K>> as Label>::KEY)
    }
}

/// A labelled tenant read from a field is a label under `tenant_id`.
impl<T> Label for Labelled<FromField<TenantId<T>>>
where
    T: LabelValue,
{
    const KEY: &'static str = <Labelled<TenantId<T>> as Label>::KEY;
}

/// A labelled unique ID read from a field is a label under `unique_id`.
impl<T> Label for Labelled<FromField<UniqueId<T>>>
where
    T: LabelValue,
{
    const KEY: &'static str = <Labelled<UniqueId<T>> as Label>::KEY;
}

/// The passthrough field `name` among `fields`. Each item is the name of a
/// field, and what the caller has of it when it is a passthrough field.
///
/// A record can read a partition or a bind from such a field only. The fold
/// of a record finds the field with this function, and has its value. The
/// reader of a record in the data finds it so too, and has its declaration.
///
/// # Errors
///
/// Each refusal names the field:
///
/// - `field_missing` when no field has the name;
/// - `not_passthrough` when the field is not a passthrough field.
pub(crate) fn passthrough_field<'n, FOUND>(
    name: &str,
    fields: impl IntoIterator<Item = (&'n str, Option<FOUND>)>,
) -> Result<FOUND, refusal::Error> {
    let refused = |reason| refusal::Error::bad_plan(reason).in_field(name);
    let (_, found) = fields
        .into_iter()
        .find(|(field, _)| *field == name)
        .ok_or_else(|| refused(Reason::FieldMissing))?;
    found.ok_or_else(|| refused(Reason::NotPassthrough))
}

/// The value of each passthrough field of one record, as the fold of the
/// record finds it. A field that is not a passthrough field is there too,
/// with no value, so that a refusal can say that the field is encrypted.
///
/// The fold of a record adds each field as it goes down to the part of the
/// record before its first field. That part reads the value of a partition
/// or a bind from a field here.
///
/// The type is `pub` because a method of `IntoPartition` and `IntoBind`
/// takes it. Its module is private, so code outside this crate cannot name
/// it.
pub struct FieldValues<'r>(Vec<(&'r str, Option<FieldValue<'r>>)>);

/// The value of one passthrough field of a record, where a fold finds it.
pub(crate) enum FieldValue<'r> {
    /// The staged value of a passthrough field, at encryption. It is the
    /// value itself for a passthrough of a stated plaintext, and an
    /// [`OwnedFrame`] for one that states none.
    Staged(&'r dyn Any),
    /// The typed output of a passthrough field, at decryption: an
    /// [`output::Passthrough`](crate::output::Passthrough) of the value.
    Output(&'r dyn Any),
    /// The stored outputs of a passthrough field, at decryption on the tree
    /// route. `None` when the stored record lacks the field.
    Stored(Option<&'r StackCipherText>),
    /// The frame of a passthrough field, at decryption of the typed output of
    /// a record in the data. `None` when that output has another shape there.
    #[cfg(feature = "dynamic")]
    Frame(Option<&'r PassthroughFrame>),
}

impl<'r> FieldValue<'r> {
    /// The staged value of a field: `staged` for a passthrough field, and
    /// `None` for any other field.
    pub(crate) fn staged(passthrough: bool, staged: &'r dyn Any) -> Option<Self> {
        passthrough.then_some(Self::Staged(staged))
    }

    /// The typed output of a field: `output` for a passthrough field, and
    /// `None` for any other field.
    pub(crate) fn output(passthrough: bool, output: &'r dyn Any) -> Option<Self> {
        passthrough.then_some(Self::Output(output))
    }

    /// The stored outputs of a field: `stored` for a passthrough field, and
    /// `None` for any other field.
    pub(crate) fn stored(passthrough: bool, stored: Option<&'r StackCipherText>) -> Option<Self> {
        passthrough.then_some(Self::Stored(stored))
    }
}

impl<'r> FieldValues<'r> {
    /// No field yet: the start of the fold of a record.
    pub(crate) fn none() -> Self {
        Self(Vec::new())
    }

    /// These fields and the field `name`. `value` is `None` for a field that
    /// is not a passthrough field.
    pub(crate) fn with_field(mut self, name: &'r str, value: Option<FieldValue<'r>>) -> Self {
        self.0.push((name, value));
        self
    }

    /// The value of the passthrough field `name`, as a `V`.
    ///
    /// # Errors
    ///
    /// - `field_missing`, as a refusal of the declaration, when the record
    ///   has no field `name`;
    /// - `not_passthrough`, as a refusal of the declaration, when the field
    ///   is not a passthrough field;
    /// - `field_type`, as a refusal of the declaration, when the staged
    ///   value or the typed output is not a `V`;
    /// - `field_missing`, as a refusal of the stored record, when the stored
    ///   record lacks the field;
    /// - the reason of [`passthrough_in`], as a refusal of the stored
    ///   record, when the stored outputs have no one passthrough frame;
    /// - `not_passthrough`, as a refusal of the stored record, when the
    ///   stored frame is not the frame of one value;
    /// - `field_type`, as a refusal of the stored record, when the stored
    ///   value is not a `V`.
    pub(crate) fn value_of<V>(&self, name: &str) -> Result<V, Error>
    where
        V: Decrypt + Clone + 'static,
    {
        let in_the_declaration = |reason| refusal::Error::bad_plan(reason).in_field(name);
        let in_the_record = |reason| refusal::Error::bad_record(reason).in_field(name);
        let fields = self.0.iter().map(|(field, value)| (*field, value.as_ref()));
        match passthrough_field(name, fields)? {
            FieldValue::Staged(staged) => match staged.downcast_ref::<V>() {
                Some(value) => Ok(value.clone()),
                None => staged
                    .downcast_ref::<OwnedFrame>()
                    .ok_or_else(|| in_the_declaration(Reason::FieldType).into())
                    .and_then(|frame| {
                        let frame = PassthroughFrame(frame.frame().as_bytes().to_vec());
                        read_frame(&frame, name, || in_the_declaration(Reason::FieldType))
                    }),
            },
            FieldValue::Output(output) => output
                .downcast_ref::<crate::output::Passthrough<V>>()
                .map(|output| output.value().clone())
                .ok_or_else(|| in_the_declaration(Reason::FieldType).into()),
            FieldValue::Stored(None) => Err(in_the_record(Reason::FieldMissing).into()),
            FieldValue::Stored(Some(stored)) => passthrough_in(stored)
                .map_err(|reason| in_the_record(reason).into())
                .and_then(|frame| read_frame(frame, name, || in_the_record(Reason::FieldType))),
            #[cfg(feature = "dynamic")]
            FieldValue::Frame(None) => Err(in_the_record(Reason::NotPassthrough).into()),
            #[cfg(feature = "dynamic")]
            FieldValue::Frame(Some(frame)) => {
                read_frame(frame, name, || in_the_record(Reason::FieldType))
            }
        }
    }
}

/// The value in `frame`, the frame of the field `name`, as a `V`. A value
/// of another type is refused with `wrong_type`.
fn read_frame<V>(
    frame: &PassthroughFrame,
    name: &str,
    wrong_type: impl FnOnce() -> refusal::Error,
) -> Result<V, Error>
where
    V: Decrypt,
{
    value_in_frame(frame).map_err(|error| match error {
        Error::Input(refused) => (*refused).in_field(name).into(),
        _ => wrong_type().into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reason and the field of a refusal.
    fn refused<T>(result: Result<T, refusal::Error>) -> Option<(Option<Reason>, Option<String>)> {
        let refused = result.err()?;
        Some((refused.reason(), refused.field().map(str::to_owned)))
    }

    /// The reason of the refusal of a call.
    fn reason<T>(result: Result<T, Error>) -> Option<Reason> {
        match result {
            Err(Error::Input(refused)) => refused.reason(),
            _ => None,
        }
    }

    mod given_the_fields_of_a_record {
        use super::*;

        const FIELDS: [(&str, Option<u8>); 2] = [("email", None), ("id", Some(1))];

        #[test]
        fn finds_the_passthrough_field_of_the_name() {
            assert_eq!(
                passthrough_field("id", FIELDS).ok(),
                Some(1),
                "the field in the clear should be found"
            );
        }

        #[test]
        fn refuses_a_name_that_no_field_has() {
            assert_eq!(
                refused(passthrough_field("tenant", FIELDS)),
                Some((Some(Reason::FieldMissing), Some("tenant".to_owned()))),
                "the name should be in the refusal"
            );
        }

        #[test]
        fn refuses_a_field_that_is_not_a_passthrough() {
            assert_eq!(
                refused(passthrough_field("email", FIELDS)),
                Some((Some(Reason::NotPassthrough), Some("email".to_owned()))),
                "an encrypted field has no value to read"
            );
        }
    }

    #[cfg(feature = "dynamic")]
    mod given_the_frame_of_a_field {
        use super::*;

        /// What a record reads from the field `id`, whose frame is `frame`.
        fn read(frame: Option<&PassthroughFrame>) -> Result<u64, Error> {
            FieldValues::none()
                .with_field("id", Some(FieldValue::Frame(frame)))
                .value_of::<u64>("id")
        }

        /// The frame of `value`.
        fn frame_of(value: impl crate::Encrypt) -> PassthroughFrame {
            let frame = OwnedFrame::of(value).expect("the value has a frame");
            PassthroughFrame(frame.frame().as_bytes().to_vec())
        }

        #[test]
        fn reads_the_value() {
            assert_eq!(
                read(Some(&frame_of(7u64))).ok(),
                Some(7),
                "the value of the frame"
            );
        }

        #[test]
        fn refuses_another_value_as_a_fault_of_the_record() {
            for (frame, why) in [
                (Some(frame_of("7")), Reason::FieldType),
                (Some(frame_of(None::<u64>)), Reason::FieldType),
                (
                    Some(PassthroughFrame(vec![0xff; 3])),
                    Reason::NotPassthrough,
                ),
                (None, Reason::NotPassthrough),
            ] {
                let refused = read(frame.as_ref());

                assert!(
                    matches!(
                        &refused,
                        Err(Error::Input(inside))
                            if matches!(**inside, refusal::Error::Record { .. })
                    ),
                    "the stored record has the fault, got: {refused:?}"
                );
                assert_eq!(reason(refused), Some(why), "the reason of {frame:?}");
            }
        }
    }

    mod given_the_staged_value_of_a_field {
        use super::*;

        #[test]
        fn reads_the_value_and_the_frame_of_it() {
            let frame = OwnedFrame::of(7u64).expect("an integer has a frame");
            let fields = FieldValues::none()
                .with_field("id", FieldValue::staged(true, &7u64))
                .with_field("framed", FieldValue::staged(true, &frame));

            assert_eq!(fields.value_of::<u64>("id").ok(), Some(7), "the value");
            assert_eq!(fields.value_of::<u64>("framed").ok(), Some(7), "its frame");
        }

        #[test]
        fn refuses_a_value_of_another_type() {
            let frame = OwnedFrame::of("7").expect("text has a frame");
            let fields = FieldValues::none()
                .with_field("id", FieldValue::staged(true, &7u32))
                .with_field("framed", FieldValue::staged(true, &frame));

            for name in ["id", "framed"] {
                assert_eq!(
                    reason(fields.value_of::<u64>(name)),
                    Some(Reason::FieldType),
                    "the value of `{name}` is not a `u64`"
                );
            }
        }
    }
}
