//! A label: a value of a context that the encrypted value also has.
//! [`label`] makes one. A value that is a label has the [`Label`] trait.

mod frame;

pub(crate) use frame::{frame_of, value_in};
#[cfg(feature = "fuzz")]
pub use frame::{fuzz_frame_of, fuzz_value_in};

use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
#[cfg(feature = "dynamic")]
use crate::context::named;
use crate::context::{FieldValues, IntoBind, IntoPartition, IntoPath, OuterContext, PathSegment};
use crate::{ContextPiece, Error};

/// A value of a context that is a label. In a static declaration, only
/// [`label`] makes one.
///
/// A value is not a label until [`label`] takes it. A plain
/// [`TenantId`](crate::context::TenantId) does not have this trait. A
/// `label(TenantId(..))` has it.
///
/// A context is in the key and in the AAD of a ciphertext. It is not in
/// the encrypted value. A label is a value of the context that encryption
/// also writes in the encrypted value, in the clear:
///
/// | Value | The label in the encrypted value |
/// |---|---|
/// | A path, with every segment labelled | One node under `path`: the list of the segments |
/// | A labelled [`TenantId`](crate::context::TenantId) | One node under `tenant_id`: the value |
/// | A labelled [`UniqueId`](crate::context::UniqueId) | One node under `unique_id`: the value |
///
/// A label is **not a secret**. Anyone who can read the encrypted value
/// can read it.
///
/// At decryption, the encrypted value gives the value of each label:
///
/// | The label | At encryption | At decryption |
/// |---|---|---|
/// | Has its value in the declaration | The value is written | The label must be that value |
/// | Is [`given`](crate::context::given()) | The caller gives the value, and it is written | The label gives the value. The caller gives nothing |
/// | Is read from a field, with [`from_field`](crate::context::from_field()) | The record reads the value from the plaintext, and it is written | The label must be the value of the passthrough field. The caller expects a tenant, and gives nothing for a unique ID |
///
/// A label is not authenticated before the ciphertext opens under it. So
/// a caller says what it expects with
/// [`expect`](crate::decrypt::DecryptCall::expect). A label that differs
/// is refused before any key is requested. A declaration that names a
/// label refuses an encrypted value that does not have it.
///
/// A labelled partition or bind of a [record](crate::encrypt::record())
/// is a label of every ciphertext field. Each one stores a copy. The record
/// refuses a stored record whose copies have two values, before any key is
/// requested. The docs of `record()` say what that check does not find. A
/// record compares a label read from a field with that field too, before
/// any key is requested.
///
/// [`label`] makes a label from these values:
///
/// | Type | Allowed |
/// |---|---|
/// | A path segment, from [`segment!`](crate::segment) | Yes |
/// | A [`TenantId`](crate::context::TenantId) whose value has [`LabelValue`] | Yes |
/// | A [`UniqueId`](crate::context::UniqueId) whose value has [`LabelValue`] | Yes |
/// | A [`given`](crate::context::given()) one of those | Yes |
/// | A `TenantId` or a `UniqueId` whose value has `LabelValue`, read from a field of a record with [`from_field`](crate::context::from_field()) | Yes |
/// | A `TenantId` or a `UniqueId` of a type of the caller's own | No. See [`LabelValue`] |
/// | Any other value | No |
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "this value cannot be a label",
    note = "a label is a path segment, a `TenantId`, a `UniqueId`, or a `given` one of those two"
)]
pub trait Label: PrivateTrait {
    /// The key of the label's node in the encrypted value.
    #[doc(hidden)]
    const KEY: &'static str;
}

/// A value that a labelled [`TenantId`](crate::context::TenantId) or a
/// labelled [`UniqueId`](crate::context::UniqueId) takes.
///
/// Encryption writes the value of a label beside the ciphertext, in the
/// clear. So the value needs a form there. The compiler checks that the
/// type of the value has one:
///
/// | Type | Allowed |
/// |---|---|
/// | An integer, from `u8` to `u128` and from `i8` to `i128` | Yes |
/// | An integer in a [`NonEmpty`](crate::NonEmpty) | Yes |
/// | Text in a `NonEmpty`: a `&str` or a `String` | Yes |
/// | Bytes in a `NonEmpty`: a `&[u8]`, a `Vec<u8>`, a `Cow<[u8]>`, a `[u8; N]`, or a `&[u8; N]` | Yes |
/// | A value read from data: a `DynamicValue`, with the `dynamic` feature | Yes |
/// | A type of the caller's own | No |
/// | Any other type, such as a pair, an `Option`, or a `ContextPiece` in a `NonEmpty` | No |
///
/// The compiler goes by the type, not by the context that a value gives.
/// So a type of the caller's own does not compile, even when its context
/// is text, bytes, or an integer. Label the text, the bytes, or the
/// integer inside the type instead. A value with the same context gives
/// the same stored bytes.
///
/// A partition or a bind that is not a label takes a type of the caller's
/// own too. Only a label has this rule.
///
/// ```
/// use stack_encrypt::context::{given, label, TenantId, UniqueId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::{nonempty, segment, NonEmpty};
///
/// let email = ciphertext()
///     .path(segment!("users"))
///     .partition(label(TenantId(nonempty!("acme"))))
///     .bind(label(given::<UniqueId<u128>>()));
///
/// let name = ciphertext()
///     .path(segment!("users"))
///     .partition(label(given::<TenantId<NonEmpty<String>>>()));
/// # let _ = (email, name);
/// ```
///
/// A type of the caller's own does not compile as the value of a label:
///
/// ```compile_fail,E0277
/// use stack_encrypt::context::{label, TenantId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::{segment, ContextPiece, IntoContext, MaybeEmpty, NonEmpty};
///
/// struct Region;
///
/// impl IntoContext<'static> for Region {
///     fn into_context(self) -> ContextPiece<'static> {
///         ContextPiece::Text("eu".into())
///     }
/// }
///
/// impl MaybeEmpty for Region {
///     fn is_empty(&self) -> bool {
///         false
///     }
/// }
///
/// let region = NonEmpty::new(Region).expect("a region is not empty");
/// let email = ciphertext()
///     .path(segment!("users"))
///     .partition(label(TenantId(region)));
/// ```
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "a label cannot have a value of the type `{Self}`",
    label = "a label takes an integer, or text or bytes that are not empty",
    note = "put text or bytes in a `NonEmpty`, such as `nonempty!(\"acme\")`",
    note = "encryption writes the value of a label beside the ciphertext, and only the types that `LabelValue` lists have a form there",
    note = "a type of your own does not compile here, even when its context is text, bytes, or an integer: label the value inside it",
    note = "a partition or a bind that is not a label takes a type of your own"
)]
pub trait LabelValue: PrivateTrait {
    /// The form of the value in a typed output. A visitor serializes it.
    #[doc(hidden)]
    type Form: serde::Serialize + ?Sized;

    /// The value in its form.
    #[doc(hidden)]
    fn form(&self) -> &Self::Form;
}

/// An integer has a form beside the ciphertext: an integer of the same
/// width.
macro_rules! integers_are_label_values {
    ($($integer:ty),*) => {$(
        impl LabelValue for $integer {
            type Form = $integer;

            fn form(&self) -> &$integer {
                self
            }
        }

        impl in_a_non_empty::HasAForm for $integer {
            type Form = $integer;

            fn form(&self) -> &$integer {
                self
            }
        }
    )*};
}

integers_are_label_values!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);

/// Text, bytes, and an integer in a `NonEmpty` have a form beside the
/// ciphertext.
// The compiler reports the message of `LabelValue` for a `NonEmpty` of
// another type, and not the bound of this impl.
#[diagnostic::do_not_recommend]
impl<T> LabelValue for crate::NonEmpty<T>
where
    T: in_a_non_empty::HasAForm,
{
    type Form = T::Form;

    fn form(&self) -> &T::Form {
        self.get().form()
    }
}

/// A value of a label that is read back from its form, as a visitor
/// stored it.
///
/// An integer, and owned text or bytes in a `NonEmpty`, are read back.
/// Borrowed text or bytes, such as a `NonEmpty<&str>`, are not: a value
/// that is read back owns its text. Only this crate implements this
/// trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a label of `{Self}` is not read back from its stored form",
    label = "this label is not read back",
    note = "a label is read back as an integer, or as owned text or bytes: declare a label of text as `NonEmpty<String>`, not `NonEmpty<&str>`"
)]
pub trait LabelValueFromForm: LabelValue + Sized {
    /// Reads the value from its form.
    ///
    /// # Errors
    ///
    /// The error of `deserializer` when the form is not a value of this
    /// type. Empty text or bytes are refused, as a `NonEmpty` refuses them.
    fn deserialize_form<'de, DESERIALIZER>(
        deserializer: DESERIALIZER,
    ) -> Result<Self, DESERIALIZER::Error>
    where
        DESERIALIZER: serde::Deserializer<'de>;
}

/// An integer is read back by the rule of serde for its type: from an
/// integer of the format that is in its range. JSON has no width for an
/// integer. So a `u32` of 42 has the same JSON as a `u64` of 42. Each one
/// reads back as the other. A format can refuse an integer of another
/// width itself.
macro_rules! integers_read_back {
    ($($integer:ty),*) => {$(
        impl LabelValueFromForm for $integer {
            fn deserialize_form<'de, DESERIALIZER>(
                deserializer: DESERIALIZER,
            ) -> Result<Self, DESERIALIZER::Error>
            where
                DESERIALIZER: serde::Deserializer<'de>,
            {
                <$integer as serde::Deserialize>::deserialize(deserializer)
            }
        }
    )*};
}

integers_read_back!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);

/// Text is read back as owned text that is not empty.
impl LabelValueFromForm for crate::NonEmpty<String> {
    fn deserialize_form<'de, DESERIALIZER>(
        deserializer: DESERIALIZER,
    ) -> Result<Self, DESERIALIZER::Error>
    where
        DESERIALIZER: serde::Deserializer<'de>,
    {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        crate::NonEmpty::new(text)
            .map_err(|_| serde::de::Error::custom("the text of a label is empty"))
    }
}

/// Bytes are read back as owned bytes that are not empty.
impl LabelValueFromForm for crate::NonEmpty<Vec<u8>> {
    fn deserialize_form<'de, DESERIALIZER>(
        deserializer: DESERIALIZER,
    ) -> Result<Self, DESERIALIZER::Error>
    where
        DESERIALIZER: serde::Deserializer<'de>,
    {
        let bytes = <serde_bytes::ByteBuf as serde::Deserialize>::deserialize(deserializer)?;
        crate::NonEmpty::new(bytes.into_vec())
            .map_err(|_| serde::de::Error::custom("the bytes of a label are empty"))
    }
}

/// The types whose every value has a form beside the ciphertext. The
/// module is private, so no other crate can name the trait.
mod in_a_non_empty {
    use std::borrow::Cow;

    use serde_bytes::Bytes;

    /// A type whose every value has a form beside the ciphertext. Each
    /// type here has `IntoContext`. The context of each is text, bytes, or
    /// an integer.
    pub trait HasAForm {
        /// The form of the value in a typed output: the value itself for
        /// an integer, `str` for text, and `Bytes` for bytes.
        type Form: serde::Serialize + ?Sized;

        /// The value in its form.
        fn form(&self) -> &Self::Form;
    }

    impl HasAForm for &str {
        type Form = str;

        fn form(&self) -> &str {
            self
        }
    }

    impl HasAForm for String {
        type Form = str;

        fn form(&self) -> &str {
            self
        }
    }

    // serde writes a byte slice as a sequence of integers. `Bytes` writes
    // it as bytes, so a binary format stores the bytes as they are.

    impl HasAForm for &[u8] {
        type Form = Bytes;

        fn form(&self) -> &Bytes {
            Bytes::new(self)
        }
    }

    impl HasAForm for Vec<u8> {
        type Form = Bytes;

        fn form(&self) -> &Bytes {
            Bytes::new(self)
        }
    }

    impl HasAForm for Cow<'_, [u8]> {
        type Form = Bytes;

        fn form(&self) -> &Bytes {
            Bytes::new(self)
        }
    }

    impl<const N: usize> HasAForm for [u8; N] {
        type Form = Bytes;

        fn form(&self) -> &Bytes {
            Bytes::new(self)
        }
    }

    impl<const N: usize> HasAForm for &[u8; N] {
        type Form = Bytes;

        fn form(&self) -> &Bytes {
            Bytes::new(*self)
        }
    }
}

/// A value that is also a label. [`label`] returns it.
///
/// With the `dynamic` feature, a label has a form as data: a map with the
/// one key `label`, such as `{ "label": { "tenant_id": 42 } }`.
#[derive(Clone, Copy, PartialEq, Eq, OpaqueDebug)]
pub struct Labelled<P>(#[non_sensitive] pub(crate) P);

impl<P> PrivateTrait for Labelled<P> {}

/// The key of a label as data.
#[cfg(feature = "dynamic")]
pub(crate) const LABEL: &str = "label";

/// As data, a label is a map with the one key `label`. The value under
/// it is the data of the value that is labelled.
#[cfg(all(feature = "dynamic", feature = "test-support"))]
impl<P> serde::Serialize for Labelled<P>
where
    P: serde::Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        named::serialize(LABEL, &self.0, serializer)
    }
}

/// A label is read from a map with the one key `label`. Only a value
/// that [`label`] takes is read as one.
#[cfg(feature = "dynamic")]
impl<'de, P> serde::Deserialize<'de> for Labelled<P>
where
    P: serde::Deserialize<'de>,
    Self: Label,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        named::deserialize(LABEL, deserializer).map(Self)
    }
}

/// Make a value of a context a label too.
///
/// The value is a component of the context, as it is with no label. Encryption
/// also writes it in the encrypted value, in the clear.
///
/// ```
/// use stack_encrypt::context::{given, label, TenantId, UniqueId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// // The context is `((users, (tenant_id, 42)), (unique_id, id))`, for the
/// // ID of each call. The encrypted value has the tenant ID and the unique
/// // ID beside the ciphertext.
/// let email = ciphertext()
///     .path(segment!("users"))
///     .partition(label(TenantId(42u64)))
///     .bind(label(given::<UniqueId<u128>>()));
/// # let _ = email;
/// ```
///
/// A path is a label as a whole, or not at all:
///
/// ```
/// use stack_encrypt::context::label;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// // The encrypted value has the path `[users, email]`.
/// let email = ciphertext()
///     .path(label(segment!("users")))
///     .path(label(segment!("email")));
/// # let _ = email;
/// ```
///
/// A path with one segment labelled and another not does not compile:
///
/// ```compile_fail
/// use stack_encrypt::context::label;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext()
///     .path(label(segment!("users")))
///     .path(segment!("email"));
/// ```
///
/// A value with no name is not a label:
///
/// ```compile_fail
/// use stack_encrypt::context::label;
///
/// let id = label(42u64);
/// ```
///
/// To decrypt, the caller does not give the value of a label. The
/// encrypted value has it. The caller can say what it expects:
///
/// ```
/// use stack_encrypt::context::{given, label, UniqueId};
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::{segment, Pending, StackCipher, StackCipherText};
///
/// fn open<K>(
///     record: u128,
///     encrypted: StackCipherText,
///     cipher: &StackCipher<K>,
/// ) -> Pending<'_, String, K> {
///     ciphertext()
///         .path(segment!("users"))
///         .bind(label(given::<UniqueId<u128>>()))
///         .decrypt(encrypted, cipher)
///         // The value is refused when it is not the one of this record.
///         .expect(UniqueId(record))
///         .pending()
/// }
/// ```
///
/// In a [record](crate::encrypt::record()), each ciphertext field stores a
/// copy of a label of the record. The record compares the copies before
/// any key is requested.
///
/// The value of a labelled `TenantId` or `UniqueId` is written beside the
/// ciphertext. So its type needs a form there: see [`LabelValue`].
///
/// A label is not a secret. Do not label a value that must not be read.
pub fn label<P>(value: P) -> Labelled<P>
where
    Labelled<P>: Label,
{
    Labelled(value)
}

/// A labelled segment is the same path. It is also a label.
impl IntoPath for Labelled<PathSegment> {
    fn preceding(self, outer: OuterContext) -> OuterContext {
        self.0.preceding_as_a_label(outer)
    }
}

/// A labelled partition is the same partition. It is also a label.
impl<P> IntoPartition for Labelled<P>
where
    P: IntoPartition,
    Self: Label,
{
    type Given<Inner> = P::Given<Inner>;
    type Source = P::Source;
    type GivenAtDecryption<Inner> = Inner;

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        self.0.into_declared()
    }

    fn label(&self) -> Option<&'static str> {
        Some(<Self as Label>::KEY)
    }

    fn read_from(&self, fields: &FieldValues<'_>) -> Result<Option<ContextPiece<'static>>, Error> {
        self.0.read_from(fields)
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn given_name(&self) -> Option<&'static str> {
        self.0.given_name()
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn field_to_read(&self) -> Option<(&'static str, core::any::TypeId)> {
        self.0.field_to_read()
    }
}

/// A labelled bind is the same bind. It is also a label.
impl<B> IntoBind for Labelled<B>
where
    B: IntoBind,
    Self: Label,
{
    type Given<Inner> = B::Given<Inner>;
    type Source = B::Source;
    type GivenAtDecryption<Inner> = Inner;

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        self.0.into_declared()
    }

    fn label(&self) -> Option<&'static str> {
        Some(<Self as Label>::KEY)
    }

    fn read_from(&self, fields: &FieldValues<'_>) -> Result<Option<ContextPiece<'static>>, Error> {
        self.0.read_from(fields)
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn given_name(&self) -> Option<&'static str> {
        self.0.given_name()
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn field_to_read(&self) -> Option<(&'static str, core::any::TypeId)> {
        self.0.field_to_read()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{given, GivenValues, TenantId, UniqueId};
    use crate::encrypt::{Bind, Partition};
    use crate::tests::{pair, text, with_paths};
    use crate::{nonempty, segment};

    /// `outer` with `partition`, as the adapter of a declaration adds it.
    fn with_partition(partition: impl IntoPartition, outer: OuterContext) -> OuterContext {
        Partition((), partition).inside(outer).1
    }

    /// `outer` with `bind`, as the adapter of a declaration adds it.
    fn with_bind(bind: impl IntoBind, outer: OuterContext) -> OuterContext {
        Bind((), bind).inside(outer).1
    }

    mod given_a_labelled_partition {
        use super::*;

        #[test]
        fn is_the_partition_that_it_is_with_no_label() {
            let labelled = with_partition(label(TenantId(42u64)), OuterContext::empty());
            let plain = with_partition(TenantId(42u64), OuterContext::empty());

            assert_eq!(
                labelled.ciphertext(),
                plain.ciphertext(),
                "a label should not change the partition"
            );
        }

        #[test]
        fn is_a_label_under_the_name_of_its_kind() {
            let outer = with_partition(label(TenantId(nonempty!("acme"))), OuterContext::empty());

            assert_eq!(
                outer.labels(),
                [("tenant_id", text("acme"))],
                "the value should be the label under `tenant_id`"
            );
        }
    }

    mod given_a_labelled_bind {
        use super::*;

        #[test]
        fn is_the_bind_that_it_is_with_no_label() {
            let labelled = with_bind(label(UniqueId(9u64)), OuterContext::empty());
            let plain = with_bind(UniqueId(9u64), OuterContext::empty());

            assert_eq!(
                labelled.ciphertext(),
                plain.ciphertext(),
                "a label should not change the bind"
            );
        }

        #[test]
        fn is_a_label_under_the_name_of_its_kind() {
            let outer = with_bind(label(UniqueId(9u128)), OuterContext::empty());

            assert_eq!(
                outer.labels(),
                [("unique_id", ContextPiece::U128(9))],
                "the value should be the label under `unique_id`"
            );
        }

        #[test]
        fn labels_the_value_that_the_caller_gives() {
            let values = GivenValues::<(UniqueId<u128>, ())>::into_components(UniqueId(9u128));
            let outer = OuterContext::empty().with_given_binds(values);

            let outer = with_bind(label(given::<UniqueId<u128>>()), outer);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("unique_id"), ContextPiece::U128(9))),
                "the bind should be the value that the caller gave"
            );
            assert_eq!(
                outer.labels(),
                [("unique_id", ContextPiece::U128(9))],
                "the label should be the value that the caller gave"
            );
        }
    }

    mod given_a_labelled_path {
        use super::*;

        #[test]
        fn is_the_path_that_it_is_with_no_label() {
            let labelled = label(segment!("users")).preceding(OuterContext::empty());

            assert_eq!(
                labelled.ciphertext(),
                with_paths(["users"]).ciphertext(),
                "a label should not change the path"
            );
        }

        #[test]
        fn is_one_label_with_every_segment_in_order() {
            // The adapter of the last call runs first.
            let outer = label(segment!("email")).preceding(OuterContext::empty());
            let outer = label(segment!("users")).preceding(outer);

            assert_eq!(
                outer.labels(),
                [(
                    "path",
                    ContextPiece::List(vec![text("users"), text("email")])
                )],
                "the path should be one label, in the order of the calls"
            );
        }
    }

    #[cfg(feature = "dynamic")]
    mod given_a_label_as_data {
        use serde_json::json;

        use super::*;

        fn read(data: serde_json::Value) -> Result<Labelled<TenantId<u64>>, String> {
            serde_json::from_value(data).map_err(|refused| refused.to_string())
        }

        #[test]
        fn is_written_as_the_value_under_the_key_label() {
            assert_eq!(
                serde_json::to_value(label(TenantId(42u64))).ok(),
                Some(json!({ "label": { "tenant_id": 42 } })),
                "a label should be the data of its value under `label`"
            );
        }

        #[test]
        fn is_read_from_the_value_under_the_key_label() {
            assert_eq!(
                read(json!({ "label": { "tenant_id": 42 } })),
                Ok(label(TenantId(42u64))),
                "the value under `label` should be read as a label"
            );
        }

        #[test]
        fn is_not_read_from_the_value_alone() {
            let refused = read(json!({ "tenant_id": 42 }));

            assert!(
                refused.is_err(),
                "a value with no `label` key should not be a label, got: {refused:?}"
            );
        }

        #[test]
        fn is_not_read_with_a_second_key() {
            let refused = read(json!({ "label": { "tenant_id": 42 }, "other": 1 }));

            assert!(
                refused.is_err(),
                "a label with a second key should be refused, got: {refused:?}"
            );
        }
    }

    mod given_a_value_of_each_type_that_a_label_takes {
        use std::borrow::Cow;

        use super::*;
        use crate::context::frame_of;
        use crate::{IntoContext, NonEmpty};

        /// Whether `value` has a frame. The bound lists only the types that
        /// a label takes.
        fn has_a_frame<T>(value: T) -> bool
        where
            T: LabelValue + IntoContext<'static>,
        {
            frame_of(&value.into_context()).is_ok()
        }

        #[test]
        fn has_a_frame_for_each_integer() {
            let integers = [
                has_a_frame(u8::MAX),
                has_a_frame(u16::MAX),
                has_a_frame(u32::MAX),
                has_a_frame(u64::MAX),
                has_a_frame(u128::MAX),
                has_a_frame(i8::MIN),
                has_a_frame(i16::MIN),
                has_a_frame(i32::MIN),
                has_a_frame(i64::MIN),
                has_a_frame(i128::MIN),
                has_a_frame(NonEmpty::from(0u64)),
            ];

            assert!(
                integers.iter().all(|has| *has),
                "every integer should have a frame, got: {integers:?}"
            );
        }

        #[test]
        fn has_a_frame_for_text_and_bytes_that_are_not_empty() {
            let bytes: &'static [u8] = &[1, 2, 3];
            let text_and_bytes = [
                has_a_frame(nonempty!("acme")),
                has_a_frame(NonEmpty::new(String::from("acme")).expect("not empty")),
                has_a_frame(NonEmpty::new(bytes).expect("not empty")),
                has_a_frame(NonEmpty::new(bytes.to_vec()).expect("not empty")),
                has_a_frame(NonEmpty::new(Cow::Borrowed(bytes)).expect("not empty")),
                has_a_frame(NonEmpty::new([1u8, 2, 3]).expect("not empty")),
                has_a_frame(NonEmpty::new(&[1u8, 2, 3]).expect("not empty")),
            ];

            assert!(
                text_and_bytes.iter().all(|has| *has),
                "text and bytes should have a frame, got: {text_and_bytes:?}"
            );
        }
    }

    mod given_no_label {
        use super::*;

        #[test]
        fn has_no_label() {
            let outer = with_partition(TenantId(42u64), with_paths(["users"]));

            assert_eq!(
                outer.labels(),
                [],
                "a declaration with no label should have none"
            );
        }
    }

    mod given_a_declaration_with_labels {
        use super::*;
        use crate::decrypt::DecryptionDeclaration as _;
        use crate::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
        use crate::tests::cipher;
        use crate::CipherText;

        #[tokio::test]
        async fn encrypts_to_the_ciphertext_and_one_node_for_each_label() {
            let cipher = cipher().await;
            let email = ciphertext()
                .path(label(segment!("users")))
                .path(label(segment!("email")))
                .partition(label(TenantId(42u64)))
                .bind(label(given::<UniqueId<u128>>()));

            let encrypted = email
                .encrypt("ada@example.com", &cipher.default_keyset())
                .with_bind(UniqueId(9u128))
                .await
                .expect("the declaration should encrypt");

            let kinds: Vec<(String, bool)> = match encrypted {
                CipherText::Map(outputs) => outputs
                    .into_iter()
                    .map(|(key, node)| (key, matches!(node, CipherText::Label(_))))
                    .collect(),
                other => panic!("expected a map of outputs, got: {other:?}"),
            };
            assert_eq!(
                kinds,
                [
                    ("c".to_owned(), false),
                    ("path".to_owned(), true),
                    ("tenant_id".to_owned(), true),
                    ("unique_id".to_owned(), true),
                ],
                "the encrypted value should have the ciphertext, then each label"
            );
        }

        #[tokio::test]
        async fn encrypts_to_the_same_context_as_the_declaration_with_no_label() {
            let cipher = cipher().await;
            let labelled = ciphertext()
                .path(label(segment!("users")))
                .partition(label(TenantId(42u64)));
            let plain = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(42u64));
            let encrypted = labelled
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the declaration should encrypt");

            let opened: Result<u64, _> = plain.decrypt(encrypted, &cipher).await;

            assert_eq!(
                opened.ok(),
                Some(7),
                "the declaration with no label should decrypt the value"
            );
        }
    }

    mod given_a_label_stored_as_json {
        use serde_json::{json, Value};

        use super::*;
        use crate::output::DeserializeLabel;
        use crate::NonEmpty;

        /// The label of the type `LABEL` in `json`.
        fn read<LABEL: DeserializeLabel>(json: &Value) -> Result<LABEL, serde_json::Error> {
            LABEL::deserialize_label(json)
        }

        #[test]
        fn reads_back_a_tenant_of_a_u64() {
            assert_eq!(
                read::<TenantId<u64>>(&json!(42)).ok(),
                Some(TenantId(42)),
                "the tenant should read back"
            );
        }

        #[test]
        fn reads_one_number_as_an_integer_of_each_width_that_has_it() {
            assert_eq!(
                read::<TenantId<u32>>(&json!(42)).ok(),
                Some(TenantId(42)),
                "42 should read back as a u32"
            );
            assert_eq!(
                read::<TenantId<i8>>(&json!(42)).ok(),
                Some(TenantId(42)),
                "42 should read back as an i8"
            );
        }

        #[test]
        fn refuses_a_number_out_of_the_range_of_the_type() {
            assert!(
                read::<TenantId<u32>>(&json!(u64::from(u32::MAX) + 1)).is_err(),
                "a number above u32::MAX should not read back as a u32"
            );
            assert!(
                read::<TenantId<u64>>(&json!(-1)).is_err(),
                "a negative number should not read back as a u64"
            );
        }

        #[test]
        fn reads_back_a_u128_that_is_wider_than_a_u64() {
            let digits = u128::MAX.to_string();
            let mut json = serde_json::Deserializer::from_str(&digits);

            assert_eq!(
                UniqueId::<u128>::deserialize_label(&mut json).ok(),
                Some(UniqueId(u128::MAX)),
                "a u128 should read back whole"
            );
        }

        #[test]
        fn reads_back_text_as_owned_text() {
            let read =
                read::<TenantId<NonEmpty<String>>>(&json!("acme")).expect("text should read back");

            assert_eq!(read.0.get(), "acme", "the text should read back");
        }

        #[test]
        fn reads_back_bytes_as_owned_bytes() {
            let read = read::<TenantId<NonEmpty<Vec<u8>>>>(&json!([1, 2, 255]))
                .expect("bytes should read back");

            assert_eq!(read.0.get(), &[1u8, 2, 255], "the bytes should read back");
        }

        #[test]
        fn refuses_empty_text_and_empty_bytes() {
            assert!(
                read::<TenantId<NonEmpty<String>>>(&json!("")).is_err(),
                "empty text should not read back"
            );
            assert!(
                read::<TenantId<NonEmpty<Vec<u8>>>>(&json!([])).is_err(),
                "empty bytes should not read back"
            );
        }

        #[test]
        fn refuses_a_value_of_another_type() {
            assert!(
                read::<TenantId<NonEmpty<String>>>(&json!(42)).is_err(),
                "an integer should not read back as text"
            );
            assert!(
                read::<TenantId<u64>>(&json!("42")).is_err(),
                "text should not read back as an integer"
            );
        }
    }
}
