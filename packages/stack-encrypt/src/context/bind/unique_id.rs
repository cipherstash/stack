//! The [`UniqueId`] bind.

use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::context::named;
use crate::context::{Given, IntoBind, Label, LabelValue, Labelled, NotReadFromAField};
use crate::{ContextPiece, IntoContext, IntoNonEmpty};

/// The name of a [`UniqueId`] in a context.
pub(crate) const UNIQUE_ID: &str = "unique_id";

/// A [`UniqueId`] as it is in a context: the pair of its name and `value`.
fn named<'a>(value: ContextPiece<'a>) -> ContextPiece<'a> {
    named::pair(UNIQUE_ID, value)
}

/// The value of the [`UniqueId`] that `piece` is, or `None` when `piece` is
/// not the pair that [`named()`] makes.
#[cfg(all(feature = "dynamic", feature = "test-support"))]
pub(crate) fn unique_id_value<'p, 'a>(piece: &'p ContextPiece<'a>) -> Option<&'p ContextPiece<'a>> {
    named::value_of(UNIQUE_ID, piece)
}

/// An ID that is different for each value: a bind.
///
/// It ties one ciphertext to one value, such as the ID of the record that
/// has the value. A ciphertext that is copied to the place of another
/// value does not decrypt there.
///
/// The value is in the declaration, or the caller gives it at each call:
///
/// ```
/// use stack_encrypt::context::{given, UniqueId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// // The context is `(users, (unique_id, id))`, for the ID of each call.
/// let email = ciphertext()
///     .path(segment!("users"))
///     .bind(given::<UniqueId<u128>>());
/// # let _ = email;
/// ```
///
/// A value in the declaration is never empty: an integer, or a
/// [`NonEmpty`](crate::NonEmpty) value. Text that is not proven non-empty
/// does not compile:
///
/// ```compile_fail
/// use stack_encrypt::context::UniqueId;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().path(segment!("users")).bind(UniqueId("record-7"));
/// ```
///
/// A unique ID is not a partition. It is different for each value. So no
/// two values would have equal terms. A search would then find nothing:
///
/// ```compile_fail
/// use stack_encrypt::context::UniqueId;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().path(segment!("users")).partition(UniqueId(42u64));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, OpaqueDebug)]
pub struct UniqueId<T>(#[non_sensitive] pub T);

impl<T> PrivateTrait for UniqueId<T> {}

/// A labelled unique ID is a label. Its node is under `unique_id`. The type of
/// its value has a form there: see [`LabelValue`].
impl<T> Label for Labelled<UniqueId<T>>
where
    T: LabelValue,
{
    const KEY: &'static str = UNIQUE_ID;
}

/// So is a labelled unique ID that the caller gives.
impl<T> Label for Labelled<Given<UniqueId<T>>>
where
    T: LabelValue,
{
    const KEY: &'static str = UNIQUE_ID;
}

/// As data, a unique ID is a map with the one key `unique_id`:
/// `{ "unique_id": 42 }`.
#[cfg(all(feature = "dynamic", feature = "test-support"))]
impl<T> serde::Serialize for UniqueId<T>
where
    T: serde::Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        named::serialize(UNIQUE_ID, &self.0, serializer)
    }
}

/// A unique ID is read from a map with the one key `unique_id`. A map with
/// another key is refused.
#[cfg(feature = "dynamic")]
impl<'de, T> serde::Deserialize<'de> for UniqueId<T>
where
    T: serde::Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        named::deserialize(UNIQUE_ID, deserializer).map(Self)
    }
}

/// The pair of the name `unique_id` and the value.
impl<'a, T> IntoContext<'a> for UniqueId<T>
where
    T: IntoContext<'a>,
{
    fn into_context(self) -> ContextPiece<'a> {
        named(self.0.into_context())
    }
}

/// A unique ID in the declaration. Its value is never empty.
impl<'c, V> IntoBind for UniqueId<V>
where
    V: IntoNonEmpty,
    V::Value: IntoContext<'c>,
{
    type Given<Inner> = Inner;
    type Source = NotReadFromAField;
    type GivenAtDecryption<Inner> = Inner;

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        Some(self.into_component())
    }
}

impl<V> UniqueId<V> {
    /// The piece of the context for the label of this unique ID: its value
    /// as it is in a context, without its name.
    ///
    /// Two places use it. The component of the context is this piece with
    /// the name of the label ([`into_component`](Self::into_component)).
    /// To decrypt a typed output, its labels become these pieces, so the
    /// checks of the tree route run on them. The second use goes away when
    /// the typed route and the tree route are one.
    pub(crate) fn into_label_context<'c>(self) -> ContextPiece<'static>
    where
        V: IntoNonEmpty,
        V::Value: IntoContext<'c>,
    {
        self.0.into_non_empty().into_context().into_owned()
    }

    /// The unique ID as it is in a context: the pair of its name and its value.
    pub(crate) fn into_component<'c>(self) -> ContextPiece<'static>
    where
        V: IntoNonEmpty,
        V::Value: IntoContext<'c>,
    {
        named(self.into_label_context())
    }
}

/// A unique ID that the caller gives at each call.
/// Its value is never empty, as the value of one in the declaration is
/// not: an integer, or a [`NonEmpty`](crate::NonEmpty) value.
impl<T> IntoBind for Given<UniqueId<T>>
where
    T: IntoNonEmpty + IntoContext<'static>,
{
    type Given<Inner> = (UniqueId<T>, Inner);
    type Source = NotReadFromAField;
    type GivenAtDecryption<Inner> = (UniqueId<T>, Inner);

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        None
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn given_name(&self) -> Option<&'static str> {
        Some(UNIQUE_ID)
    }
}

/// A unique ID that is a label, in a typed output. The output has it as
/// this type. A visitor reads its key and serializes its value.
impl<T> crate::output::Label for UniqueId<T>
where
    T: LabelValue,
{
    const KEY: &'static str = UNIQUE_ID;
    type Value = T::Form;

    fn value(&self) -> &T::Form {
        self.0.form()
    }
}

/// A unique ID that is a label is read back from the form of its value,
/// as a visitor stored it. See [`LabelValueFromForm`](crate::context::LabelValueFromForm)
/// for the values that are read back.
impl<T> crate::output::DeserializeLabel for UniqueId<T>
where
    T: crate::context::LabelValueFromForm,
{
    fn deserialize_label<'de, DESERIALIZER>(
        deserializer: DESERIALIZER,
    ) -> Result<Self, DESERIALIZER::Error>
    where
        DESERIALIZER: serde::Deserializer<'de>,
    {
        T::deserialize_form(deserializer).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::OuterContext;
    use crate::context::{given, GivenValues, TenantId};
    use crate::{nonempty, Label};

    fn pair(name: &'static str, value: ContextPiece<'static>) -> ContextPiece<'static> {
        ContextPiece::List(vec![ContextPiece::Text(name.into()), value])
    }

    mod given_a_unique_id {
        use super::*;

        #[test]
        fn has_a_name_that_a_path_segment_can_be() {
            assert!(
                Label::check_segment(0, UNIQUE_ID).is_ok(),
                "the name should be plain text, so that a descriptor shows it as it is"
            );
        }

        #[test]
        fn is_the_pair_of_its_name_and_its_value_as_a_context() {
            assert_eq!(
                UniqueId(9u128).into_context(),
                pair("unique_id", ContextPiece::U128(9)),
                "a unique ID should be `(unique_id, 9)`"
            );
        }

        #[test]
        fn is_the_same_pair_as_a_bind() {
            assert_eq!(
                UniqueId(9u128).into_declared(),
                Some(UniqueId(9u128).into_context()),
                "a unique ID in a declaration and one from the caller should be one context"
            );
        }

        #[test]
        fn takes_text_that_is_not_empty() {
            assert_eq!(
                UniqueId(nonempty!("record-7")).into_declared(),
                Some(pair("unique_id", ContextPiece::Text("record-7".into()))),
                "a unique ID should be `(unique_id, record-7)`"
            );
        }

        #[test]
        fn is_not_a_tenant_id_with_the_same_value() {
            assert_ne!(
                UniqueId(7u64).into_context(),
                TenantId(7u64).into_context(),
                "the name should make a unique ID and a tenant ID differ"
            );
        }

        #[test]
        fn shows_its_value_in_debug_output() {
            let shown = format!("{:?}", UniqueId(9u128));

            assert!(
                shown.contains('9'),
                "a unique ID is not a secret, so `Debug` should show it, got: {shown}"
            );
        }
    }

    mod given_a_unique_id_that_the_caller_gives {
        use super::*;

        #[test]
        fn is_taken_out_of_the_outer_context() {
            let values = GivenValues::<(UniqueId<u64>, ())>::into_components(UniqueId(42u64));
            let outer = OuterContext::empty().with_given_binds(values);
            let bind = given::<UniqueId<u64>>();

            assert_eq!(bind.into_declared(), None, "the declaration has no value");
            assert_eq!(
                outer.preceded_by_bind(None, None).ciphertext(),
                Some(pair("unique_id", ContextPiece::U64(42))),
                "the bind should be the unique ID that the caller gave"
            );
        }
    }

    #[cfg(feature = "dynamic")]
    mod given_a_unique_id_as_data {
        use serde_json::json;

        use super::*;

        #[test]
        fn is_written_under_its_name() {
            assert_eq!(
                serde_json::to_value(UniqueId(42u64)).ok(),
                Some(json!({ "unique_id": 42 })),
                "a unique ID should be written under `unique_id`"
            );
        }

        #[test]
        fn is_read_from_under_its_name() {
            let read: Option<UniqueId<u64>> =
                serde_json::from_value(json!({ "unique_id": 42 })).ok();

            assert_eq!(
                read,
                Some(UniqueId(42)),
                "a unique ID should be read from under `unique_id`"
            );
        }

        #[test]
        fn is_read_back_from_its_pair_in_a_context() {
            let piece = UniqueId(42u64).into_context();

            assert_eq!(
                unique_id_value(&piece),
                Some(&ContextPiece::U64(42)),
                "the value of a unique ID should be read back from its pair"
            );
        }

        #[test]
        fn is_not_read_from_the_name_of_another_kind() {
            let read: Result<UniqueId<u64>, _> = serde_json::from_value(json!({ "tenant_id": 42 }));

            assert!(
                read.is_err(),
                "the name of another kind should be refused, got: {read:?}"
            );
        }
    }

    mod given_a_unique_id_in_a_typed_output {
        use super::*;
        use crate::output::Label as OutputLabel;
        use crate::NonEmpty;

        #[test]
        fn has_the_key_of_its_name_in_a_context() {
            assert_eq!(
                <UniqueId<u64> as OutputLabel>::KEY,
                UNIQUE_ID,
                "the key in a typed output should be the name in a context"
            );
        }

        #[test]
        fn gives_an_integer_as_its_own_width() {
            let value: &i128 = UniqueId(-7i128).value();
            assert_eq!(value, &-7, "an integer should be its own form");
        }

        #[test]
        fn gives_bytes_in_an_array_as_bytes() {
            let id = UniqueId(NonEmpty::new([1u8, 2, 3]).expect("the bytes are not empty"));
            let value: &serde_bytes::Bytes = id.value();
            assert_eq!(&**value, &[1, 2, 3], "bytes should be `Bytes`");
        }
    }
}
