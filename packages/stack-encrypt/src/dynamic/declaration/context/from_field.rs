//! A partition or a bind that a record reads from one of its fields, as
//! data: [`DynamicFromField`].
//!
//! It is the data of [`from_field`](crate::context::from_field()). The data
//! has the name of the field, and nothing else. The type of the value is the
//! plaintext that the field states. So the reader of the record looks at the
//! field, and picks the Rust type there ([`DynamicFromField::of`]).
//!
//! The code of a static record reads the value: [`FieldValues`].

#[cfg(feature = "test-support")]
use std::any::TypeId;
use std::fmt;
use std::marker::PhantomData;

use recipher_aead::Decrypt;
use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
#[cfg(feature = "test-support")]
use serde::{Serialize, Serializer};

use super::given::MaybeGiven;
use super::label::FromFirstKey;
use crate::context::{
    named, FieldValues, FromField, IntoBind, IntoPartition, Label, Labelled, TenantId, UniqueId,
};
use crate::encrypt::StatedPlaintext;
use crate::{ContextPiece, Error, IntoContext, NonEmpty};

/// The key of a value that is read from a field, as data.
const FIELD: &str = "field";

/// Writes [`IdType`], with one variant for each Rust type in the list.
macro_rules! id_types {
    ($($variant:ident: $value:ty),* $(,)?) => {
        /// The Rust type of a tenant ID or a unique ID that is read from a
        /// field. The types are the ones that `from_field` takes, when a
        /// passthrough can state the type.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum IdType {
            $($variant),*
        }

        impl IdType {
            /// The type whose plaintext is `plaintext`, as data states it.
            /// `None` when no such ID has that plaintext. An ID is never
            /// null. So a plaintext that can be null, as of an `Option`, is
            /// the plaintext of no ID.
            fn of(plaintext: StatedPlaintext) -> Option<Self> {
                $(if plaintext.in_data() == StatedPlaintext::of::<$value>().in_data() {
                    return Some(Self::$variant);
                })*
                None
            }

            /// The Rust type `value`, when it is in the list.
            #[cfg(feature = "test-support")]
            fn of_type(value: TypeId) -> Option<Self> {
                $(if value == TypeId::of::<$value>() {
                    return Some(Self::$variant);
                })*
                None
            }

            /// The value of the field `name` from `fields`, as this type.
            fn read(
                self,
                name: &str,
                fields: &FieldValues<'_>,
            ) -> Result<ContextPiece<'static>, Error> {
                match self {
                    $(Self::$variant => read::<$value>(name, fields)),*
                }
            }
        }
    };
}

// The data of a text field says `string`. An ID is never empty, so the type
// here is the one that refuses an empty value when it is read.
id_types!(
    I8: i8,
    I16: i16,
    I32: i32,
    I64: i64,
    I128: i128,
    U16: u16,
    U32: u32,
    U64: u64,
    U128: u128,
    Text: NonEmpty<String>,
    Bytes: NonEmpty<Vec<u8>>,
);

/// The value of the field `name` from `fields`, as a `VALUE` in a context. The
/// compiler checks that a static `from_field` takes the type.
///
/// # Errors
///
/// As [`FieldValues::value_of`] refuses the value.
fn read<VALUE>(name: &str, fields: &FieldValues<'_>) -> Result<ContextPiece<'static>, Error>
where
    VALUE: IntoContext<'static> + Decrypt + Clone + 'static,
    FromField<TenantId<VALUE>>: IntoPartition,
    FromField<UniqueId<VALUE>>: IntoBind,
{
    fields
        .value_of::<VALUE>(name)
        .map(IntoContext::into_context)
}

/// A value that a record reads from one of its passthrough fields, as data.
/// It is the [`FromField`] of a static record, with the type of the value
/// picked when the data is read.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(in crate::dynamic::declaration) struct DynamicFromField {
    /// The name of the passthrough field.
    name: String,
    /// The type of the value.
    value: IdType,
}

impl DynamicFromField {
    /// The value of the field `name`. The field states `plaintext`. `None` when
    /// a tenant ID or a unique ID cannot have that plaintext.
    pub(in crate::dynamic::declaration) fn of(
        name: String,
        plaintext: StatedPlaintext,
    ) -> Option<Self> {
        IdType::of(plaintext).map(|value| Self { name, value })
    }

    /// The value of the field from `fields`, as it is in a context. It has no
    /// name of a kind: the partition or the bind adds its own.
    ///
    /// # Errors
    ///
    /// As [`FieldValues::value_of`] refuses the value.
    pub(super) fn read(&self, fields: &FieldValues<'_>) -> Result<ContextPiece<'static>, Error> {
        self.value.read(&self.name, fields)
    }
}

/// What the writer of a static declaration calls.
#[cfg(feature = "test-support")]
impl DynamicFromField {
    /// The value of the field `name`, of the Rust type `value`. `None` when an
    /// ID in the data cannot have that type.
    pub(in crate::dynamic::declaration) fn of_type(name: &str, value: TypeId) -> Option<Self> {
        IdType::of_type(value).map(|value| Self {
            name: name.to_owned(),
            value,
        })
    }

    /// The name of the field.
    pub(in crate::dynamic::declaration) fn name(&self) -> &str {
        &self.name
    }
}

/// The data has the name alone. The field says the type.
#[cfg(feature = "test-support")]
impl Serialize for DynamicFromField {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        named::serialize(FIELD, &self.name, serializer)
    }
}

/// A partition or a bind of a record, as it is read. A value from a field has
/// the name of the field, and no type.
///
/// | The data | In a static declaration |
/// |---|---|
/// | `{ "field": "id" }` | `from_field::<UniqueId<_>>("id")` |
/// | Any other map | What a [`MaybeGiven`] is |
///
/// Only a record is read with this type. A ciphertext has no fields, so its
/// reader refuses the key `field`.
pub(in crate::dynamic::declaration) enum MaybeFromField<P> {
    /// The record reads the value from the field of this name.
    Field(String),
    /// The data has the value, or the caller gives it.
    Other(MaybeGiven<P>),
}

impl<P> MaybeFromField<P> {
    /// This component, with the type of a value from a field. `field` finds
    /// the field of a name, and its type.
    ///
    /// # Errors
    ///
    /// The refusal of `field`.
    pub(in crate::dynamic::declaration) fn with_its_type<E>(
        self,
        field: impl FnOnce(String) -> Result<DynamicFromField, E>,
    ) -> Result<MaybeGiven<P>, E> {
        match self {
            Self::Field(name) => field(name).map(MaybeGiven::FromField),
            Self::Other(component) => Ok(component),
        }
    }
}

/// A map whose first key is `field` is read as the name of a field. Every
/// other map is read as a [`MaybeGiven`], and refused with its message.
impl<'de, P> Deserialize<'de> for MaybeFromField<P>
where
    P: Deserialize<'de>,
    Labelled<P>: Label,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(FieldOrOther(PhantomData))
    }
}

/// Reads the name of a field, or any other component.
struct FieldOrOther<P>(PhantomData<fn() -> P>);

impl<'de, P> Visitor<'de> for FieldOrOther<P>
where
    P: Deserialize<'de>,
    Labelled<P>: Label,
{
    type Value = MaybeFromField<P>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a map with the one key `{}`, `given`, or `{FIELD}`",
            <Labelled<P> as Label>::KEY
        )
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let first: Option<String> = map.next_key()?;
        let from_a_field = first.as_deref() == Some(FIELD);
        let whole = MapAccessDeserializer::new(FromFirstKey { first, rest: map });
        if from_a_field {
            named::deserialize(FIELD, whole).map(MaybeFromField::Field)
        } else {
            MaybeGiven::deserialize(whole).map(MaybeFromField::Other)
        }
    }
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::{AsValueKind, ValueKind};
    use recipher_aead::OwnedFrame;
    use serde_json::json;
    use vitaminc_protected::Controlled as _;

    use super::*;
    use crate::context::FieldValue;
    use crate::dynamic::DynamicValue;

    type Bind = MaybeFromField<UniqueId<DynamicValue>>;

    /// What the reader of JSON and the reader of a frame each give for
    /// `data`: the name of the field, or `None` for any other component.
    fn read(data: serde_json::Value) -> [Result<Option<String>, String>; 2] {
        let frame = recipher_frame::serde::to_vec(&data).expect("the data has a frame");
        let name = |bind| match bind {
            Bind::Field(name) => Some(name),
            Bind::Other(_) => None,
        };
        [
            serde_json::from_value(data)
                .map(name)
                .map_err(|refused| refused.to_string()),
            recipher_frame::serde::from_slice(frame.risky_ref())
                .map(name)
                .map_err(|refused| refused.to_string()),
        ]
    }

    /// The value of the field `id`, when the field states a `T`.
    fn of_a<T>() -> Option<DynamicFromField>
    where
        T: AsValueKind,
    {
        DynamicFromField::of("id".to_owned(), StatedPlaintext::of::<T>())
    }

    mod given_the_data_of_a_component {
        use super::*;

        #[test]
        fn reads_the_name_of_a_field() {
            assert_eq!(
                read(json!({ "field": "id" })),
                [Ok(Some("id".to_owned())), Ok(Some("id".to_owned()))],
                "a map with the key `field` has the name of a field"
            );
        }

        #[test]
        fn reads_any_other_component_as_it_is() {
            for data in [json!({ "unique_id": 9 }), json!({ "given": "unique_id" })] {
                assert_eq!(
                    read(data.clone()),
                    [Ok(None), Ok(None)],
                    "{data} reads no field"
                );
            }
        }

        #[test]
        fn refuses_another_shape() {
            for data in [
                json!(null),
                json!("id"),
                json!(["id"]),
                json!({}),
                json!({ "field": null }),
                json!({ "field": 7 }),
                json!({ "field": ["id"] }),
                json!({ "field": "id", "unique_id": 9 }),
                json!({ "unique_id": 9, "field": "id" }),
                json!({ "tenant_id": 42 }),
            ] {
                let refused = read(data.clone());

                assert!(
                    refused.iter().all(Result::is_err),
                    "{data} should be refused, got: {refused:?}"
                );
            }
        }

        #[test]
        fn gives_the_field_to_the_record_for_its_type() {
            let find = |name: String| {
                DynamicFromField::of(name, StatedPlaintext::of::<u64>()).ok_or("no type")
            };

            let bind = Bind::Field("id".to_owned()).with_its_type(find);

            assert_eq!(
                bind.ok(),
                of_a::<u64>().map(MaybeGiven::FromField),
                "the record should say the type of the value"
            );
        }
    }

    mod given_the_plaintext_of_a_field {
        use super::*;

        /// The answer for a type that `from_field` does not take. The
        /// compiler takes the constant of [`IsAnId`] when it is there.
        trait Otherwise {
            const HOLDS: bool = false;
        }

        /// Whether a static `from_field` takes a value of the type `T`.
        struct IsAnId<T>(PhantomData<T>);

        impl<T> Otherwise for IsAnId<T> {}

        impl<T> IsAnId<T>
        where
            FromField<TenantId<T>>: IntoPartition,
            FromField<UniqueId<T>>: IntoBind,
        {
            const HOLDS: bool = true;
        }

        #[test]
        fn takes_the_types_that_a_static_record_takes() {
            /// Checks each type, and gives its kind.
            macro_rules! checked {
                ($($value:ty),* $(,)?) => {
                    [$({
                        assert_eq!(
                            of_a::<$value>().is_some(),
                            IsAnId::<$value>::HOLDS,
                            "the data should take a `{}` when `from_field` does",
                            stringify!($value)
                        );
                        assert_eq!(
                            of_a::<Option<$value>>(),
                            None,
                            "an ID is never null"
                        );
                        <$value as AsValueKind>::KIND
                    }),*]
                };
            }
            let checked = checked!(
                bool,
                i8,
                i16,
                i32,
                i64,
                i128,
                u16,
                u32,
                u64,
                u128,
                f32,
                f64,
                NonEmpty<String>,
                NonEmpty<Vec<u8>>,
                crate::value::Date,
                crate::value::Timestamp,
                crate::value::Decimal,
            );

            for kind in ValueKind::ALL {
                // The Rust type of a uuid needs a feature of its own.
                let is_checked = checked.contains(&kind) || kind == ValueKind::Uuid;
                assert_eq!(
                    is_checked,
                    StatedPlaintext::is_stated_by_a_type(kind),
                    "`{kind}` should be checked when a passthrough can state it"
                );
            }
            assert_eq!(
                DynamicFromField::of(
                    "id".to_owned(),
                    StatedPlaintext::of_kind(ValueKind::Uuid, false)
                ),
                None,
                "a uuid is not an ID"
            );
        }
    }

    mod given_text_or_bytes {
        use super::*;

        #[test]
        fn has_the_type_that_is_never_empty() {
            assert_eq!(
                of_a::<String>().map(|field| field.value),
                Some(IdType::Text),
                "the data says `string` for a `String` too"
            );
            assert_eq!(
                of_a::<Vec<u8>>().map(|field| field.value),
                Some(IdType::Bytes),
                "the data says `bytes` for a `Vec<u8>` too"
            );
        }
    }

    mod given_the_rust_type_of_a_value {
        use super::*;

        #[test]
        fn is_the_type_of_a_field_that_states_it() {
            for (written, read) in [
                (TypeId::of::<u32>(), of_a::<u32>()),
                (TypeId::of::<NonEmpty<String>>(), of_a::<NonEmpty<String>>()),
                (
                    TypeId::of::<NonEmpty<Vec<u8>>>(),
                    of_a::<NonEmpty<Vec<u8>>>(),
                ),
            ] {
                assert_eq!(
                    DynamicFromField::of_type("id", written),
                    read,
                    "the writer and the reader should pick one type"
                );
            }
        }

        #[test]
        fn is_none_for_a_type_that_is_not_an_id() {
            assert_eq!(
                DynamicFromField::of_type("id", TypeId::of::<String>()),
                None,
                "text that can be empty is not read from a field as an ID"
            );
        }
    }

    mod given_the_values_of_the_fields {
        use proptest::prelude::*;

        use super::*;
        use crate::context::from_field;

        /// The bind that the data reads from a field with the value `id`, and
        /// the one that a static record reads. The field states a `VALUE`.
        /// `None` when the value is refused.
        fn binds<VALUE>(id: impl crate::Encrypt) -> [Option<ContextPiece<'static>>; 2]
        where
            VALUE: AsValueKind,
            FromField<UniqueId<VALUE>>: IntoBind,
        {
            let id = OwnedFrame::of(id).expect("the value has a frame");
            let fields = FieldValues::none().with_field("id", FieldValue::staged(true, &id));
            let of_data: Option<MaybeGiven<UniqueId<DynamicValue>>> =
                of_a::<VALUE>().map(MaybeGiven::FromField);

            [
                of_data
                    .and_then(|bind| bind.read_from(&fields).ok())
                    .flatten(),
                from_field::<UniqueId<VALUE>>("id")
                    .read_from(&fields)
                    .ok()
                    .flatten(),
            ]
        }

        /// Checks that the data and a static record read one bind from a field
        /// with the value `$number`, as each type in the list.
        macro_rules! assert_one_bind {
            ($number:expr; $($value:ty),* $(,)?) => {$(
                let [of_data, of_rust] = binds::<$value>($number as $value);

                prop_assert!(of_data.is_some(), "an ID can be a `{}`", stringify!($value));
                prop_assert_eq!(of_data, of_rust, "a `{}`", stringify!($value));
            )*};
        }

        proptest! {
            #[test]
            fn reads_the_bind_that_a_static_record_reads(number: u128) {
                assert_one_bind!(
                    number; i8, i16, i32, i64, i128, u16, u32, u64, u128,
                );
            }

            #[test]
            fn reads_text_and_bytes_that_are_not_empty(text in "\\PC{1,8}") {
                let [of_data, of_rust] = binds::<NonEmpty<String>>(&text);
                prop_assert!(of_data.is_some(), "an ID can be text");
                prop_assert_eq!(of_data, of_rust, "text");

                let [of_data, of_rust] = binds::<NonEmpty<Vec<u8>>>(text.into_bytes());
                prop_assert!(of_data.is_some(), "an ID can be bytes");
                prop_assert_eq!(of_data, of_rust, "bytes");
            }
        }

        #[test]
        fn refuses_an_empty_value() {
            assert_eq!(binds::<NonEmpty<String>>(""), [None, None], "text");
            assert_eq!(
                binds::<NonEmpty<Vec<u8>>>(Vec::<u8>::new()),
                [None, None],
                "bytes"
            );
        }

        #[test]
        fn is_written_as_the_name_of_the_field() {
            assert_eq!(
                serde_json::to_value(of_a::<u64>()).ok(),
                Some(json!({ "field": "id" })),
                "the data has no type"
            );
        }
    }
}
