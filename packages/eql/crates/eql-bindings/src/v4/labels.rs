//! The labels of a stored EQL v4 value: its key `l`.
//!
//! Each label is the JSON of its value, under the key of the label:
//! `"l":{"tenant_id":42}`. [`Labels::with_label`] writes a label, and
//! [`Labels::label`] reads one back.

mod json;

use std::fmt;

use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};
use serde::de::{Error as _, MapAccess};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use stack_encrypt::output::{DeserializeLabel, Label};
use ts_rs::TS;

use json::{JsonReader, JsonWriter};

/// The key `l` of a stored EQL v4 value: the labels of its declaration,
/// other than the label of its path.
///
/// A declaration stores each label beside the sealed value, in the clear,
/// such as the tenant of a labelled partition. Each label is under its
/// key, such as `tenant_id` or `unique_id`. The path is the table and the
/// column in `i`, so it is not here. The visitor that the derive writes
/// for a stored type, such as `TextEqVisitor`, writes the labels of a typed
/// output here, through [`StoredLabels`].
///
/// In JSON, `l` is an object. Each key maps to the value of its label, in
/// plain JSON:
///
/// | The value of the label | Its JSON | Example |
/// |---|---|---|
/// | An integer of 8, 16, 32, or 64 bits | A number | `42` |
/// | An integer of 128 bits | Text of its decimal digits | `"42"` |
/// | Text | Text | `"acme"` |
/// | Bytes | Text in standard base64, the alphabet that `c` uses | `"AQL/"` |
/// | A list | An array, with each value by these rules | `["acme", 7]` |
///
/// Base64 has the `=` padding that it needs to make its length a multiple
/// of 4. So the bytes `[1, 2]` are `"AQI="`. The bytes `[1, 2, 255]` are
/// `"AQL/"`, with no `=`.
///
/// The rules apply at every depth: each value in a list, each key and
/// value in an object, and the value of an enum variant. A unit variant is
/// text of its name. A variant with a value is an object with one key, the
/// name of the variant: `{"Id":"42"}` for an `Id(u128)` of 42.
///
/// A JSON number has no width. So a `u32` and a `u64` of 42 have the same
/// JSON, and each one reads back as the other. The context of a sealed
/// value has the width. So a value sealed under a `TenantId<u32>` does not
/// open under a `TenantId<u64>`. Decryption refuses it after a key request.
/// An integer of 128 bits is text because `serde_json` does not read a
/// number above `u64::MAX` as an integer.
///
/// A stored value reads back only in the form that it is written in. So
/// the text `"042"` or `"+42"` is refused for a `TenantId<u128>`. Base64
/// that lacks the padding it needs is refused for bytes, such as `"AQI"`
/// for `"AQI="`. An object of a variant with no key, or with two keys, is
/// refused.
///
/// - A value with no label but its path leaves `l` out, so its JSON does
///   not change.
/// - An empty object reads as no labels.
/// - A key that is in the object twice is refused. So is a `null` value.
///   Any other JSON value is read, such as an array or an object. The type
///   of the label checks it when the label is read.
///
/// A label is not a secret, so this type has no `Protected` value.
///
/// [`StoredLabels`]: stack_encrypt::output::stored::StoredLabels
///
/// # Example
///
/// The column `users`, `email` in the partition of tenant 42 stores the
/// label `tenant_id`. Its value is the integer 42:
///
/// ```
/// use eql_bindings::v4::text::TextEq;
/// use stack_encrypt::context::TenantId;
///
/// let stored: TextEq = serde_json::from_str(
///     r#"{
///         "v": 4,
///         "i": { "t": "users", "c": "email" },
///         "c": "stack-encrypt:1:AA==",
///         "hm": "00",
///         "l": { "tenant_id": 42 }
///     }"#,
/// )?;
///
/// let tenant: TenantId<u64> = stored.l.label()?;
/// assert_eq!(tenant, TenantId(42), "the tenant should be 42");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, TS)]
#[ts(
    type = "Record<string, string | number | boolean | Array<unknown> | { [key: string]: unknown }>"
)]
pub struct Labels(
    /// Each key and the JSON of its label, sorted by key. PostgreSQL's
    /// `jsonb` stores the keys of an object in an order of its own. So the
    /// order here does not depend on the order that the labels were written
    /// or read in. A stored value is then equal to itself after it is read
    /// back from `jsonb`.
    Vec<(String, Value)>,
);

impl Labels {
    /// Whether there are no labels. A value with no labels leaves `l` out
    /// of its JSON.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The number of labels.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The key of each label, in the order of the keys.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(key, _)| key.as_str())
    }

    /// Add a label.
    ///
    /// # Errors
    ///
    /// - [`LabelError::Repeated`] when a label is under the key already.
    /// - [`LabelError::NoJson`] when the value has no JSON. No kind of
    ///   label has such a value.
    pub fn with_label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, LabelError> {
        let Err(at) = self.search(LABEL::KEY) else {
            return Err(LabelError::Repeated { key: LABEL::KEY });
        };
        let json = label
            .value()
            .serialize(JsonWriter)
            .map_err(|source| LabelError::NoJson {
                key: LABEL::KEY,
                source,
            })?;
        self.0.insert(at, (LABEL::KEY.to_owned(), json));
        Ok(self)
    }

    /// The label of the type `LABEL`, read from its JSON.
    ///
    /// # Errors
    ///
    /// - [`LabelError::Missing`] when there is no label under the key of
    ///   `LABEL`.
    /// - [`LabelError::Type`] when the JSON is not a value of the type of
    ///   `LABEL`. Text for a `TenantId<u64>` is refused. So is a number
    ///   above `u32::MAX` for a `TenantId<u32>`.
    pub fn label<LABEL: DeserializeLabel>(&self) -> Result<LABEL, LabelError> {
        let at = self
            .search(LABEL::KEY)
            .map_err(|_| LabelError::Missing { key: LABEL::KEY })?;
        let (_, json) = &self.0[at];
        LABEL::deserialize_label(JsonReader(json)).map_err(|source| LabelError::Type {
            key: LABEL::KEY,
            source,
        })
    }

    /// The place of `key` in the sorted labels. `Ok` has the index of the
    /// label under `key`. `Err` has the index where a label under `key`
    /// goes.
    fn search(&self, key: &str) -> Result<usize, usize> {
        self.0
            .binary_search_by(|(other, _)| other.as_str().cmp(key))
    }
}

/// Why a label could not be written to [`Labels`], or read from them.
///
/// The message of a variant has no value of a label. The source of
/// [`LabelError::Type`] is the error of `serde_json`. It can quote the
/// stored JSON.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LabelError {
    /// There are two labels under one key.
    #[error("there are two labels under `{key}`")]
    Repeated {
        /// The key of the label, such as `tenant_id`.
        key: &'static str,
    },
    /// The value of the label has no JSON.
    #[error("the value of the label `{key}` has no JSON")]
    NoJson {
        /// The key of the label, such as `tenant_id`.
        key: &'static str,
        /// Why the JSON could not be written.
        #[source]
        source: serde_json::Error,
    },
    /// There is no label under the key.
    #[error("`l` has no label under `{key}`")]
    Missing {
        /// The key of the label, such as `tenant_id`.
        key: &'static str,
    },
    /// The JSON under the key is not a value of the type of the label.
    #[error("the label under `{key}` in `l` is not of the type that the declaration has")]
    Type {
        /// The key of the label, such as `tenant_id`.
        key: &'static str,
        /// Why the JSON could not be read as the type.
        #[source]
        source: serde_json::Error,
    },
}

/// An object: each key, then the JSON of its label, in the order of the
/// keys.
///
/// A derive would write a list of pairs, not an object.
impl Serialize for Labels {
    fn serialize<SERIALIZER: serde::Serializer>(
        &self,
        serializer: SERIALIZER,
    ) -> Result<SERIALIZER::Ok, SERIALIZER::Error> {
        serializer.collect_map(self.0.iter().map(|(key, json)| (key, json)))
    }
}

/// Reads an object of labels.
///
/// A derive would read a list of pairs. A derive would not refuse a key
/// twice or a `null` value.
///
/// # Errors
///
/// The error of the deserializer when the JSON is not an object. A key
/// that is in the object twice is refused. So is a `null` value. The JSON
/// of a label is not read as its type here: [`Labels::label`] reads it.
impl<'de> Deserialize<'de> for Labels {
    fn deserialize<DESERIALIZER: Deserializer<'de>>(
        deserializer: DESERIALIZER,
    ) -> Result<Self, DESERIALIZER::Error> {
        deserializer.deserialize_map(LabelsVisitor)
    }
}

/// The serde visitor of [`Labels`].
struct LabelsVisitor;

impl<'de> serde::de::Visitor<'de> for LabelsVisitor {
    type Value = Labels;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("an object of labels")
    }

    fn visit_map<ACCESS: MapAccess<'de>>(self, mut map: ACCESS) -> Result<Labels, ACCESS::Error> {
        let mut labels = Labels::default();
        while let Some((key, json)) = map.next_entry::<String, Value>()? {
            if json.is_null() {
                return Err(ACCESS::Error::custom(format_args!(
                    "the label `{key}` is null"
                )));
            }
            let Err(at) = labels.search(&key) else {
                return Err(ACCESS::Error::custom(format_args!(
                    "the label `{key}` is in `l` twice"
                )));
            };
            labels.0.insert(at, (key, json));
        }
        Ok(labels)
    }
}

/// An object of JSON values that are not `null`.
impl JsonSchema for Labels {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Labels".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "object",
            "additionalProperties": { "type": ["string", "number", "boolean", "array", "object"] },
            "description": "The labels of the declaration, other than the label of its path: each key, then the value of its label in JSON. An integer of 128 bits is text of its decimal digits, and bytes are text in base64."
        })
    }
}

#[cfg(test)]
mod tests {
    use stack_encrypt::context::{TenantId, UniqueId};
    use stack_encrypt::NonEmpty;

    use super::*;

    /// The labels of `json`.
    fn labels(json: &str) -> Result<Labels, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// The JSON of `labels`.
    fn json(labels: &Labels) -> String {
        serde_json::to_string(labels).expect("labels are JSON")
    }

    /// No labels but `label`.
    fn only<LABEL: Label>(label: LABEL) -> Labels {
        Labels::default()
            .with_label(&label)
            .expect("one label should be written")
    }

    /// The text `text`, as the value of a label.
    fn text(text: &str) -> NonEmpty<String> {
        NonEmpty::new(text.to_owned()).expect("the text is not empty")
    }

    /// The bytes `[1, 2, 255]`, as the value of a label.
    fn bytes() -> NonEmpty<Vec<u8>> {
        NonEmpty::new(vec![1u8, 2, 255]).expect("the bytes are not empty")
    }

    /// Whether `refused` is the refusal of the type of the tenant.
    fn is_not_the_type<T>(refused: &Result<T, LabelError>) -> bool {
        matches!(
            refused,
            Err(LabelError::Type {
                key: "tenant_id",
                ..
            })
        )
    }

    mod given_a_label_to_write {
        use super::*;

        /// The JSON of a tenant of `$value`, for each integer `$value`.
        macro_rules! assert_each_is_a_number {
            ($($value:expr => $json:literal),* $(,)?) => {$(
                assert_eq!(
                    json(&only(TenantId($value))),
                    concat!(r#"{"tenant_id":"#, $json, "}"),
                    concat!("the tenant ", stringify!($value), " should be a JSON number")
                );
            )*};
        }

        #[test]
        fn writes_an_integer_of_up_to_64_bits_as_a_number() {
            assert_each_is_a_number!(
                42u8 => "42",
                42u16 => "42",
                42u32 => "42",
                42u64 => "42",
                u64::MAX => "18446744073709551615",
                -42i8 => "-42",
                -42i16 => "-42",
                -42i32 => "-42",
                -42i64 => "-42",
                i64::MIN => "-9223372036854775808",
            );
        }

        #[test]
        fn writes_an_integer_of_128_bits_as_text_of_its_digits() {
            assert_eq!(
                json(&only(TenantId(42u128))),
                r#"{"tenant_id":"42"}"#,
                "a u128 should be text, even when it is small"
            );
            assert_eq!(
                json(&only(TenantId(u128::MAX))),
                r#"{"tenant_id":"340282366920938463463374607431768211455"}"#,
                "the largest u128 should be text of its digits"
            );
            assert_eq!(
                json(&only(UniqueId(i128::MIN))),
                r#"{"unique_id":"-170141183460469231731687303715884105728"}"#,
                "the smallest i128 should be text of its digits"
            );
        }

        #[test]
        fn writes_text_as_text() {
            assert_eq!(
                json(&only(TenantId(text("acme")))),
                r#"{"tenant_id":"acme"}"#,
                "text should be JSON text"
            );
        }

        #[test]
        fn writes_bytes_as_text_in_base64() {
            assert_eq!(
                json(&only(TenantId(bytes()))),
                r#"{"tenant_id":"AQL/"}"#,
                "bytes should be text in padded standard base64"
            );
        }

        #[test]
        fn writes_each_label_in_the_order_of_the_keys() {
            let both = only(UniqueId(9u64))
                .with_label(&TenantId(42u64))
                .expect("a second key should be written");

            assert_eq!(
                json(&both),
                r#"{"tenant_id":42,"unique_id":9}"#,
                "the keys should be in their order"
            );
        }

        #[test]
        fn writes_two_labels_in_either_order_to_equal_labels_and_the_same_json() {
            let tenant_first = only(TenantId(42u64))
                .with_label(&UniqueId(9u64))
                .expect("a second key should be written");
            let unique_first = only(UniqueId(9u64))
                .with_label(&TenantId(42u64))
                .expect("a second key should be written");

            assert_eq!(
                tenant_first, unique_first,
                "the labels should not depend on the order they were written in"
            );
            assert_eq!(
                json(&tenant_first),
                json(&unique_first),
                "the JSON should not depend on the order the labels were written in"
            );
        }

        #[test]
        fn refuses_a_second_label_under_one_key() {
            let refused = only(TenantId(1u64)).with_label(&TenantId(2u64));

            assert!(
                matches!(refused, Err(LabelError::Repeated { key: "tenant_id" })),
                "a second tenant should be refused, got: {refused:?}"
            );
        }
    }

    mod given_a_label_to_read {
        use super::*;

        /// Each tenant of `$value` reads back as a tenant of its own type.
        macro_rules! assert_each_reads_back {
            ($($value:expr),* $(,)?) => {$(
                assert_eq!(
                    only(TenantId($value)).label().ok(),
                    Some(TenantId($value)),
                    concat!("the tenant ", stringify!($value), " should read back")
                );
            )*};
        }

        #[test]
        fn reads_back_an_integer_of_each_width() {
            assert_each_reads_back!(
                u8::MAX,
                u16::MAX,
                u32::MAX,
                u64::MAX,
                u128::MAX,
                i8::MIN,
                i16::MIN,
                i32::MIN,
                i64::MIN,
                i128::MIN,
            );
        }

        #[test]
        fn reads_back_text() {
            let read: TenantId<NonEmpty<String>> =
                only(TenantId(text("acme"))).label().expect("the tenant");

            assert_eq!(read.0.get(), "acme", "the text should read back");
        }

        #[test]
        fn reads_back_bytes() {
            let read: TenantId<NonEmpty<Vec<u8>>> =
                only(TenantId(bytes())).label().expect("the tenant");

            assert_eq!(read.0.get(), &[1u8, 2, 255], "the bytes should read back");
        }

        #[test]
        fn reads_back_two_labels() {
            let both = only(TenantId(42u64))
                .with_label(&UniqueId(text("ada")))
                .expect("a second key should be written");

            assert_eq!(
                both.label::<TenantId<u64>>().ok(),
                Some(TenantId(42)),
                "the tenant should read back"
            );
            assert_eq!(
                both.label::<UniqueId<NonEmpty<String>>>()
                    .ok()
                    .map(|UniqueId(id)| id.into_inner()),
                Some("ada".to_owned()),
                "the unique ID should read back"
            );
        }

        #[test]
        fn reads_a_u32_back_as_a_u64() {
            assert_eq!(
                only(TenantId(42u32)).label::<TenantId<u64>>().ok(),
                Some(TenantId(42)),
                "a u32 and a u64 of 42 should have the same JSON"
            );
        }

        #[test]
        fn refuses_a_number_out_of_the_range_of_the_type() {
            for (stored, what) in [
                (r#"{"tenant_id":4294967296}"#, "a number above u32::MAX"),
                (r#"{"tenant_id":-1}"#, "a negative number"),
                (r#"{"tenant_id":4.5}"#, "a number that is not an integer"),
            ] {
                let refused = labels(stored).expect("labels").label::<TenantId<u32>>();

                assert!(
                    is_not_the_type(&refused),
                    "{what} should be refused for a u32, got: {refused:?}"
                );
            }
        }

        #[test]
        fn refuses_json_of_another_type() {
            let text_for_a_number = only(TenantId(text("42"))).label::<TenantId<u64>>();
            let number_for_text = only(TenantId(42u64)).label::<TenantId<NonEmpty<String>>>();
            let number_for_a_u128 = only(TenantId(42u64)).label::<TenantId<u128>>();
            let list_for_a_number = labels(r#"{"tenant_id":[42]}"#)
                .expect("an array is read")
                .label::<TenantId<u64>>();

            for (refused, what) in [
                (text_for_a_number.map(|_| ()), "text for a u64"),
                (number_for_text.map(|_| ()), "a number for text"),
                (number_for_a_u128.map(|_| ()), "a number for a u128"),
                (list_for_a_number.map(|_| ()), "an array for a u64"),
            ] {
                assert!(
                    is_not_the_type(&refused),
                    "{what} should be refused, got: {refused:?}"
                );
            }
        }

        #[test]
        fn refuses_text_that_is_not_the_form_of_the_type() {
            let digits = labels(r#"{"tenant_id":"4x"}"#)
                .expect("text is read")
                .label::<TenantId<u128>>();
            let base64 = labels(r#"{"tenant_id":"not base64!"}"#)
                .expect("text is read")
                .label::<TenantId<NonEmpty<Vec<u8>>>>();
            let empty = labels(r#"{"tenant_id":""}"#)
                .expect("text is read")
                .label::<TenantId<NonEmpty<String>>>();

            for (refused, what) in [
                (digits.map(|_| ()), "text that is not digits for a u128"),
                (base64.map(|_| ()), "text that is not base64 for bytes"),
                (empty.map(|_| ()), "empty text"),
            ] {
                assert!(
                    is_not_the_type(&refused),
                    "{what} should be refused, got: {refused:?}"
                );
            }
        }

        /// Whether the tenant in `stored` is refused for a `LABEL`.
        fn refuses<LABEL: DeserializeLabel + fmt::Debug>(stored: &str) -> bool {
            let refused = labels(stored).expect("text is read").label::<LABEL>();
            is_not_the_type(&refused)
        }

        #[test]
        fn refuses_text_of_an_integer_of_128_bits_in_another_form() {
            for stored in [
                r#"{"tenant_id":"042"}"#,
                r#"{"tenant_id":"+42"}"#,
                r#"{"tenant_id":" 42"}"#,
                r#"{"tenant_id":"42 "}"#,
                r#"{"tenant_id":"00"}"#,
            ] {
                assert!(
                    refuses::<TenantId<u128>>(stored),
                    "{stored} should be refused for a u128"
                );
                assert!(
                    refuses::<TenantId<i128>>(stored),
                    "{stored} should be refused for an i128"
                );
            }
            for stored in [
                r#"{"tenant_id":"-0"}"#,
                r#"{"tenant_id":"-042"}"#,
                r#"{"tenant_id":"--42"}"#,
            ] {
                assert!(
                    refuses::<TenantId<i128>>(stored),
                    "{stored} should be refused for an i128"
                );
            }
        }

        /// The tenant in `stored`, read as a `LABEL`.
        fn read<LABEL: DeserializeLabel>(stored: &str) -> Option<LABEL> {
            labels(stored).expect("text is read").label().ok()
        }

        #[test]
        fn reads_back_the_text_of_an_integer_of_128_bits_in_its_one_form() {
            assert_eq!(
                read(r#"{"tenant_id":"0"}"#),
                Some(TenantId(0u128)),
                "0 should read back as a u128"
            );
            assert_eq!(
                read(r#"{"tenant_id":"42"}"#),
                Some(TenantId(42u128)),
                "42 should read back as a u128"
            );
            assert_eq!(
                read(r#"{"tenant_id":"340282366920938463463374607431768211455"}"#),
                Some(TenantId(u128::MAX)),
                "the largest u128 should read back"
            );
            assert_eq!(
                read(r#"{"tenant_id":"0"}"#),
                Some(TenantId(0i128)),
                "0 should read back as an i128"
            );
            assert_eq!(
                read(r#"{"tenant_id":"-42"}"#),
                Some(TenantId(-42i128)),
                "-42 should read back as an i128"
            );
            assert_eq!(
                read(r#"{"tenant_id":"-170141183460469231731687303715884105728"}"#),
                Some(TenantId(i128::MIN)),
                "the smallest i128 should read back"
            );
        }

        #[test]
        fn refuses_base64_in_another_form() {
            for (stored, what) in [
                (r#"{"tenant_id":"AQI"}"#, "base64 that lacks its padding"),
                (
                    r#"{"tenant_id":"AQJ="}"#,
                    "base64 with bits set after the last byte",
                ),
                (r#"{"tenant_id":"AQL_"}"#, "base64 in the URL-safe alphabet"),
                (r#"{"tenant_id":" AQL/"}"#, "base64 after a space"),
            ] {
                assert!(
                    refuses::<TenantId<NonEmpty<Vec<u8>>>>(stored),
                    "{what} should be refused for bytes"
                );
            }
            assert_eq!(
                labels(r#"{"tenant_id":"AQI="}"#)
                    .expect("text is read")
                    .label::<TenantId<NonEmpty<Vec<u8>>>>()
                    .ok()
                    .map(|TenantId(bytes)| bytes.into_inner()),
                Some(vec![1u8, 2]),
                "the padded base64 of [1, 2] should read back"
            );
            assert_eq!(
                labels(r#"{"tenant_id":"AQL/"}"#)
                    .expect("text is read")
                    .label::<TenantId<NonEmpty<Vec<u8>>>>()
                    .ok()
                    .map(|TenantId(bytes)| bytes.into_inner()),
                Some(vec![1u8, 2, 255]),
                "the base64 of [1, 2, 255] needs no padding, and should read back"
            );
        }

        #[test]
        fn refuses_a_key_that_has_no_label() {
            let refused = only(TenantId(42u64)).label::<UniqueId<u64>>();

            assert!(
                matches!(refused, Err(LabelError::Missing { key: "unique_id" })),
                "a key with no label should be refused, got: {refused:?}"
            );
        }
    }

    mod given_a_label_of_the_callers_own {
        use std::collections::BTreeMap;

        use serde::de::DeserializeOwned;

        use super::*;

        /// A kind of label of the caller's own, under the key `kind`, with
        /// a value of any type.
        #[derive(Debug, PartialEq)]
        struct Kind<T>(T);

        impl<T: Serialize> Label for Kind<T> {
            const KEY: &'static str = "kind";
            type Value = T;

            fn value(&self) -> &T {
                &self.0
            }
        }

        impl<T: Serialize + DeserializeOwned> DeserializeLabel for Kind<T> {
            fn deserialize_label<'de, DESERIALIZER: Deserializer<'de>>(
                deserializer: DESERIALIZER,
            ) -> Result<Self, DESERIALIZER::Error> {
                T::deserialize(deserializer).map(Kind)
            }
        }

        /// Bytes that serde writes as bytes, and reads back from bytes.
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
        struct Bytes(Vec<u8>);

        impl Serialize for Bytes {
            fn serialize<SERIALIZER: serde::Serializer>(
                &self,
                serializer: SERIALIZER,
            ) -> Result<SERIALIZER::Ok, SERIALIZER::Error> {
                serializer.serialize_bytes(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for Bytes {
            fn deserialize<DESERIALIZER: Deserializer<'de>>(
                deserializer: DESERIALIZER,
            ) -> Result<Self, DESERIALIZER::Error> {
                deserializer.deserialize_byte_buf(BytesVisitor)
            }
        }

        /// The serde visitor of [`Bytes`]. The visitor takes bytes only,
        /// and not text.
        struct BytesVisitor;

        impl<'de> serde::de::Visitor<'de> for BytesVisitor {
            type Value = Bytes;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("bytes")
            }

            fn visit_byte_buf<E: serde::de::Error>(self, bytes: Vec<u8>) -> Result<Bytes, E> {
                Ok(Bytes(bytes))
            }

            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Bytes, E> {
                Ok(Bytes(bytes.to_vec()))
            }
        }

        /// An enum with each kind of variant.
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        enum Variant {
            Id(u128),
            Small(u64),
            Range { start: u128, end: i128 },
            Pair(Bytes, u8),
            Unit,
            Name(String),
        }

        /// The JSON of `label`.
        fn written<LABEL: Label>(label: LABEL) -> String {
            json(&only(label))
        }

        #[test]
        fn writes_each_kind_of_variant_by_the_rules_of_its_values() {
            for (variant, stored) in [
                (Variant::Id(42), r#"{"kind":{"Id":"42"}}"#),
                (Variant::Small(42), r#"{"kind":{"Small":42}}"#),
                (
                    Variant::Range { start: 1, end: -2 },
                    r#"{"kind":{"Range":{"end":"-2","start":"1"}}}"#,
                ),
                (
                    Variant::Pair(Bytes(vec![1, 2, 255]), 7),
                    r#"{"kind":{"Pair":["AQL/",7]}}"#,
                ),
                (Variant::Unit, r#"{"kind":"Unit"}"#),
                (Variant::Name("acme".into()), r#"{"kind":{"Name":"acme"}}"#),
            ] {
                assert_eq!(
                    written(Kind(&variant)),
                    stored,
                    "{variant:?} should be written by the rules of its values"
                );
            }
        }

        #[test]
        fn reads_back_each_kind_of_variant() {
            for variant in [
                Variant::Id(42),
                Variant::Id(u128::MAX),
                Variant::Small(42),
                Variant::Range {
                    start: u128::MAX,
                    end: i128::MIN,
                },
                Variant::Pair(Bytes(vec![1, 2, 255]), 7),
                Variant::Unit,
                Variant::Name("acme".into()),
            ] {
                let read = only(Kind(&variant)).label::<Kind<Variant>>();

                assert_eq!(
                    read.as_ref().ok(),
                    Some(&Kind(variant)),
                    "the variant should read back, got: {read:?}"
                );
            }
        }

        #[test]
        fn refuses_an_object_of_an_enum_with_no_key_or_with_two_keys() {
            for stored in [r#"{"kind":{}}"#, r#"{"kind":{"Id":"1","Small":2}}"#] {
                let refused = labels(stored).expect("labels").label::<Kind<Variant>>();

                assert!(
                    matches!(refused, Err(LabelError::Type { key: "kind", .. })),
                    "{stored} should be refused for an enum, got: {refused:?}"
                );
            }
        }

        #[test]
        fn refuses_a_variant_in_another_form() {
            for (stored, what) in [
                (r#"{"kind":{"Id":42}}"#, "a number for a u128"),
                (r#"{"kind":{"Id":"042"}}"#, "a u128 with a leading zero"),
                (
                    r#"{"kind":{"Range":{"start":"1","end":-2}}}"#,
                    "a number for an i128",
                ),
                (
                    r#"{"kind":{"Pair":["AQI",7]}}"#,
                    "base64 that lacks its padding",
                ),
                (r#"{"kind":{"Unit":null}}"#, "a unit variant as an object"),
                (r#"{"kind":"Id"}"#, "a variant with a value as text"),
                (
                    r#"{"kind":"Other"}"#,
                    "a variant that the enum does not have",
                ),
                (r#"{"kind":42}"#, "a number for an enum"),
            ] {
                let refused = labels(stored).expect("labels").label::<Kind<Variant>>();

                assert!(
                    matches!(refused, Err(LabelError::Type { key: "kind", .. })),
                    "{what} should be refused, got: {refused:?}"
                );
            }
        }

        #[test]
        fn reads_back_a_map_whose_keys_are_integers_of_128_bits_or_bytes() {
            let integers = BTreeMap::from([(u128::MAX, 1u8), (42, 2)]);
            let bytes = BTreeMap::from([(Bytes(vec![1, 2, 255]), 1u8)]);

            assert_eq!(
                written(Kind(&integers)),
                r#"{"kind":{"340282366920938463463374607431768211455":1,"42":2}}"#,
                "each key should be text of its digits"
            );
            assert_eq!(
                only(Kind(&integers))
                    .label::<Kind<BTreeMap<u128, u8>>>()
                    .ok(),
                Some(Kind(integers)),
                "a map with keys of 128 bits should read back"
            );
            assert_eq!(
                written(Kind(&bytes)),
                r#"{"kind":{"AQL/":1}}"#,
                "each key should be text in base64"
            );
            assert_eq!(
                only(Kind(&bytes)).label::<Kind<BTreeMap<Bytes, u8>>>().ok(),
                Some(Kind(bytes)),
                "a map with keys of bytes should read back"
            );
        }

        #[test]
        fn refuses_a_map_key_in_another_form() {
            let digits = labels(r#"{"kind":{"042":1}}"#)
                .expect("labels")
                .label::<Kind<BTreeMap<u128, u8>>>();
            let base64 = labels(r#"{"kind":{"AQI":1}}"#)
                .expect("labels")
                .label::<Kind<BTreeMap<Bytes, u8>>>();

            for (refused, what) in [
                (digits.map(|_| ()), "a u128 key with a leading zero"),
                (base64.map(|_| ()), "a key of base64 that lacks its padding"),
            ] {
                assert!(
                    matches!(refused, Err(LabelError::Type { key: "kind", .. })),
                    "{what} should be refused, got: {refused:?}"
                );
            }
        }

        #[test]
        fn reads_back_a_value_of_128_bits_in_a_newtype_and_an_option() {
            #[derive(Debug, PartialEq, Serialize, Deserialize)]
            struct Id(u128);

            let read = only(Kind((Id(42), Some(7u128)))).label::<Kind<(Id, Option<u128>)>>();

            assert_eq!(
                read.as_ref().ok(),
                Some(&Kind((Id(42), Some(7)))),
                "a newtype and an option should read back, got: {read:?}"
            );
        }
    }

    mod given_the_json_of_l {
        use super::*;

        #[test]
        fn reads_an_empty_object_as_no_labels() {
            assert_eq!(
                labels("{}").expect("an empty object should be labels"),
                Labels::default(),
                "an empty object should be no labels"
            );
        }

        #[test]
        fn reads_each_label_and_writes_it_back_as_it_was() {
            let stored = r#"{"tenant_id":42,"unique_id":"AQL/"}"#;

            let read = labels(stored).expect("labels");

            assert_eq!(
                read.keys().collect::<Vec<_>>(),
                ["tenant_id", "unique_id"],
                "there should be the two labels"
            );
            assert_eq!(read.len(), 2, "there should be two labels");
            assert_eq!(
                json(&read),
                stored,
                "the JSON should be written back as it was"
            );
        }

        #[test]
        fn reads_an_array_and_an_object_as_labels() {
            let read = labels(r#"{"tags":["a","b"],"claims":{"role":"admin"}}"#)
                .expect("an array and an object should be read");

            assert_eq!(
                read.keys().collect::<Vec<_>>(),
                ["claims", "tags"],
                "there should be the two labels"
            );
        }

        #[test]
        fn reads_the_keys_in_either_order_to_equal_labels() {
            let tenant_first = labels(r#"{"tenant_id":42,"unique_id":9}"#).expect("labels");
            let unique_first = labels(r#"{"unique_id":9,"tenant_id":42}"#).expect("labels");

            assert_eq!(
                tenant_first, unique_first,
                "the labels should not depend on the order of the keys in the JSON"
            );
        }

        #[test]
        fn refuses_a_null_label() {
            let refused =
                labels(r#"{"tenant_id":null}"#).expect_err("a null label should be refused");

            assert!(
                refused
                    .to_string()
                    .starts_with("the label `tenant_id` is null"),
                "the message should name the key, got: {refused}"
            );
        }

        #[test]
        fn refuses_a_key_that_is_in_the_object_twice() {
            let refused = labels(r#"{"tenant_id":42,"tenant_id":42}"#)
                .expect_err("a key twice should be refused");

            assert!(
                refused
                    .to_string()
                    .starts_with("the label `tenant_id` is in `l` twice"),
                "the message should name the key, got: {refused}"
            );
        }

        #[test]
        fn refuses_json_that_is_not_an_object() {
            for stored in [r#"["tenant_id"]"#, "42", r#""tenant_id""#] {
                assert!(
                    labels(stored).is_err(),
                    "{stored} should not be read as labels"
                );
            }
        }
    }

    mod given_the_types_of_l {
        use super::*;

        #[test]
        fn the_typescript_type_is_a_record_of_json_that_is_not_null() {
            assert_eq!(
                Labels::inline(),
                "Record<string, string | number | boolean | Array<unknown> | { [key: string]: unknown }>",
                "the TypeScript type should be an object of JSON values that are not null"
            );
        }

        #[test]
        fn the_json_schema_is_an_object_of_json_that_is_not_null() {
            let schema = schemars::schema_for!(Labels);

            assert_eq!(
                schema.as_value()["additionalProperties"],
                serde_json::json!({ "type": ["string", "number", "boolean", "array", "object"] }),
                "each value should be any JSON but null"
            );
        }
    }
}
