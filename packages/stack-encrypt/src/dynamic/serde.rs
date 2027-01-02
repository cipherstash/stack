//! The rules for a struct that serde reads from data.
//!
//! A dynamic declaration is data that a caller writes. A struct in it is a
//! map, and a key in the map is absent or has a value. The code that serde
//! derives for a struct takes more than that. From JSON, it takes a list
//! too, and gives each value to the field at its position:
//!
//! ```ignore
//! #[derive(Debug, Deserialize)]
//! #[serde(deny_unknown_fields)]
//! struct Plain {
//!     name: String,
//!     age: Option<u32>,
//! }
//!
//! serde_json::from_str::<Plain>(r#"["Ada", 36]"#)
//! // Ok(Plain { name: "Ada", age: Some(36) })
//! ```
//!
//! A frame refuses the same list for `Plain` by itself. The derived code
//! also takes a null for a field that is an `Option`, from JSON and from a
//! frame.
//!
//! This module refuses both:
//!
//! | Item | What it refuses |
//! |---|---|
//! | [`StrictMap`] | A list in place of the map of a struct |
//! | [`not_null`] | A null under a key that is optional |
//!
//! For JSON, [`StrictMap`] changes the outcome: the list is refused. A
//! frame refuses the list for a struct with derived code, so there
//! [`StrictMap`] changes only the message: the refusal has the text of
//! `expecting`.
//!
//! A list is refused because it has no names. JSON gives each value in it to
//! a field by the order of the fields in the Rust source. A caller in
//! another language cannot see that order. A change to the order would
//! change what the same list means, and could give no error.
//!
//! A null is refused because it would be a second way to write an absent
//! key. A caller that writes a null by mistake would get what an absent key
//! gives, with no error. For example, a null under `partition` would encrypt
//! a value with no partition.
//!
//! A type uses the two like this:
//!
//! ```ignore
//! #[derive(Deserialize)]
//! #[serde(from = "StrictMap<PersonData>")]
//! struct Person { /* .. */ }
//!
//! #[derive(Deserialize)]
//! #[serde(deny_unknown_fields, expecting = "a map with the key `name`")]
//! struct PersonData {
//!     name: String,
//!     #[serde(default, deserialize_with = "not_null")]
//!     age: Option<u32>,
//! }
//! ```
//!
//! The message of a refusal has the text of `expecting`.

use std::fmt;

use serde::de::{MapAccess, Visitor};
use serde::{forward_to_deserialize_any, Deserialize, Deserializer};

/// A struct that is read from a map alone. A list of the values is refused.
///
/// `DATA` is a struct with the `Deserialize` that serde derives. That code
/// alone reads the JSON list `["Ada", 36]` into the fields by position. The
/// [module](self) has the example.
///
/// The struct is written as `DATA` is.
#[cfg_attr(feature = "test-support", derive(serde::Serialize))]
pub(crate) struct StrictMap<DATA>(pub(crate) DATA);

impl<'de, DATA> Deserialize<'de> for StrictMap<DATA>
where
    DATA: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        DATA::deserialize(StructFromMap(deserializer)).map(Self)
    }
}

/// Reads the value of an optional key that is in the data. A null is not a
/// `VALUE`, so it is refused.
///
/// serde does not call this function for a key that is absent. The field
/// needs `#[serde(default)]` too, which makes it `None`.
pub(crate) fn not_null<'de, D, VALUE>(deserializer: D) -> Result<Option<VALUE>, D::Error>
where
    D: Deserializer<'de>,
    VALUE: Deserialize<'de>,
{
    VALUE::deserialize(deserializer).map(Some)
}

/// A deserializer that gives a struct a map, and nothing else.
///
/// It passes the names of the fields on. A frame puts those names in the
/// path of an error.
struct StructFromMap<D>(D);

impl<'de, D> Deserializer<'de> for StructFromMap<D>
where
    D: Deserializer<'de>,
{
    type Error = D::Error;

    fn deserialize_struct<V>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error>
    where
        V: Visitor<'de>,
    {
        self.0.deserialize_struct(name, fields, MapVisitor(visitor))
    }

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, D::Error>
    where
        V: Visitor<'de>,
    {
        self.0.deserialize_any(MapVisitor(visitor))
    }

    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map enum identifier ignored_any
    }
}

/// The visitor of a struct, with its `visit_map` alone. serde refuses each
/// other value with the message of the visitor.
struct MapVisitor<V>(V);

impl<'de, V> Visitor<'de> for MapVisitor<V>
where
    V: Visitor<'de>,
{
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.expecting(formatter)
    }

    fn visit_map<A>(self, map: A) -> Result<V::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        self.0.visit_map(map)
    }
}

#[cfg(test)]
mod tests {
    use recipher_frame::{frame, OwnedFrame};
    use serde_json::json;

    use super::*;

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields, expecting = "a map with the key `name`")]
    struct PersonData {
        name: String,
        #[serde(default, deserialize_with = "not_null")]
        age: Option<u32>,
    }

    fn person(age: Option<u32>) -> PersonData {
        PersonData {
            name: "Ada".to_owned(),
            age,
        }
    }

    /// The person that `data` says, or the message of the refusal.
    fn from_json(data: &serde_json::Value) -> Result<PersonData, String> {
        serde_json::from_value(data.clone())
            .map(|StrictMap(person)| person)
            .map_err(|refused| refused.to_string())
    }

    /// [`from_json`], for a frame.
    fn from_frame(data: &OwnedFrame) -> Result<PersonData, String> {
        recipher_frame::serde::from_frame(data.frame())
            .map(|StrictMap(person)| person)
            .map_err(|refused| refused.to_string())
    }

    mod given_a_map {
        use super::*;

        #[test]
        fn reads_each_key_that_is_present() {
            let data = json!({ "name": "Ada", "age": 36 });
            let frame = frame!({ "name": "Ada", "age": 36u32 });

            assert_eq!(
                (from_json(&data), from_frame(&frame)),
                (Ok(person(Some(36))), Ok(person(Some(36)))),
                "both keys should be read, from JSON and from a frame"
            );
        }

        #[test]
        fn reads_an_optional_key_that_is_absent_as_none() {
            let data = json!({ "name": "Ada" });
            let frame = frame!({ "name": "Ada" });

            assert_eq!(
                (from_json(&data), from_frame(&frame)),
                (Ok(person(None)), Ok(person(None))),
                "an absent key should be `None`"
            );
        }

        #[test]
        fn refuses_a_null_under_an_optional_key() {
            let data = json!({ "name": "Ada", "age": null });
            let frame = frame!({ "name": "Ada", "age": null });

            for refused in [from_json(&data), from_frame(&frame)] {
                assert!(
                    refused
                        .as_ref()
                        .is_err_and(|message| message.contains("expected u32")),
                    "a null should be refused as not a value, got: {refused:?}"
                );
            }
        }

        #[test]
        fn names_the_field_in_the_error_of_a_frame() {
            let refused = from_frame(&frame!({ "name": "Ada", "age": "old" }));

            assert!(
                refused
                    .as_ref()
                    .is_err_and(|message| message.contains("age")),
                "the error of a frame should have the name of the field, got: {refused:?}"
            );
        }
    }

    mod given_a_type_that_reads_any_data {
        use super::*;

        /// Whether the format is human readable. Read from data of any
        /// shape that it is given.
        #[derive(Debug, PartialEq)]
        struct Format {
            human_readable: bool,
        }

        impl<'de> Deserialize<'de> for Format {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let human_readable = deserializer.is_human_readable();
                deserializer
                    .deserialize_any(serde::de::IgnoredAny)
                    .map(|_| Self { human_readable })
            }
        }

        #[test]
        fn tells_it_which_format_the_data_has() {
            let json = serde_json::from_str::<StrictMap<Format>>("{}").map(|StrictMap(it)| it);
            let frame = frame!({});
            let frame = recipher_frame::serde::from_frame::<StrictMap<Format>>(frame.frame())
                .map(|StrictMap(it)| it);

            assert_eq!(
                json.ok(),
                Some(Format {
                    human_readable: true
                }),
                "JSON is human readable"
            );
            assert_eq!(
                frame.ok(),
                Some(Format {
                    human_readable: false
                }),
                "a frame is not human readable"
            );
        }

        #[test]
        fn refuses_a_list() {
            let json = serde_json::from_str::<StrictMap<Format>>("[]");
            let frame = frame!([]);
            let frame = recipher_frame::serde::from_frame::<StrictMap<Format>>(frame.frame());

            assert!(json.is_err(), "a list should be refused from JSON");
            assert!(frame.is_err(), "a list should be refused from a frame");
        }
    }

    mod given_a_struct_with_no_rules {
        use super::*;

        /// The struct in the example of the module.
        #[derive(Debug, PartialEq, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Plain {
            name: String,
            age: Option<u32>,
        }

        fn plain(age: Option<u32>) -> Plain {
            Plain {
                name: "Ada".to_owned(),
                age,
            }
        }

        /// The struct that the frame `data` says, or the message of the
        /// refusal.
        fn plain_from_frame(data: &OwnedFrame) -> Result<Plain, String> {
            recipher_frame::serde::from_frame(data.frame()).map_err(|refused| refused.to_string())
        }

        #[test]
        fn json_reads_a_list_by_position() {
            let read = serde_json::from_str::<Plain>(r#"["Ada", 36]"#);

            assert_eq!(
                read.ok(),
                Some(plain(Some(36))),
                "the derived code should read a JSON list by position"
            );
        }

        #[test]
        fn a_frame_refuses_a_list() {
            let refused = plain_from_frame(&frame!(["Ada", 36u32]));

            assert!(
                refused
                    .as_ref()
                    .is_err_and(|message| message.contains("expected struct Plain")),
                "a frame should refuse a list with no wrapper, got: {refused:?}"
            );
        }

        #[test]
        fn json_and_a_frame_read_a_null_as_none() {
            let data = json!({ "name": "Ada", "age": null });
            let frame = frame!({ "name": "Ada", "age": null });

            assert_eq!(
                (
                    serde_json::from_value(data.clone()).ok(),
                    plain_from_frame(&frame)
                ),
                (Some(plain(None)), Ok(plain(None))),
                "the derived code should read a null as `None`"
            );
        }
    }

    mod given_data_that_is_not_a_map {
        use super::*;

        #[test]
        fn refuses_it_with_the_expected_form() {
            for (data, frame) in [
                (json!(["Ada", 36]), frame!(["Ada", 36u32])),
                (json!([]), frame!([])),
                (json!(null), frame!(null)),
                (json!("Ada"), frame!("Ada")),
            ] {
                for refused in [from_json(&data), from_frame(&frame)] {
                    assert!(
                        refused.as_ref().is_err_and(
                            |message| message.contains("expected a map with the key `name`")
                        ),
                        "{data} should be refused with the expected form, got: {refused:?}"
                    );
                }
            }
        }
    }
}
