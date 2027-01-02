//! A value with a name: the form of each kind of partition and bind.
//!
//! | Where | The form | Example |
//! |---|---|---|
//! | In a context | The pair of the name and the value | `(tenant_id, 42)` |
//! | As data | A map with the one key, the name | `{ "tenant_id": 42 }` |
//!
//! Each kind gives its own name to the functions here. So the name of a
//! kind is written once, in the file of that kind.

use crate::ContextPiece;

/// `value` as it is in a context, under `name`: the pair of the two.
pub(crate) fn pair<'a>(name: &'static str, value: ContextPiece<'a>) -> ContextPiece<'a> {
    ContextPiece::List(vec![ContextPiece::Text(name.into()), value])
}

/// The value that `piece` has under `name`, or `None` when `piece` is not
/// the pair that [`pair`] makes for that name.
pub(crate) fn value_of<'p, 'a>(
    name: &str,
    piece: &'p ContextPiece<'a>,
) -> Option<&'p ContextPiece<'a>> {
    match piece {
        ContextPiece::List(pair) => match pair.as_slice() {
            [ContextPiece::Text(found), value] if found == name => Some(value),
            _ => None,
        },
        _ => None,
    }
}

/// Write `value` as data, under `name`: a map with the one key.
#[cfg(all(feature = "dynamic", feature = "test-support"))]
pub(crate) fn serialize<S, T>(
    name: &'static str,
    value: &T,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
    T: serde::Serialize,
{
    use serde::ser::SerializeMap as _;

    let mut map = serializer.serialize_map(Some(1))?;
    map.serialize_entry(name, value)?;
    map.end()
}

/// Read the value that the data has under `name`.
///
/// # Errors
///
/// The data is refused when it is not a map with the one key `name`. A
/// map with another key is refused. So is a map with the key twice, and
/// a map with no key.
#[cfg(feature = "dynamic")]
pub(crate) fn deserialize<'de, D, T>(name: &'static str, deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    deserializer.deserialize_map(OneEntry {
        name,
        value: std::marker::PhantomData,
    })
}

/// Reads a map with the one key `name`, and gives the value under it.
#[cfg(feature = "dynamic")]
struct OneEntry<T> {
    name: &'static str,
    value: std::marker::PhantomData<fn() -> T>,
}

#[cfg(feature = "dynamic")]
impl<'de, T> serde::de::Visitor<'de> for OneEntry<T>
where
    T: serde::Deserialize<'de>,
{
    type Value = T;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a map with the one key `{}`", self.name)
    }

    fn visit_map<A>(self, mut map: A) -> Result<T, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        use serde::de::Error as _;

        let mut value = None;
        while let Some(key) = map.next_key::<String>()? {
            if key != self.name {
                return Err(A::Error::custom(format_args!(
                    "unknown key `{key}`, expected `{}`",
                    self.name
                )));
            }
            if value.is_some() {
                return Err(A::Error::duplicate_field(self.name));
            }
            value = Some(map.next_value()?);
        }
        value.ok_or_else(|| A::Error::missing_field(self.name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod given_a_value_and_a_name {
        use super::*;

        #[test]
        fn is_the_pair_of_the_name_and_the_value_in_a_context() {
            assert_eq!(
                pair("tenant_id", ContextPiece::U64(42)),
                ContextPiece::List(vec![
                    ContextPiece::Text("tenant_id".into()),
                    ContextPiece::U64(42)
                ]),
                "the pair should be the name, then the value"
            );
        }
    }

    mod given_a_piece_of_a_context {
        use super::*;

        #[test]
        fn reads_the_value_that_pair_wrote() {
            let piece = pair("tenant_id", ContextPiece::U64(42));

            assert_eq!(
                value_of("tenant_id", &piece),
                Some(&ContextPiece::U64(42)),
                "the value should be read back from its pair"
            );
        }

        #[test]
        fn is_none_for_a_pair_with_another_name() {
            let piece = pair("unique_id", ContextPiece::U64(42));

            assert_eq!(
                value_of("tenant_id", &piece),
                None,
                "a pair with another name should not be read"
            );
        }

        #[test]
        fn is_none_for_text() {
            let piece = ContextPiece::Text("tenant_id".into());

            assert_eq!(
                value_of("tenant_id", &piece),
                None,
                "the name alone should not be read"
            );
        }

        #[test]
        fn is_none_for_a_list_that_is_not_a_pair() {
            let piece = ContextPiece::List(vec![
                ContextPiece::Text("tenant_id".into()),
                ContextPiece::U64(1),
                ContextPiece::U64(2),
            ]);

            assert_eq!(
                value_of("tenant_id", &piece),
                None,
                "a list of three should not be read"
            );
        }
    }

    #[cfg(feature = "dynamic")]
    mod given_a_value_as_data {
        use serde_json::json;

        use super::*;

        /// A value that is written and read under the name `tenant_id`.
        #[derive(Debug, PartialEq)]
        struct Tenant(u64);

        impl serde::Serialize for Tenant {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serialize("tenant_id", &self.0, serializer)
            }
        }

        impl<'de> serde::Deserialize<'de> for Tenant {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserialize("tenant_id", deserializer).map(Self)
            }
        }

        fn read(data: serde_json::Value) -> Result<Tenant, String> {
            serde_json::from_value(data).map_err(|refused| refused.to_string())
        }

        #[test]
        fn is_written_as_a_map_with_the_one_key() {
            assert_eq!(
                serde_json::to_value(Tenant(42)).ok(),
                Some(json!({ "tenant_id": 42 })),
                "the value should be under its name"
            );
        }

        #[test]
        fn is_read_from_a_map_with_the_one_key() {
            assert_eq!(
                read(json!({ "tenant_id": 42 })).ok(),
                Some(Tenant(42)),
                "the value under the name should be read"
            );
        }

        #[test]
        fn refuses_another_key() {
            let refused = read(json!({ "unique_id": 42 }));

            assert!(
                refused.is_err(),
                "another key should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_second_key() {
            let refused = read(json!({ "tenant_id": 42, "region_id": 7 }));

            assert!(
                refused.is_err(),
                "a second key should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_map_with_no_key() {
            let refused = read(json!({}));

            assert!(
                refused.is_err(),
                "a map with no key should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_the_key_twice() {
            let refused: Result<Tenant, _> =
                serde_json::from_str(r#"{ "tenant_id": 42, "tenant_id": 43 }"#);

            assert!(
                refused.is_err(),
                "the key twice should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_value_that_is_not_a_map() {
            let refused = read(json!(42));

            assert!(
                refused.is_err(),
                "a value with no name should be refused, got: {refused:?}"
            );
        }
    }
}
