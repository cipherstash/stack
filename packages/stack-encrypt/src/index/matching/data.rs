//! A [`MatchIndex`] as data: [`MatchingData`]. An index of any state is
//! written. An index is read in the one state in which every option is
//! set, [`FixedMatchIndex`]: the data names its options when the code
//! runs.

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{matching, FixedMatchIndex, MatchIndex, Options, TokenFilter};
use crate::dynamic::TokenizerWire;

/// The options as they are written. A key is missing, or it has a value: a
/// null is refused.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct MatchingData {
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    tokenizer: Option<TokenizerWire>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    filters: Vec<String>,
    #[serde(
        deserialize_with = "present_map",
        skip_serializing_if = "Option::is_none"
    )]
    bloom_filter: Option<BloomFilterData>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    expected_tokens: Option<u32>,
}

/// The two arguments of `with_bloom_filter`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BloomFilterData {
    k: usize,
    m: u32,
}

/// Reads the value of a key that is in the data. A null is not a `VALUE`, so
/// it is refused.
pub(crate) fn present<'de, D, VALUE>(deserializer: D) -> Result<Option<VALUE>, D::Error>
where
    D: Deserializer<'de>,
    VALUE: Deserialize<'de>,
{
    VALUE::deserialize(deserializer).map(Some)
}

/// [`present`], for a value that is a map.
fn present_map<'de, D, DATA>(deserializer: D) -> Result<Option<DATA>, D::Error>
where
    D: Deserializer<'de>,
    DATA: Deserialize<'de>,
{
    read_map(deserializer).map(Some)
}

/// Reads `DATA` from a map alone. The `Deserialize` that serde derives for a
/// struct takes a list of the values too.
pub(crate) fn read_map<'de, D, DATA>(deserializer: D) -> Result<DATA, D::Error>
where
    D: Deserializer<'de>,
    DATA: Deserialize<'de>,
{
    struct MapOnly<DATA>(PhantomData<DATA>);

    impl<'de, DATA> Visitor<'de> for MapOnly<DATA>
    where
        DATA: Deserialize<'de>,
    {
        type Value = DATA;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a map")
        }

        fn visit_map<A>(self, map: A) -> Result<DATA, A::Error>
        where
            A: MapAccess<'de>,
        {
            DATA::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(MapOnly(PhantomData))
}

/// Reads the options from a map, and sets the option of each key.
impl<'de> Deserialize<'de> for FixedMatchIndex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let options = read_map::<D, MatchingData>(deserializer)?
            .try_into()
            .map_err(D::Error::custom)?;
        Ok(MatchIndex {
            options,
            state: PhantomData,
        })
    }
}

/// Writes each option that is not the default of [`matching()`].
impl<TOKENIZER, FILTER, BLOOM, EXPECTED> Serialize
    for MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        MatchingData::from(self.options.clone()).serialize(serializer)
    }
}

/// Why the options of a match index are refused when the data is read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum MatchingError {
    /// The name is not the name of a token filter.
    #[error("`{0}` is not the name of a token filter")]
    NotAFilter(String),
    /// The length of an n-gram is too wide for this build.
    #[error("the length of an n-gram is too large")]
    NgramLength,
}

/// Each key sets the option that its method sets. A missing key is the
/// default of [`matching()`].
impl TryFrom<MatchingData> for Options {
    type Error = MatchingError;

    fn try_from(data: MatchingData) -> Result<Self, MatchingError> {
        let default = matching().options;
        let tokenizer = match data.tokenizer {
            Some(tokenizer) => tokenizer.tokenizer().ok_or(MatchingError::NgramLength)?,
            None => default.tokenizer,
        };
        let (k, m) = match data.bloom_filter {
            Some(BloomFilterData { k, m }) => (k, m),
            None => (default.k, default.m),
        };
        let options = Self {
            tokenizer,
            k,
            m,
            expected_tokens: data.expected_tokens,
            ..default
        };
        data.filters.into_iter().try_fold(options, |options, name| {
            TokenFilter::named(&name)
                .map(|filter| options.with_filter(filter))
                .ok_or(MatchingError::NotAFilter(name))
        })
    }
}

/// Each option that is not the default of [`matching()`].
impl From<Options> for MatchingData {
    fn from(options: Options) -> Self {
        let default = matching().options;
        Self {
            tokenizer: (options.tokenizer != default.tokenizer).then(|| options.tokenizer.into()),
            filters: options
                .filters
                .iter()
                .map(|filter| filter.name().to_owned())
                .collect(),
            bloom_filter: ((options.k, options.m) != (default.k, default.m)).then_some(
                BloomFilterData {
                    k: options.k,
                    m: options.m,
                },
            ),
            expected_tokens: options.expected_tokens,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use vitaminc_protected::Controlled as _;

    use super::*;
    use crate::index::matching::{downcase, short_words, Tokenizer};

    fn read(data: serde_json::Value) -> Result<FixedMatchIndex, String> {
        serde_json::from_value(data).map_err(|refused| refused.to_string())
    }

    mod given_options {
        use super::*;

        #[test]
        fn are_the_index_with_each_method_called() {
            let data = json!({
                "tokenizer": { "ngram": 4 },
                "filters": ["downcase", "short_words"],
                "bloom_filter": { "k": 6, "m": 2048 },
                "expected_tokens": 20,
            });
            let index = matching()
                .with_tokenizer(Tokenizer::Ngram { length: 4 })
                .with_filter(downcase())
                .with_filter(short_words())
                .with_bloom_filter(6, 2048)
                .with_expected_tokens(20);

            assert_eq!(
                read(data.clone()),
                Ok(index.clone().into_fixed()),
                "each key should call its method"
            );
            assert_eq!(
                serde_json::to_value(index).ok(),
                Some(data),
                "each option should be written under the name of its method"
            );
        }

        #[test]
        fn read_the_standard_tokenizer_by_its_name() {
            assert_eq!(
                read(json!({ "tokenizer": "standard" })),
                Ok(matching().with_tokenizer(Tokenizer::Standard).into_fixed()),
                "`standard` should be the standard tokenizer"
            );
        }

        #[test]
        fn have_no_token_filter_when_the_data_has_none() {
            let index = read(json!({})).expect("the data is read");

            assert!(
                index == matching() && index.options.filters.is_empty(),
                "no key should be `matching()`, got: {index:?}"
            );
        }

        #[test]
        fn differ_when_one_option_differs() {
            for data in [
                json!({ "tokenizer": { "ngram": 4 } }),
                json!({ "filters": ["downcase"] }),
                json!({ "bloom_filter": { "k": 4, "m": 256 } }),
                json!({ "bloom_filter": { "k": 3, "m": 512 } }),
                json!({ "expected_tokens": 20 }),
            ] {
                let index = read(data.clone()).expect("the data is read");

                assert_ne!(
                    index,
                    matching(),
                    "one option should make another index: {data}"
                );
                assert_eq!(
                    serde_json::to_value(index).ok(),
                    Some(data),
                    "only the option that is not a default should be written"
                );
            }
        }
    }

    mod given_data_that_is_not_the_options {
        use super::*;

        #[test]
        fn refuses_a_filter_that_it_does_not_know() {
            assert_eq!(
                read(json!({ "filters": ["upcase"] })),
                Err("`upcase` is not the name of a token filter".to_owned()),
                "the message should name the filter"
            );
        }

        #[test]
        fn refuses_a_null_for_each_key() {
            for (data, message) in [
                (json!({ "tokenizer": null }), "invalid type: null"),
                (json!({ "filters": null }), "invalid type: null"),
                (
                    json!({ "bloom_filter": null }),
                    "invalid type: null, expected a map",
                ),
                (
                    json!({ "bloom_filter": { "k": null, "m": 256 } }),
                    "invalid type: null",
                ),
                (
                    json!({ "bloom_filter": { "k": 3, "m": null } }),
                    "invalid type: null",
                ),
                (
                    json!({ "expected_tokens": null }),
                    "invalid type: null, expected u32",
                ),
            ] {
                let refused = read(data.clone());

                assert!(
                    matches!(&refused, Err(refused) if refused.contains(message)),
                    "{data} should be refused with `{message}`, got: {refused:?}"
                );
            }
        }

        #[test]
        fn refuses_options_that_are_not_a_map() {
            for (data, message) in [
                (json!([]), "invalid type: sequence, expected a map"),
                (
                    json!(["standard", ["downcase"]]),
                    "invalid type: sequence, expected a map",
                ),
                (json!(null), "invalid type: null, expected a map"),
                (
                    json!({ "bloom_filter": [3, 256] }),
                    "invalid type: sequence, expected a map",
                ),
            ] {
                assert_eq!(
                    read(data.clone()),
                    Err(message.to_owned()),
                    "only a map should be read, not {data}"
                );
            }
        }

        #[test]
        fn refuses_a_null_and_a_list_in_a_frame() {
            for data in [
                json!([]),
                json!({ "bloom_filter": [3, 256] }),
                json!({ "bloom_filter": null }),
                json!({ "tokenizer": null }),
                json!({ "expected_tokens": null }),
            ] {
                let frame = recipher_frame::serde::to_vec(&data).expect("the data has a frame");
                let read = recipher_frame::serde::from_slice::<FixedMatchIndex>(frame.risky_ref());

                assert!(read.is_err(), "{data} should be refused, got: {read:?}");
            }
        }

        #[test]
        fn refuses_a_key_that_it_does_not_know() {
            for data in [
                json!({ "downcase": true }),
                json!({ "bloom_filter": { "k": 3 } }),
                json!({ "bloom_filter": { "k": 3, "m": 256, "n": 1 } }),
            ] {
                let refused = read(data.clone());

                assert!(
                    refused.is_err(),
                    "{data} should be refused, got: {refused:?}"
                );
            }
        }
    }
}
