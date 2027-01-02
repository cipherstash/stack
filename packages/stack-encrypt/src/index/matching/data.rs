//! A [`MatchIndex`] as data: [`MatchingData`]. With the `test-support` feature,
//! an index of any state is written. An index is read in the one state in
//! which every option is set, [`FixedMatchIndex`]: the data names its options
//! when the code runs.

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{Error as _, MapAccess, Unexpected, Visitor};
use serde::{Deserialize, Deserializer};
#[cfg(feature = "test-support")]
use serde::{Serialize, Serializer};

use super::{matching, FixedMatchIndex, MatchIndex, Options, TokenFilter};
use crate::dynamic::serde::{not_null, StrictMap};
use crate::dynamic::TokenizerWire;

/// The options as serde has them. A key is missing, or it has a value: a
/// null is refused.
#[derive(Default, Deserialize)]
#[cfg_attr(feature = "test-support", derive(Serialize))]
#[serde(
    deny_unknown_fields,
    default,
    expecting = "a map with the optional keys `tokenizer`, `filters`, `bloom_filter`, and `expected_tokens`"
)]
struct MatchingData {
    #[serde(
        deserialize_with = "text_or_ngram",
        skip_serializing_if = "Option::is_none"
    )]
    tokenizer: Option<TokenizerWire>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    filters: Vec<String>,
    #[serde(deserialize_with = "not_null", skip_serializing_if = "Option::is_none")]
    bloom_filter: Option<StrictMap<BloomFilterData>>,
    #[serde(deserialize_with = "not_null", skip_serializing_if = "Option::is_none")]
    expected_tokens: Option<u32>,
}

/// Reads the tokenizer when its key is in the data: the text `standard`, or
/// a map with the key `ngram`.
///
/// The `Deserialize` of [`TokenizerWire`] also takes `{ "standard": null }`.
/// A record plan has that form. A dynamic declaration does not.
fn text_or_ngram<'de, D>(deserializer: D) -> Result<Option<TokenizerWire>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(TextOrNgram).map(Some)
}

/// The visitor of [`text_or_ngram`].
struct TextOrNgram;

impl<'de> Visitor<'de> for TextOrNgram {
    type Value = TokenizerWire;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("`\"standard\"`, or a map with the one key `ngram`")
    }

    fn visit_str<E>(self, name: &str) -> Result<TokenizerWire, E>
    where
        E: serde::de::Error,
    {
        match name {
            "standard" => Ok(TokenizerWire::Standard),
            _ => Err(E::invalid_value(Unexpected::Str(name), &self)),
        }
    }

    fn visit_map<A>(self, map: A) -> Result<TokenizerWire, A::Error>
    where
        A: MapAccess<'de>,
    {
        NgramData::deserialize(MapAccessDeserializer::new(map))
            .map(|NgramData { ngram }| TokenizerWire::Ngram(ngram))
    }
}

/// The length of the n-grams of a tokenizer.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NgramData {
    ngram: u64,
}

/// The two arguments of `with_bloom_filter`.
#[derive(Deserialize)]
#[cfg_attr(feature = "test-support", derive(Serialize))]
#[serde(deny_unknown_fields, expecting = "a map with the keys `k` and `m`")]
struct BloomFilterData {
    k: usize,
    m: u32,
}

/// Reads the options from a map, and sets the option of each key.
impl<'de> Deserialize<'de> for FixedMatchIndex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let StrictMap(data) = StrictMap::<MatchingData>::deserialize(deserializer)?;
        let options = data.try_into().map_err(D::Error::custom)?;
        Ok(MatchIndex {
            options,
            state: PhantomData,
        })
    }
}

/// Writes each option that is not the default of [`matching()`].
#[cfg(feature = "test-support")]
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
            Some(StrictMap(BloomFilterData { k, m })) => (k, m),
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
#[cfg(feature = "test-support")]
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
            bloom_filter: ((options.k, options.m) != (default.k, default.m)).then_some(StrictMap(
                BloomFilterData {
                    k: options.k,
                    m: options.m,
                },
            )),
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

    /// [`read`], for the frame of `data`.
    fn read_frame(data: &serde_json::Value) -> Result<FixedMatchIndex, String> {
        let frame = recipher_frame::serde::to_vec(data).expect("the data has a frame");
        recipher_frame::serde::from_slice(frame.risky_ref()).map_err(|refused| refused.to_string())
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
        fn read_each_tokenizer_from_a_frame() {
            for (tokenizer, expected) in [
                (json!("standard"), Tokenizer::Standard),
                (json!({ "ngram": 4u64 }), Tokenizer::Ngram { length: 4 }),
            ] {
                let data = json!({ "tokenizer": tokenizer });

                assert_eq!(
                    read_frame(&data),
                    Ok(matching().with_tokenizer(expected).into_fixed()),
                    "a frame should give the tokenizer that JSON gives: {data}"
                );
            }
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
                    "invalid type: null, expected a map with the keys `k` and `m`",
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
        fn refuses_a_tokenizer_that_is_not_the_text_or_the_map_of_an_ngram() {
            for (tokenizer, in_json, in_a_frame) in [
                (
                    json!({ "standard": null }),
                    "unknown field `standard`, expected `ngram`",
                    "tokenizer: an unknown key, expected one of ngram",
                ),
                (
                    json!({}),
                    "missing field `ngram`",
                    "tokenizer: missing field `ngram`",
                ),
                (
                    json!({ "ngram": null }),
                    "invalid type: null, expected u64",
                    "tokenizer{0}: expected u64, found null",
                ),
                (
                    json!({ "ngram": 4, "standard": null }),
                    "unknown field `standard`, expected `ngram`",
                    "tokenizer: an unknown key, expected one of ngram",
                ),
                (
                    json!("ngram"),
                    "expected `\"standard\"`, or a map with the one key `ngram`",
                    "tokenizer: a string that is not `\"standard\"`, or a map with the one key `ngram`",
                ),
                (
                    json!(["standard"]),
                    "expected `\"standard\"`, or a map with the one key `ngram`",
                    "tokenizer: expected `\"standard\"`, or a map with the one key `ngram`, found an array",
                ),
            ] {
                let data = json!({ "tokenizer": tokenizer });
                let from_json = read(data.clone());

                assert!(
                    matches!(&from_json, Err(refused) if refused.contains(in_json)),
                    "{data} should be refused with `{in_json}`, got: {from_json:?}"
                );
                assert_eq!(
                    read_frame(&data),
                    Err(in_a_frame.to_owned()),
                    "{data} should be refused from a frame"
                );
            }
        }

        #[test]
        fn refuses_options_that_are_not_a_map() {
            for (data, message) in [
                (json!([]), "invalid type: sequence, expected a map with the optional keys `tokenizer`, `filters`, `bloom_filter`, and `expected_tokens`"),
                (
                    json!(["standard", ["downcase"]]),
                    "invalid type: sequence, expected a map with the optional keys `tokenizer`, `filters`, `bloom_filter`, and `expected_tokens`",
                ),
                (json!(null), "invalid type: null, expected a map with the optional keys `tokenizer`, `filters`, `bloom_filter`, and `expected_tokens`"),
                (
                    json!({ "bloom_filter": [3, 256] }),
                    "invalid type: sequence, expected a map with the keys `k` and `m`",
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
            for (data, message) in [
                (json!([]), "expected a map with the optional keys `tokenizer`, `filters`, `bloom_filter`, and `expected_tokens`, found an array"),
                (
                    json!(["standard", ["downcase"]]),
                    "expected a map with the optional keys `tokenizer`, `filters`, `bloom_filter`, and `expected_tokens`, found an array",
                ),
                (json!(null), "expected a map with the optional keys `tokenizer`, `filters`, `bloom_filter`, and `expected_tokens`, found null"),
                (
                    json!({ "bloom_filter": [3, 256] }),
                    "bloom_filter: expected a map with the keys `k` and `m`, found an array",
                ),
                (
                    json!({ "bloom_filter": null }),
                    "bloom_filter: expected a map with the keys `k` and `m`, found null",
                ),
                (
                    json!({ "tokenizer": null }),
                    "tokenizer: expected `\"standard\"`, or a map with the one key `ngram`, found null",
                ),
                (
                    json!({ "filters": null }),
                    "filters: expected a sequence, found null",
                ),
                (
                    json!({ "expected_tokens": null }),
                    "expected_tokens: expected u32, found null",
                ),
            ] {
                assert_eq!(
                    read_frame(&data),
                    Err(message.to_owned()),
                    "{data} should be refused from a frame"
                );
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
