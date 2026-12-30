//! The tests of one index and of the list of indexes.

use serde_json::json;

use super::*;
use crate::encrypt::{downcase, Unstated};

fn read(data: serde_json::Value) -> Result<DynamicIndex, String> {
    serde_json::from_value(data).map_err(|refused| refused.to_string())
}

/// The list of `data`, for a ciphertext of `stated`.
fn list(stated: StatedPlaintext, data: serde_json::Value) -> Result<DynamicIndexes, IndexError> {
    let indexes = serde_json::from_value(data).expect("each index is read alone");
    DynamicIndexes::new(stated, indexes)
}

fn unstated() -> StatedPlaintext {
    StatedPlaintext::of::<Unstated>()
}

mod given_the_data_of_an_index {
    use super::*;

    /// One index of each form, with its data.
    fn each_form() -> Vec<(serde_json::Value, DynamicIndex)> {
        vec![
            (json!("equality"), DynamicIndex::Equality),
            (
                json!("matching"),
                DynamicIndex::Matching(matching().into_fixed()),
            ),
            (
                json!({ "matching": { "filters": ["downcase"] } }),
                DynamicIndex::Matching(matching().with_filter(downcase()).into_fixed()),
            ),
            (
                json!({ "ore": "uint32" }),
                DynamicIndex::Ore(ValueKind::UInt32),
            ),
            (
                json!({ "ope": "string" }),
                DynamicIndex::Ope(ValueKind::String),
            ),
            (
                json!({ "ore_block": "date" }),
                DynamicIndex::OreBlock(ValueKind::Date),
            ),
        ]
    }

    #[test]
    fn is_read_and_written_in_one_form() {
        for (data, index) in each_form() {
            assert_eq!(
                read(data.clone()),
                Ok(index.clone()),
                "{data} should be read"
            );
            assert_eq!(
                serde_json::to_value(index).ok(),
                Some(data),
                "the index should be written as it was read"
            );
        }
    }

    #[test]
    fn is_read_back_from_a_frame() {
        use vitaminc_protected::Controlled as _;

        for (_, index) in each_form() {
            let frame = recipher_frame::serde::to_vec(&index).expect("the index has a frame");

            assert_eq!(
                recipher_frame::serde::from_slice::<DynamicIndex>(frame.risky_ref()).ok(),
                Some(index),
                "the frame should read back as the same index"
            );
        }
    }

    #[test]
    fn is_the_name_alone_for_options_that_are_the_defaults() {
        let index = read(json!({ "matching": {} })).expect("the data is read");

        assert_eq!(
            serde_json::to_value(index).ok(),
            Some(json!("matching")),
            "a match index with no option should be written as its name"
        );
    }
}

mod given_data_that_is_not_an_index {
    use super::*;

    #[test]
    fn says_what_is_wrong() {
        let refusals = [
            (json!("eq"), "`eq` is not the name of an index"),
            (json!({ "eq": {} }), "`eq` is not the name of an index"),
            (
                json!("ore"),
                "the index `ore` names the kind that it orders, such as `{\"ore\": \"uint32\"}`",
            ),
            (
                json!({ "equality": {} }),
                "the index `equality` takes no option, so it is its name alone",
            ),
            (
                json!({}),
                "an index is a map with one key, the name of the index",
            ),
            (
                json!({ "ore": "uint32", "ore_block": "uint32" }),
                "an index is a map with one key, the name of the index",
            ),
            (json!({ "ore": "u32" }), "`u32` is not the name of a kind"),
            (
                json!({ "ore": "bool" }),
                "an order index is not declared over `bool`",
            ),
            (
                json!({ "ope": "bytes" }),
                "an order index is not declared over `bytes`",
            ),
            (
                json!({ "matching": null }),
                "invalid type: null, expected a map with the optional keys `tokenizer`, `filters`, `bloom_filter`, and `expected_tokens`",
            ),
            (
                json!({ "matching": [] }),
                "invalid type: sequence, expected a map with the optional keys `tokenizer`, `filters`, `bloom_filter`, and `expected_tokens`",
            ),
            (
                json!({ "ore": null }),
                "invalid type: null, expected a string",
            ),
            (
                json!(["ore", "uint32"]),
                "invalid type: sequence, expected the name of an index, or a map with the name of an index as its key",
            ),
            (
                json!(null),
                "invalid type: null, expected the name of an index, or a map with the name of an index as its key",
            ),
        ];

        for (data, message) in refusals {
            assert_eq!(
                read(data.clone()),
                Err(message.to_owned()),
                "{data} should be refused with its reason"
            );
        }
    }
}

mod given_two_indexes_that_answer_one_operator {
    use super::*;

    #[test]
    fn refuses_the_second() {
        let refusals = [
            (
                json!(["equality", "equality"]),
                "equality",
                "equality",
                "eq",
            ),
            (
                json!([{ "ore": "uint32" }, { "ope": "uint32" }]),
                "ore",
                "ope",
                "eq",
            ),
            (
                json!([{ "ore": "string" }, { "ore_block": "string" }]),
                "ore",
                "ore_block",
                "lt",
            ),
            (
                json!(["equality", { "ore": "uint32" }]),
                "equality",
                "ore",
                "eq",
            ),
            (
                json!([{ "ope": "date" }, "equality"]),
                "ope",
                "equality",
                "eq",
            ),
            (
                json!(["matching", { "matching": { "filters": ["downcase"] } }]),
                "matching",
                "matching",
                "matches",
            ),
        ];

        for (data, first, second, operator) in refusals {
            assert_eq!(
                list(unstated(), data.clone()),
                Err(IndexError::TwoForOneOperator {
                    first,
                    second,
                    operator
                }),
                "{data} should be refused"
            );
        }
    }

    #[test]
    fn refuses_it_after_an_index_that_answers_another() {
        let refused = list(
            unstated(),
            json!(["equality", { "ore": "string" }, "matching", "equality"]),
        );

        assert!(
            matches!(refused, Err(IndexError::TwoForOneOperator { .. })),
            "each earlier index should be checked, got: {refused:?}"
        );
    }
}

mod given_indexes_that_answer_different_operators {
    use super::*;

    #[test]
    fn takes_equality_beside_an_order_index_of_text() {
        for data in [
            json!(["equality", { "ore": "string" }, "matching"]),
            json!([{ "ore_block": "string" }, "matching", "equality"]),
        ] {
            let taken = list(unstated(), data.clone());

            assert_eq!(
                taken.map(|list| serde_json::to_value(list).ok()),
                Ok(Some(data)),
                "the list should be taken, in its order"
            );
        }
    }
}

mod given_a_stated_plaintext {
    use super::*;

    #[test]
    fn refuses_an_index_that_does_not_take_it() {
        let refusals = [
            (
                StatedPlaintext::of::<String>(),
                json!([{ "ore": "uint32" }]),
                "ore",
                "string",
            ),
            (
                StatedPlaintext::of::<Option<u32>>(),
                json!(["matching"]),
                "matching",
                "uint32",
            ),
            (
                StatedPlaintext::of::<u64>(),
                json!([{ "ope": "uint32" }]),
                "ope",
                "uint64",
            ),
        ];

        for (stated, data, index, plaintext) in refusals {
            assert_eq!(
                list(stated, data.clone()),
                Err(IndexError::Plaintext { index, plaintext }),
                "{data} should be refused for the plaintext"
            );
        }
    }

    #[test]
    fn takes_the_equality_index_for_every_plaintext() {
        for stated in [
            StatedPlaintext::of::<bool>(),
            StatedPlaintext::of::<Option<Vec<u8>>>(),
        ] {
            assert!(
                list(stated, json!(["equality"])).is_ok(),
                "the equality index should take {stated:?}, as a static declaration does"
            );
        }
    }
}

mod given_no_stated_plaintext {
    use super::*;

    #[test]
    fn takes_the_plaintext_of_the_first_index_that_states_one() {
        assert_eq!(
            list(unstated(), json!([{ "ore": "uint32" }, "matching"])),
            Err(IndexError::Plaintext {
                index: "matching",
                plaintext: "uint32"
            }),
            "`ore::<u32>()` states a `u32`, which the match index does not take"
        );
    }
}
