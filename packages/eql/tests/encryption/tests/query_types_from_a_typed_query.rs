//! The query of a field of a stored record, built into the EQL v4 query
//! type of its stored type: `keyset.encrypt_with(EncryptedUser::EMAIL
//! .query::<op::Eq>(), value)`.
//!
//! Each query type of one term derives `QueryTarget`, and each range
//! query type does. Its `#[stash(satisfies(..))]` names its own stored
//! type and each operator of that type. So the call infers the query type from the stored type
//! of the field, with no type on the `let`. A range query type is the
//! query struct of `op::Between`, with its bounds in `lo` and `hi`.
//!
//! Each family has a record with a field of each stored type whose query
//! type derives `QueryTarget`. The record of the integers is `integers`,
//! with the fields `eq` (an `IntegerEq`), `ord_ore`, `ord`, and `ord_ope`.
//! The query of `ord_ore` for `op::Lt` is an `IntegerOrdOreQuery` in the
//! column `integers`, `ord_ore`.
//!
//! Each query type equals, as JSON bytes, the query type that the older
//! target builds for the same keyset, value, and column. A range equals
//! the range of the two single-bound queries of the older target.
//!
//! The query of a `TextSearch` or `TextSearchOre` field is the query type
//! of its one term, such as `TextSearchOrderQuery` for `op::Lt`. It
//! converts into `TextSearchQuery` or `TextSearchOreQuery`. That
//! conversion equals the conversion of the older target's query.
//!
//! Some query types do not derive `QueryTarget`. The query types of two
//! terms are `TextOrdQuery`, `TextOrdOpeQuery`, and `TextOrdOreQuery`. The
//! query types of optional terms are `TextSearchQuery` and
//! `TextSearchOreQuery`. A program converts a query type of one text
//! search term into one of them.

mod common;

use eql_bindings::v4::plaintext::{Date, Decimal, Timestamp};
use eql_bindings::v4::text::{
    TextEq, TextEqQuery, TextMatch, TextMatchQuery, TextOrd, TextOrdOpe, TextOrdOre,
    TextOrdOreQuery, TextOrdQuery, TextRangeOpeQuery, TextRangeOreQuery, TextSearch, TextSearchOre,
};
use eql_bindings::Identifier;
use serde::de::DeserializeOwned;
use serde::Serialize;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{op, Decrypt, Encrypt, EncryptInto as _};
use zeroize::Zeroize;

/// The column `column` of the table `table`, as the older target takes it.
fn column(table: &str, column: &str) -> stack_encrypt::NonEmpty<Identifier> {
    Identifier::for_column(table, column).unwrap()
}

/// The JSON bytes of `value`: what a driver binds.
fn bytes<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

/// How two queries are compared. A block ORE term has a random nonce. So
/// two terms of one value differ in their bytes.
#[derive(Clone, Copy)]
enum Compare {
    /// The JSON bytes are equal.
    Bytes,
    /// The order terms under `keys` order equal under the stored type
    /// `name`, and every other key has equal JSON.
    OreTerms {
        name: &'static str,
        keys: &'static [&'static str],
    },
}

impl Compare {
    /// Assert that `got` is the query `expected`, as `self` compares them.
    fn assert_same<Q: Serialize>(self, got: &Q, expected: &Q, what: &str) {
        match self {
            Compare::Bytes => assert_eq!(bytes(got), bytes(expected), "{what}"),
            Compare::OreTerms { name, keys } => {
                let mut got = serde_json::to_value(got).unwrap();
                let mut expected = serde_json::to_value(expected).unwrap();
                for key in keys {
                    let (a, b) = (got[key].take(), expected[key].take());
                    assert_eq!(
                        common::ob_order(name, &a, &b),
                        std::cmp::Ordering::Equal,
                        "{what}: the `{key}` terms should order equal"
                    );
                }
                assert_eq!(got, expected, "{what}: the other keys should be equal");
            }
        }
    }
}

/// The query type `$query` of the older target for `$value` in the column
/// `$name` of `$table`.
macro_rules! older {
    ($keyset:expr, $query:ty, $value:expr, $table:expr, $name:expr) => {{
        let query: $query = $value
            .encrypt_into_with_context($keyset, column($table, $name))
            .await
            .unwrap();
        query
    }};
}

/// The query of each of `$operator` on `$field` of `$record` for `$value`
/// is a `$query`. `$compare` finds it equal to `$expected`.
macro_rules! each_operator {
    ($keyset:expr, $record:ident :: $field:ident, $value:expr, $query:ty, $expected:expr, $compare:expr, [$($operator:ty),+]) => {$(
        let query = $keyset
            .encrypt_with($record::$field.query::<$operator>(), $value)
            .await
            .unwrap();
        let _: &$query = &query;
        $compare.assert_same(
            &query,
            &$expected,
            &format!(
                "the query of {} on `{}` should be the query type of the older target",
                stringify!($operator),
                stringify!($field),
            ),
        );
    )+};
}

/// The range of `low` and `high`: the term under `key` of each
/// single-bound query, in the envelope of the column `name` of `table`.
fn range_of<R, Q>(low: &Q, high: &Q, key: &str, table: &str, name: &str) -> R
where
    R: DeserializeOwned,
    Q: Serialize,
{
    let low = serde_json::to_value(low).unwrap();
    let high = serde_json::to_value(high).unwrap();
    serde_json::from_value(serde_json::json!({
        "v": 4,
        "i": {"t": table, "c": name},
        "lo": low[key],
        "hi": high[key],
    }))
    .unwrap()
}

/// A module of tests for one number family: its record, and a test for
/// each stored type and operator.
macro_rules! number_family {
    (
        $family:ident, $table:literal, $plaintext:ty,
        value: $value:expr, low: $low:expr, high: $high:expr,
        $eq:ident ($eq_query:ident),
        $ord_ore:ident ($ord_ore_query:ident),
        $ord:ident ($ord_query:ident),
        $ord_ope:ident ($ord_ope_query:ident),
        $range_ore:ident, $range_ope:ident
    ) => {
        mod $family {
            use super::*;
            use eql_bindings::v4::$family::{
                $eq, $eq_query, $ord, $ord_ope, $ord_ope_query, $ord_ore, $ord_ore_query,
                $ord_query, $range_ope, $range_ore,
            };

            /// The comparison of block ORE terms under `keys`.
            fn ore_terms(keys: &'static [&'static str]) -> Compare {
                Compare::OreTerms {
                    name: stringify!($ord_ore),
                    keys,
                }
            }

            /// One row, with a plaintext for each stored type.
            #[derive(Encrypt, Decrypt, Zeroize)]
            struct Row {
                eq: $plaintext,
                ord_ore: $plaintext,
                ord: $plaintext,
                ord_ope: $plaintext,
            }

            // The derive writes `self` with the span of a field's type. A
            // type from the caller of this macro has another hygiene
            // context. So each field names an alias written here.
            type Eq = $eq;
            type OrdOre = $ord_ore;
            type Ord = $ord;
            type OrdOpe = $ord_ope;

            /// A row as a stored record, with a field of each stored type.
            #[derive(Debug, Clone, EncryptTarget)]
            #[stash(record = Row, path = $table)]
            struct EncryptedRow {
                eq: Eq,
                ord_ore: OrdOre,
                ord: Ord,
                ord_ope: OrdOpe,
            }

            #[tokio::test]
            async fn the_equality_query_is_the_query_type_of_the_older_target() {
                let (cipher, _) = common::cipher().await;
                let keyset = cipher.default_keyset();

                let query = keyset
                    .encrypt_with(EncryptedRow::EQ.query::<op::Eq>(), $value)
                    .await
                    .unwrap();
                let _: &$eq_query = &query;
                let expected = older!(&keyset, $eq_query, $value, $table, "eq");

                assert_eq!(
                    bytes(&query),
                    bytes(&expected),
                    "the query of `=` should be the query type of the older target"
                );
            }

            #[tokio::test]
            async fn each_order_query_is_the_query_type_of_the_older_target() {
                let (cipher, _) = common::cipher().await;
                let keyset = cipher.default_keyset();
                let ore = older!(&keyset, $ord_ore_query, $value, $table, "ord_ore");
                let ope = older!(&keyset, $ord_query, $value, $table, "ord");
                let ope_alone = older!(&keyset, $ord_ope_query, $value, $table, "ord_ope");

                each_operator!(
                    keyset,
                    EncryptedRow::ORD_ORE,
                    $value,
                    $ord_ore_query,
                    ore,
                    ore_terms(&["ob"]),
                    [op::Eq, op::Lt, op::Lte, op::Gt, op::Gte]
                );
                each_operator!(
                    keyset,
                    EncryptedRow::ORD,
                    $value,
                    $ord_query,
                    ope,
                    Compare::Bytes,
                    [op::Eq, op::Lt, op::Lte, op::Gt, op::Gte]
                );
                each_operator!(
                    keyset,
                    EncryptedRow::ORD_OPE,
                    $value,
                    $ord_ope_query,
                    ope_alone,
                    Compare::Bytes,
                    [op::Eq, op::Lt, op::Lte, op::Gt, op::Gte]
                );
            }

            #[tokio::test]
            async fn each_range_has_the_bounds_of_the_older_target() {
                let (cipher, _) = common::cipher().await;
                let keyset = cipher.default_keyset();

                let range = keyset
                    .encrypt_with(EncryptedRow::ORD_ORE.query::<op::Between>(), ($low, $high))
                    .await
                    .unwrap();
                let _: &$range_ore = &range;
                let low = older!(&keyset, $ord_ore_query, $low, $table, "ord_ore");
                let high = older!(&keyset, $ord_ore_query, $high, $table, "ord_ore");
                let expected: $range_ore = range_of(&low, &high, "ob", $table, "ord_ore");
                ore_terms(&["lo", "hi"]).assert_same(
                    &range,
                    &expected,
                    "the ORE range should hold the `ob` of each bound",
                );

                for name in ["ord", "ord_ope"] {
                    let range: $range_ope = match name {
                        "ord" => {
                            keyset
                                .encrypt_with(
                                    EncryptedRow::ORD.query::<op::Between>(),
                                    ($low, $high),
                                )
                                .await
                        }
                        _ => {
                            keyset
                                .encrypt_with(
                                    EncryptedRow::ORD_OPE.query::<op::Between>(),
                                    ($low, $high),
                                )
                                .await
                        }
                    }
                    .unwrap();
                    let low = older!(&keyset, $ord_query, $low, $table, name);
                    let high = older!(&keyset, $ord_query, $high, $table, name);
                    let expected: $range_ope = range_of(&low, &high, "op", $table, name);
                    assert_eq!(
                        bytes(&range),
                        bytes(&expected),
                        "the OPE range of `{name}` should hold the `op` of each bound"
                    );
                }
            }
        }
    };
}

number_family!(
    smallint, "smallints", i16, value: 7i16, low: -3i16, high: 9i16,
    SmallintEq (SmallintEqQuery),
    SmallintOrdOre (SmallintOrdOreQuery),
    SmallintOrd (SmallintOrdQuery),
    SmallintOrdOpe (SmallintOrdOpeQuery),
    SmallintRangeOreQuery, SmallintRangeOpeQuery
);

number_family!(
    integer, "integers", i32, value: 7i32, low: -3i32, high: 9i32,
    IntegerEq (IntegerEqQuery),
    IntegerOrdOre (IntegerOrdOreQuery),
    IntegerOrd (IntegerOrdQuery),
    IntegerOrdOpe (IntegerOrdOpeQuery),
    IntegerRangeOreQuery, IntegerRangeOpeQuery
);

number_family!(
    bigint, "bigints", i64, value: 7i64, low: -3i64, high: 9i64,
    BigintEq (BigintEqQuery),
    BigintOrdOre (BigintOrdOreQuery),
    BigintOrd (BigintOrdQuery),
    BigintOrdOpe (BigintOrdOpeQuery),
    BigintRangeOreQuery, BigintRangeOpeQuery
);

number_family!(
    real, "reals", f32, value: 7.5f32, low: -3.25f32, high: 9.0f32,
    RealEq (RealEqQuery),
    RealOrdOre (RealOrdOreQuery),
    RealOrd (RealOrdQuery),
    RealOrdOpe (RealOrdOpeQuery),
    RealRangeOreQuery, RealRangeOpeQuery
);

number_family!(
    double, "doubles", f64, value: 7.5f64, low: -3.25f64, high: 9.0f64,
    DoubleEq (DoubleEqQuery),
    DoubleOrdOre (DoubleOrdOreQuery),
    DoubleOrd (DoubleOrdQuery),
    DoubleOrdOpe (DoubleOrdOpeQuery),
    DoubleRangeOreQuery, DoubleRangeOpeQuery
);

number_family!(
    numeric, "numerics", Decimal,
    value: common::decimal_of(1250, 2),
    low: common::decimal_of(-300, 2),
    high: common::decimal_of(99_999, 3),
    NumericEq (NumericEqQuery),
    NumericOrdOre (NumericOrdOreQuery),
    NumericOrd (NumericOrdQuery),
    NumericOrdOpe (NumericOrdOpeQuery),
    NumericRangeOreQuery, NumericRangeOpeQuery
);

number_family!(
    date, "dates", Date,
    value: common::date_of_days(19_000),
    low: common::date_of_days(-400),
    high: common::date_of_days(20_000),
    DateEq (DateEqQuery),
    DateOrdOre (DateOrdOreQuery),
    DateOrd (DateOrdQuery),
    DateOrdOpe (DateOrdOpeQuery),
    DateRangeOreQuery, DateRangeOpeQuery
);

number_family!(
    timestamp, "timestamps", Timestamp,
    value: common::timestamp_of(1_700_000_000, 250_000_000),
    low: common::timestamp_of(-86_400, 0),
    high: common::timestamp_of(1_800_000_000, 0),
    TimestampEq (TimestampEqQuery),
    TimestampOrdOre (TimestampOrdOreQuery),
    TimestampOrd (TimestampOrdQuery),
    TimestampOrdOpe (TimestampOrdOpeQuery),
    TimestampRangeOreQuery, TimestampRangeOpeQuery
);

mod text {
    use super::*;

    /// One row of texts, with a plaintext for each stored type.
    #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Row {
        eq: String,
        matched: String,
        ord_ore: String,
        ord: String,
        ord_ope: String,
        search: String,
        search_ore: String,
    }

    /// A row of texts as a stored record of `texts`.
    #[derive(Debug, Clone, EncryptTarget)]
    #[stash(record = Row, path = "texts")]
    struct EncryptedRow {
        eq: TextEq,
        matched: TextMatch,
        ord_ore: TextOrdOre,
        ord: TextOrd,
        ord_ope: TextOrdOpe,
        search: TextSearch,
        search_ore: TextSearchOre,
    }

    /// Ada's row.
    fn ada() -> Row {
        let text = || "Ada Lovelace".to_owned();
        Row {
            eq: text(),
            matched: text(),
            ord_ore: text(),
            ord: text(),
            ord_ope: text(),
            search: text(),
            search_ore: text(),
        }
    }

    #[tokio::test]
    async fn the_equality_query_is_the_term_that_the_record_stores() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let stored: EncryptedRow = keyset.encrypt_stored(ada()).await.unwrap();

        let query = keyset
            .encrypt_with(
                EncryptedRow::EQ.query::<op::Eq>(),
                "Ada Lovelace".to_owned(),
            )
            .await
            .unwrap();
        let _: &TextEqQuery = &query;
        let expected = older!(
            &keyset,
            TextEqQuery,
            "Ada Lovelace".to_owned(),
            "texts",
            "eq"
        );

        assert_eq!(
            query.hm, stored.eq.hm,
            "the query should find the stored text"
        );
        assert_eq!(
            bytes(&query),
            bytes(&expected),
            "the query of `=` should be the query type of the older target"
        );
    }

    #[tokio::test]
    async fn the_match_query_is_the_query_type_of_the_older_target() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();

        let query = keyset
            .encrypt_with(
                EncryptedRow::MATCHED.query::<op::Matches>(),
                "Lovelace".to_owned(),
            )
            .await
            .unwrap();
        let _: &TextMatchQuery = &query;
        let expected = older!(
            &keyset,
            TextMatchQuery,
            "Lovelace".to_owned(),
            "texts",
            "matched"
        );

        assert_eq!(
            bytes(&query),
            bytes(&expected),
            "the query of `@@` should be the query type of the older target"
        );
    }

    #[tokio::test]
    async fn each_range_has_the_bounds_of_the_older_target() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let bounds = || ("Alpha".to_owned(), "Echo".to_owned());

        for name in ["ord_ore", "search_ore"] {
            let range: TextRangeOreQuery = match name {
                "ord_ore" => {
                    keyset
                        .encrypt_with(EncryptedRow::ORD_ORE.query::<op::Between>(), bounds())
                        .await
                }
                _ => {
                    keyset
                        .encrypt_with(EncryptedRow::SEARCH_ORE.query::<op::Between>(), bounds())
                        .await
                }
            }
            .unwrap();
            let low = older!(&keyset, TextOrdOreQuery, bounds().0, "texts", name);
            let high = older!(&keyset, TextOrdOreQuery, bounds().1, "texts", name);
            let expected: TextRangeOreQuery = range_of(&low, &high, "ob", "texts", name);
            Compare::OreTerms {
                name: "TextOrdOre",
                keys: &["lo", "hi"],
            }
            .assert_same(
                &range,
                &expected,
                &format!("the ORE range of `{name}` should hold the `ob` of each bound"),
            );
        }

        for name in ["ord", "ord_ope", "search"] {
            let range: TextRangeOpeQuery = match name {
                "ord" => {
                    keyset
                        .encrypt_with(EncryptedRow::ORD.query::<op::Between>(), bounds())
                        .await
                }
                "ord_ope" => {
                    keyset
                        .encrypt_with(EncryptedRow::ORD_OPE.query::<op::Between>(), bounds())
                        .await
                }
                _ => {
                    keyset
                        .encrypt_with(EncryptedRow::SEARCH.query::<op::Between>(), bounds())
                        .await
                }
            }
            .unwrap();
            let low = older!(&keyset, TextOrdQuery, bounds().0, "texts", name);
            let high = older!(&keyset, TextOrdQuery, bounds().1, "texts", name);
            let expected: TextRangeOpeQuery = range_of(&low, &high, "op", "texts", name);
            assert_eq!(
                bytes(&range),
                bytes(&expected),
                "the OPE range of `{name}` should hold the `op` of each bound"
            );
        }
    }

    /// The query of each of `$operator` on the field `$name` of a row is
    /// a `$projection`, with no type on the `let`. The conversion into
    /// `$query` is the conversion of the projection that the older target
    /// builds, as `$compare` compares them.
    macro_rules! each_operator_converts {
        ($keyset:expr, $field:ident, $name:literal, $value:expr, $projection:ty => $query:ty, $compare:expr, [$($operator:ty),+]) => {$(
            let projection = $keyset
                .encrypt_with(EncryptedRow::$field.query::<$operator>(), $value)
                .await
                .unwrap();
            let _: &$projection = &projection;
            let query: $query = projection.into();
            let expected: $query = older!($keyset, $projection, $value, "texts", $name).into();
            $compare.assert_same(
                &query,
                &expected,
                &format!(
                    "the query of {} on `{}`, as a `{}`, should be the query type of the older \
                     target",
                    stringify!($operator),
                    $name,
                    stringify!($query),
                ),
            );
        )+};
    }

    mod given_a_text_search_field {
        use super::*;
        use eql_bindings::v4::text::{
            TextSearchEqualityQuery, TextSearchMatchQuery, TextSearchOrderQuery, TextSearchQuery,
        };

        #[tokio::test]
        async fn the_equality_query_is_a_text_search_equality_query() {
            let (cipher, _) = common::cipher().await;
            let keyset = cipher.default_keyset();

            each_operator_converts!(
                &keyset,
                SEARCH,
                "search",
                "Ada Lovelace".to_owned(),
                TextSearchEqualityQuery => TextSearchQuery,
                Compare::Bytes,
                [op::Eq]
            );
        }

        #[tokio::test]
        async fn each_ordering_is_a_text_search_order_query() {
            let (cipher, _) = common::cipher().await;
            let keyset = cipher.default_keyset();

            each_operator_converts!(
                &keyset,
                SEARCH,
                "search",
                "Ada Lovelace".to_owned(),
                TextSearchOrderQuery => TextSearchQuery,
                Compare::Bytes,
                [op::Lt, op::Lte, op::Gt, op::Gte]
            );
        }

        #[tokio::test]
        async fn the_match_query_is_a_text_search_match_query() {
            let (cipher, _) = common::cipher().await;
            let keyset = cipher.default_keyset();

            each_operator_converts!(
                &keyset,
                SEARCH,
                "search",
                "Lovelace".to_owned(),
                TextSearchMatchQuery => TextSearchQuery,
                Compare::Bytes,
                [op::Matches]
            );
        }
    }

    mod given_a_text_search_ore_field {
        use super::*;
        use eql_bindings::v4::text::{
            TextSearchOreEqualityQuery, TextSearchOreMatchQuery, TextSearchOreOrderQuery,
            TextSearchOreQuery,
        };

        #[tokio::test]
        async fn the_equality_query_is_a_text_search_ore_equality_query() {
            let (cipher, _) = common::cipher().await;
            let keyset = cipher.default_keyset();

            each_operator_converts!(
                &keyset,
                SEARCH_ORE,
                "search_ore",
                "Ada Lovelace".to_owned(),
                TextSearchOreEqualityQuery => TextSearchOreQuery,
                Compare::Bytes,
                [op::Eq]
            );
        }

        #[tokio::test]
        async fn each_ordering_is_a_text_search_ore_order_query() {
            let (cipher, _) = common::cipher().await;
            let keyset = cipher.default_keyset();

            each_operator_converts!(
                &keyset,
                SEARCH_ORE,
                "search_ore",
                "Ada Lovelace".to_owned(),
                TextSearchOreOrderQuery => TextSearchOreQuery,
                Compare::OreTerms {
                    name: "TextSearchOre",
                    keys: &["ob"],
                },
                [op::Lt, op::Lte, op::Gt, op::Gte]
            );
        }

        #[tokio::test]
        async fn the_match_query_is_a_text_search_ore_match_query() {
            let (cipher, _) = common::cipher().await;
            let keyset = cipher.default_keyset();

            each_operator_converts!(
                &keyset,
                SEARCH_ORE,
                "search_ore",
                "Lovelace".to_owned(),
                TextSearchOreMatchQuery => TextSearchOreQuery,
                Compare::Bytes,
                [op::Matches]
            );
        }
    }

    mod given_a_nickname_that_can_be_null {
        use super::*;

        /// One person, whose nickname can be null.
        #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
        struct Person {
            nickname: Option<String>,
        }

        /// A person as a stored record of `people`.
        #[derive(Debug, Clone, EncryptTarget)]
        #[stash(record = Person, path = "people")]
        struct EncryptedPerson {
            nickname: TextEq,
        }

        #[tokio::test]
        async fn the_query_of_a_none_finds_the_stored_nulls() {
            let (cipher, _) = common::cipher().await;
            let keyset = cipher.default_keyset();
            let stored: EncryptedPerson = keyset
                .encrypt_stored(Person { nickname: None })
                .await
                .unwrap();

            let query = keyset
                .encrypt_with(EncryptedPerson::NICKNAME.query::<op::Eq>(), None::<String>)
                .await
                .unwrap();
            let _: &TextEqQuery = &query;
            let expected = older!(&keyset, TextEqQuery, None::<String>, "people", "nickname");

            assert_eq!(
                query.hm, stored.nickname.hm,
                "the query of a `None` should find the stored null"
            );
            assert_eq!(
                bytes(&query),
                bytes(&expected),
                "the query of a `None` should be the query type of the older target"
            );
        }
    }

    mod given_match_text_with_no_token {
        use super::*;
        use stack_encrypt::index::TermError;
        use stack_encrypt::Error;

        #[tokio::test]
        async fn is_refused_before_any_key_request() {
            let (cipher, calls) = common::cipher().await;
            let keyset = cipher.default_keyset();

            let refused = keyset
                .encrypt_with(EncryptedRow::MATCHED.query::<op::Matches>(), "a".to_owned())
                .await;

            assert!(
                matches!(refused, Err(Error::Term(TermError::EmptyTermText))),
                "a text with no token should be refused as empty: {refused:?}"
            );
            assert_eq!(
                calls.lock().unwrap().loads,
                0,
                "the index key should not load for a refused query"
            );
        }
    }
}

mod given_a_table_name_longer_than_a_column_of_eql {
    use super::*;

    /// One row with one email.
    #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Row {
        email: String,
    }

    /// A stored record whose path has 64 bytes. A path segment can be that
    /// long. An EQL identifier cannot: PostgreSQL keeps 63 bytes of a name.
    #[derive(Debug, Clone, EncryptTarget)]
    #[stash(
        record = Row,
        path = "a_table_whose_name_has_sixty_four_bytes_which_is_one_too_many_xx"
    )]
    struct EncryptedRow {
        email: TextEq,
    }

    #[tokio::test]
    async fn the_query_is_refused_by_the_query_type() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();

        let refused = keyset
            .encrypt_with(
                EncryptedRow::EMAIL.query::<op::Eq>(),
                "ada@example.com".to_owned(),
            )
            .await;

        let error = refused.expect_err("the query type should refuse a table of 64 bytes");
        let mut text = error.to_string();
        let mut source = std::error::Error::source(&error);
        while let Some(cause) = source {
            text = format!("{text}: {cause}");
            source = cause.source();
        }
        assert!(
            text.contains("does not name a column"),
            "the error should say that the path does not name a column: {text}"
        );
    }
}
