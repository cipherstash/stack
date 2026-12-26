//! The order indexes of a declaration: `ciphertext().index(ore())`, and
//! `ope()` and `ore_block()` the same way.
//!
//! | Declaration | Its outputs | The context of the term |
//! |---|---|---|
//! | `ciphertext().index(ore()).path(users).path(age)` | `c`, then `ore` | `(users, age)` |
//! | `ciphertext().index(equality()).index(ore::<String>())` with the same paths | `c`, `eq`, then `ore` | `(users, age)` for both terms |
//! | `ore().path(users).path(age)`, a term alone | `ore` | `(users, age)` |
//! | `.query::<op::Lt>()` of a declaration with an order index | `ore` | The context of the term of the declaration |
//! | `.query::<op::Between>()` of the same | `ore`, a sequence of two terms | The context of the term of the declaration |
//! | `.query::<op::Eq>()` of an order index of an integer | `ore`, the term of the value | The context of the term of the declaration |
//! | The same, when the path and a partition are labels | `path`, then `tenant_id`, then `ore` | The context of the term of the declaration |
//!
//! Each term is derived as the older index of the same scheme derives it.
//! So the term of a declaration is the term that the older code derives for
//! a field with the same label. A null has no order term.

mod common;

use std::collections::HashMap;

use common::stack_cipher;
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, ope, ore, ore_block, record, sequence, Declaration as _,
    EncryptionDeclaration, Encrypts, OrderValue, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::{self, Reason, Step};
use stack_encrypt::index::{OpeTerm, OreBlockTerm, OreTerm, TermError};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{
    op, segment, CipherText, Decrypt, Encrypt, EncryptInto, Error, KeysetCipher, Label, NonEmpty,
    StackCipher, StackCipherText,
};
use zeroize::Zeroize;

/// The key of each output of `encrypted`, in order.
fn keys(encrypted: &StackCipherText) -> Vec<String> {
    match encrypted {
        CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.clone()).collect(),
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// The bytes of the term under `key`.
fn term(encrypted: &StackCipherText, key: &str) -> Vec<u8> {
    let CipherText::Map(outputs) = encrypted else {
        panic!("expected a map of outputs, got: {encrypted:?}");
    };
    outputs
        .iter()
        .find_map(|(at, node)| match node {
            CipherText::Term(term) if at == key => Some(term.as_bytes().to_vec()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected a term node under `{key}`, got: {encrypted:?}"))
}

/// Each label node of `encrypted`, in order: its key and its bytes.
fn label_nodes(encrypted: &StackCipherText) -> Vec<(String, Vec<u8>)> {
    let CipherText::Map(outputs) = encrypted else {
        panic!("expected a map of outputs, got: {encrypted:?}");
    };
    outputs
        .iter()
        .filter_map(|(key, node)| match node {
            CipherText::Label(frame) => Some((key.clone(), frame.0.clone())),
            _ => None,
        })
        .collect()
}

/// The outputs of `declaration` for `value`.
async fn stored<D, V>(
    keyset: &KeysetCipher<'_, FakeDataKeySource>,
    declaration: D,
    value: V,
) -> StackCipherText
where
    D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<V>,
    V: Encrypt,
{
    declaration
        .encrypt(value, keyset)
        .await
        .expect("the value should be sealed and its term derived")
}

/// The reason of `refused`, when it refuses an input. A value that is not
/// of the declared type is refused with `Reason::FieldType`.
fn field_type(refused: Option<Error>) -> Option<Reason> {
    match refused {
        Some(Error::Input(refusal)) => refusal.reason(),
        _ => None,
    }
}

/// The field, the row, and the steps of the place that `refused` names,
/// when it refuses an input.
fn place(refused: &Option<Error>) -> (Option<&str>, Option<usize>, Vec<Step>) {
    match refused {
        Some(Error::Input(refusal)) => (
            refusal.field(),
            refusal.row(),
            refusal
                .location()
                .map(|place| place.steps().to_vec())
                .unwrap_or_default(),
        ),
        _ => (None, None, Vec::new()),
    }
}

/// The location, the row, and the cause of `refused`, when an index refused
/// a value in the walk. `None` for every other error.
fn index_refused(refused: Option<Error>) -> Option<(Vec<Step>, Option<usize>, TermError)> {
    match refused {
        Some(Error::Input(refusal)) => match *refusal {
            refusal::Error::IndexRefused {
                location,
                row,
                cause,
                ..
            } => Some((location.steps().to_vec(), row, cause)),
            _ => None,
        },
        _ => None,
    }
}

/// The context of the older terms: the label of the paths `users`, `age`.
fn users_age() -> NonEmpty<Label> {
    NonEmpty::from(Label::parse("users/age").expect("a label"))
}

mod given_a_ciphertext_with_an_order_index {
    use super::*;

    #[tokio::test]
    async fn writes_the_term_under_the_key_of_its_index_after_c() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let with_ore = stored(
            &keyset,
            ciphertext().index(ore::<u32>()).path(segment!("age")),
            34u32,
        )
        .await;
        let with_ope = stored(
            &keyset,
            ciphertext().index(ope::<u32>()).path(segment!("age")),
            34u32,
        )
        .await;
        let with_block = stored(
            &keyset,
            ciphertext().index(ore_block::<u32>()).path(segment!("age")),
            34u32,
        )
        .await;

        assert_eq!(
            keys(&with_ore),
            ["c", "ore"],
            "the ORE term should be under `ore`"
        );
        assert_eq!(
            keys(&with_ope),
            ["c", "ope"],
            "the OPE term should be under `ope`"
        );
        assert_eq!(
            keys(&with_block),
            ["c", "ore_block"],
            "the block ORE term should be under `ore_block`"
        );
    }

    #[tokio::test]
    async fn derives_one_term_under_two_binds() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = |id: u128| {
            ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("age"))
                .bind(UniqueId(id))
        };

        let first = stored(&keyset, age(1), 34u32).await;
        let second = stored(&keyset, age(2), 34u32).await;

        assert_eq!(
            term(&first, "ore"),
            term(&second, "ore"),
            "a bind should not be in the context of a term"
        );
    }

    #[tokio::test]
    async fn derives_two_terms_under_two_partitions() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = |tenant: u64| {
            ciphertext()
                .index(ope::<u32>())
                .path(segment!("users"))
                .path(segment!("age"))
                .partition(TenantId(tenant))
        };

        let first = stored(&keyset, age(7), 34u32).await;
        let second = stored(&keyset, age(8), 34u32).await;

        assert_ne!(
            term(&first, "ope"),
            term(&second, "ope"),
            "a partition should be in the context of a term"
        );
    }

    #[tokio::test]
    async fn derives_the_same_term_under_a_label() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let labelled = stored(
            &keyset,
            ciphertext()
                .index(ore::<u32>())
                .path(label(segment!("users")))
                .path(label(segment!("age"))),
            34u32,
        )
        .await;
        let plain = stored(
            &keyset,
            ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("age")),
            34u32,
        )
        .await;

        assert_eq!(
            keys(&labelled),
            ["c", "path", "ore"],
            "the label should be written by the ciphertext, before the term"
        );
        assert_eq!(
            term(&labelled, "ore"),
            term(&plain, "ore"),
            "a label should not change the term"
        );
    }

    #[tokio::test]
    async fn orders_the_terms_of_two_values() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = || {
            ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("age"))
        };

        let young = term(&stored(&keyset, age(), 18u32).await, "ore");
        let old = term(&stored(&keyset, age(), 65u32).await, "ore");
        let young = OreTerm::<u32>::from_bytes(young).expect("an ORE term");
        let old = OreTerm::<u32>::from_bytes(old).expect("an ORE term");

        assert!(
            young < old,
            "the term of 18 should order below the term of 65"
        );
    }

    #[tokio::test]
    async fn gives_each_element_of_a_sequence_its_term() {
        let cipher = stack_cipher().await;

        let encrypted = sequence()
            .each(ciphertext().index(ope::<u32>()).path(segment!("ages")))
            .encrypt(vec![18u32, 65], &cipher.default_keyset())
            .await
            .expect("each element should be sealed");

        let CipherText::Sequence(elements) = encrypted else {
            panic!("expected a sequence, got: {encrypted:?}");
        };
        let each: Vec<Vec<String>> = elements.iter().map(keys).collect();
        assert_eq!(
            each,
            [["c", "ope"], ["c", "ope"]],
            "each element should have its ciphertext and its term"
        );
        assert!(
            term(&elements[0], "ope") < term(&elements[1], "ope"),
            "an OPE term should compare as its value does, in byte order"
        );
    }
}

mod given_the_equality_index_and_an_order_index {
    use super::*;

    // An order index over text does not answer `op::Eq`: its terms fold
    // case and accents. So text has room for the equality index beside it.

    #[tokio::test]
    async fn writes_each_term_in_the_order_of_the_declaration() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let equality_first = stored(
            &keyset,
            ciphertext()
                .index(equality())
                .index(ore::<String>())
                .path(segment!("users"))
                .path(segment!("name")),
            "Ada",
        )
        .await;
        let order_first = stored(
            &keyset,
            ciphertext()
                .index(ore::<String>())
                .index(equality())
                .path(segment!("users"))
                .path(segment!("name")),
            "Ada",
        )
        .await;

        assert_eq!(
            keys(&equality_first),
            ["c", "eq", "ore"],
            "the terms should follow `c`, in the order of the indexes, as a plan that names `c`, `eq`, `ore` writes them"
        );
        assert_eq!(
            keys(&order_first),
            ["c", "ore", "eq"],
            "the terms should follow `c`, in the order of the indexes"
        );
        assert_eq!(
            term(&equality_first, "ore"),
            term(&order_first, "ore"),
            "the order of the indexes should not change a term"
        );
    }

    #[tokio::test]
    async fn gives_each_operator_the_index_that_answers_it() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .index(equality())
            .index(ore::<String>())
            .path(segment!("users"))
            .path(segment!("name"));
        let stored = stored(&keyset, name, "Ada").await;

        let eq = name
            .query::<op::Eq>()
            .encrypt("Ada", &keyset)
            .await
            .expect("the query of `op::Eq` should be derived");
        let lt = name
            .query::<op::Lt>()
            .encrypt("Ada", &keyset)
            .await
            .expect("the query of `op::Lt` should be derived");

        assert_eq!(
            keys(&eq),
            ["eq"],
            "`op::Eq` should be answered by the equality index"
        );
        assert_eq!(
            keys(&lt),
            ["ore"],
            "`op::Lt` should be answered by the ORE index"
        );
        assert_eq!(
            term(&eq, "eq"),
            term(&stored, "eq"),
            "the query of `op::Eq` should send the stored equality term"
        );
        assert_eq!(
            term(&lt, "ore"),
            term(&stored, "ore"),
            "the query of `op::Lt` should send the stored ORE term"
        );
    }
}

mod given_a_query_of_eq {
    use super::*;

    /// The ORE index of a `u32` answers `op::Eq`. The query sends the term
    /// of the value under `ore`, and it is the stored term of that value.
    #[tokio::test]
    async fn an_ore_index_of_an_integer_sends_the_stored_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = ciphertext()
            .index(ore::<u32>())
            .path(segment!("users"))
            .path(segment!("age"));
        let stored = stored(&keyset, age, 34u32).await;

        let eq = age
            .query::<op::Eq>()
            .encrypt(34u32, &keyset)
            .await
            .expect("the query of `op::Eq` should be derived");
        let other = age
            .query::<op::Eq>()
            .encrypt(35u32, &keyset)
            .await
            .expect("the query of `op::Eq` should be derived");

        assert_eq!(
            keys(&eq),
            ["ore"],
            "`op::Eq` should be answered by the ORE index"
        );
        assert_eq!(
            term(&eq, "ore"),
            term(&stored, "ore"),
            "the query of `op::Eq` should send the stored ORE term"
        );
        assert_ne!(
            term(&other, "ore"),
            term(&stored, "ore"),
            "the query of another value should send another term"
        );
    }

    /// The OPE index of an `i64` answers `op::Eq` the same way.
    #[tokio::test]
    async fn an_ope_index_of_an_integer_sends_the_stored_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let balance = ciphertext().index(ope::<i64>()).path(segment!("balance"));
        let stored = stored(&keyset, balance, -7i64).await;

        let eq = balance
            .query::<op::Eq>()
            .encrypt(-7i64, &keyset)
            .await
            .expect("the query of `op::Eq` should be derived");

        assert_eq!(
            keys(&eq),
            ["ope"],
            "`op::Eq` should be answered by the OPE index"
        );
        assert_eq!(
            term(&eq, "ope"),
            term(&stored, "ope"),
            "the query of `op::Eq` should send the stored OPE term"
        );
    }

    /// The block ORE index of a `u16` answers `op::Eq`. A block ORE term
    /// has a random nonce, so the bytes differ. The comparator says the
    /// two terms are equal.
    #[tokio::test]
    async fn a_block_ore_index_of_an_integer_sends_a_term_equal_to_the_stored_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let rank = ciphertext()
            .index(ore_block::<u16>())
            .path(segment!("rank"));
        let stored = stored(&keyset, rank, 7u16).await;

        let eq = rank
            .query::<op::Eq>()
            .encrypt(7u16, &keyset)
            .await
            .expect("the query of `op::Eq` should be derived");
        let other = rank
            .query::<op::Eq>()
            .encrypt(8u16, &keyset)
            .await
            .expect("the query of `op::Eq` should be derived");

        let term_of = |encrypted: &StackCipherText| {
            OreBlockTerm::<u16>::from_bytes(term(encrypted, "ore_block")).expect("a block ORE term")
        };
        assert_eq!(
            keys(&eq),
            ["ore_block"],
            "`op::Eq` should be answered by the block ORE index"
        );
        assert_eq!(
            term_of(&eq).compare(&term_of(&stored)),
            Some(std::cmp::Ordering::Equal),
            "the query of `op::Eq` should compare equal to the stored term"
        );
        assert_eq!(
            term_of(&other).compare(&term_of(&stored)),
            Some(std::cmp::Ordering::Greater),
            "the query of another value should not compare equal"
        );
    }

    /// Why an order index of text does not answer `op::Eq`: two values
    /// that differ have one order term. The equality index tells them
    /// apart.
    #[tokio::test]
    async fn an_order_index_of_text_ties_values_that_differ() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .index(equality())
            .index(ore::<String>())
            .path(segment!("name"));

        let accented = stored(&keyset, name, "École").await;
        let plain = stored(&keyset, name, "ecole").await;

        assert_eq!(
            term(&accented, "ore"),
            term(&plain, "ore"),
            "the order term of text folds case and accents"
        );
        assert_ne!(
            term(&accented, "eq"),
            term(&plain, "eq"),
            "the equality term of text does not fold them"
        );
    }
}

/// An order index answers `op::Eq` only when its scheme decides two terms
/// are equal exactly when the equality index ties the two values. These
/// tests ask each scheme's own comparator, the one a store uses, about
/// pairs of values. Each pair is tied by all four indexes, or by none.
///
/// The pairs are the ties that the equality index makes, adjacent values,
/// and the extremes of each type.
mod given_a_pair_of_values_each_scheme_decides_equality {
    use super::*;
    use std::cmp::Ordering::Equal;

    /// Whether `$left` and `$right` are equal to each index: the equality
    /// index, then ORE, OPE, and block ORE, each by its own comparator.
    /// Each value is made once for each index.
    macro_rules! equal_to_each_index {
        ($keyset:expr, $ty:ty, $left:expr, $right:expr) => {{
            let keyset = $keyset;
            let at = |key: &str, encrypted: StackCipherText| term(&encrypted, key);
            let equal = equality().path(segment!("value"));
            let ore = ore::<$ty>().path(segment!("value"));
            let ope = ope::<$ty>().path(segment!("value"));
            let block = ore_block::<$ty>().path(segment!("value"));
            let eq_of = |encrypted| at("eq", encrypted);
            let ore_of =
                |encrypted| OreTerm::<$ty>::from_bytes(at("ore", encrypted)).expect("an ORE term");
            let ope_of =
                |encrypted| OpeTerm::<$ty>::from_bytes(at("ope", encrypted)).expect("an OPE term");
            let block_of = |encrypted| {
                OreBlockTerm::<$ty>::from_bytes(at("ore_block", encrypted))
                    .expect("a block ORE term")
            };
            [
                eq_of(
                    equal
                        .encrypt($left, keyset)
                        .await
                        .expect("an equality term"),
                ) == eq_of(
                    equal
                        .encrypt($right, keyset)
                        .await
                        .expect("an equality term"),
                ),
                ore_of(ore.encrypt($left, keyset).await.expect("an ORE term")).cmp(&ore_of(
                    ore.encrypt($right, keyset).await.expect("an ORE term"),
                )) == Equal,
                ope_of(ope.encrypt($left, keyset).await.expect("an OPE term")).cmp(&ope_of(
                    ope.encrypt($right, keyset).await.expect("an OPE term"),
                )) == Equal,
                block_of(
                    block
                        .encrypt($left, keyset)
                        .await
                        .expect("a block ORE term"),
                )
                .compare(&block_of(
                    block
                        .encrypt($right, keyset)
                        .await
                        .expect("a block ORE term"),
                )) == Some(Equal),
            ]
        }};
    }

    /// Each pair, with whether its two values tie: every index should say
    /// the same.
    fn assert_each_index_agrees<const N: usize>(pairs: [(&str, [bool; 4], bool); N]) {
        for (pair, decided, tied) in pairs {
            assert_eq!(
                decided,
                [tied; 4],
                "the equality index, ORE, OPE, and block ORE should each decide {pair} as tied = {tied}"
            );
        }
    }

    /// An integer is equal to itself only, the extremes included.
    #[tokio::test]
    async fn an_integer_is_equal_to_itself_only() {
        let cipher = stack_cipher().await;
        let keyset = &cipher.default_keyset();

        assert_each_index_agrees([
            (
                "7 and 7",
                equal_to_each_index!(keyset, i64, 7i64, 7i64),
                true,
            ),
            (
                "7 and 8",
                equal_to_each_index!(keyset, i64, 7i64, 8i64),
                false,
            ),
            (
                "-1 and 0",
                equal_to_each_index!(keyset, i64, -1i64, 0i64),
                false,
            ),
            (
                "the minimum and the one after it",
                equal_to_each_index!(keyset, i64, i64::MIN, i64::MIN + 1),
                false,
            ),
            (
                "the maximum and the one before it",
                equal_to_each_index!(keyset, i64, i64::MAX - 1, i64::MAX),
                false,
            ),
            (
                "the maximum and itself",
                equal_to_each_index!(keyset, i64, i64::MAX, i64::MAX),
                true,
            ),
            (
                "the minimum and the maximum",
                equal_to_each_index!(keyset, i64, i64::MIN, i64::MAX),
                false,
            ),
        ]);
    }

    /// Every index ties `-0.0` and `0.0`, and every NaN. Each tells apart
    /// two adjacent floats, the smallest subnormal and `0.0`, and the
    /// extremes.
    #[tokio::test]
    async fn a_float_ties_what_the_equality_index_ties() {
        let cipher = stack_cipher().await;
        let keyset = &cipher.default_keyset();
        let nan_payload = f64::from_bits(0x7ff8_0000_0000_0001);
        let negative_nan = f64::from_bits(0xfff8_0000_0000_0000);
        let after = |f: f64| f64::from_bits(f.to_bits() + 1);

        assert_each_index_agrees([
            (
                "-0.0 and 0.0",
                equal_to_each_index!(keyset, f64, -0.0f64, 0.0f64),
                true,
            ),
            (
                "two NaN payloads",
                equal_to_each_index!(keyset, f64, f64::NAN, nan_payload),
                true,
            ),
            (
                "NaN and -NaN",
                equal_to_each_index!(keyset, f64, f64::NAN, negative_nan),
                true,
            ),
            (
                "1.5 and 2.5",
                equal_to_each_index!(keyset, f64, 1.5f64, 2.5f64),
                false,
            ),
            (
                "1.5 and the float after it",
                equal_to_each_index!(keyset, f64, 1.5f64, after(1.5)),
                false,
            ),
            (
                "the smallest subnormal and 0.0",
                equal_to_each_index!(keyset, f64, 5e-324f64, 0.0f64),
                false,
            ),
            (
                "the minimum and itself",
                equal_to_each_index!(keyset, f64, f64::MIN, f64::MIN),
                true,
            ),
            (
                "the maximum and infinity",
                equal_to_each_index!(keyset, f64, f64::MAX, f64::INFINITY),
                false,
            ),
            (
                "-infinity and the minimum",
                equal_to_each_index!(keyset, f64, f64::NEG_INFINITY, f64::MIN),
                false,
            ),
            (
                "infinity and NaN",
                equal_to_each_index!(keyset, f64, f64::INFINITY, f64::NAN),
                false,
            ),
        ]);
    }

    /// A date is equal to itself only, the extremes included.
    #[cfg(feature = "jiff")]
    #[tokio::test]
    async fn a_date_is_equal_to_itself_only() {
        use stack_encrypt::value::Date;
        let cipher = stack_cipher().await;
        let keyset = &cipher.default_keyset();
        let day = |d: i8| Date::new(jiff::civil::date(2024, 2, d));
        let min = || Date::new(jiff::civil::Date::MIN);
        let max = || Date::new(jiff::civil::Date::MAX);

        assert_each_index_agrees([
            (
                "a day and itself",
                equal_to_each_index!(keyset, Date, day(29), day(29)),
                true,
            ),
            (
                "two adjacent days",
                equal_to_each_index!(keyset, Date, day(28), day(29)),
                false,
            ),
            (
                "the minimum and itself",
                equal_to_each_index!(keyset, Date, min(), min()),
                true,
            ),
            (
                "the minimum and the day after it",
                equal_to_each_index!(
                    keyset,
                    Date,
                    min(),
                    Date::new(jiff::civil::Date::MIN.tomorrow().expect("in range"))
                ),
                false,
            ),
            (
                "the maximum and itself",
                equal_to_each_index!(keyset, Date, max(), max()),
                true,
            ),
            (
                "the minimum and the maximum",
                equal_to_each_index!(keyset, Date, min(), max()),
                false,
            ),
        ]);
    }

    /// Every index ties two instants in one microsecond. Each tells apart
    /// two adjacent microseconds, and the extremes.
    #[cfg(feature = "jiff")]
    #[tokio::test]
    async fn a_timestamp_ties_what_the_equality_index_ties() {
        use stack_encrypt::value::Timestamp;
        let cipher = stack_cipher().await;
        let keyset = &cipher.default_keyset();
        let at = |seconds: i64, nanos: i32| {
            Timestamp::new(jiff::Timestamp::new(seconds, nanos).expect("in range"))
                .expect("in range")
        };
        let min = || Timestamp::new(jiff::Timestamp::MIN).expect("in range");
        let max = || Timestamp::new(jiff::Timestamp::MAX).expect("in range");

        assert_each_index_agrees([
            (
                "1 ns and 2 ns",
                equal_to_each_index!(keyset, Timestamp, at(0, 1), at(0, 2)),
                true,
            ),
            (
                "0 ns and 999 ns",
                equal_to_each_index!(keyset, Timestamp, at(0, 0), at(0, 999)),
                true,
            ),
            (
                "1 µs and 2 µs",
                equal_to_each_index!(keyset, Timestamp, at(0, 1000), at(0, 2000)),
                false,
            ),
            (
                "1 s and 2 s",
                equal_to_each_index!(keyset, Timestamp, at(1, 0), at(2, 0)),
                false,
            ),
            (
                "the minimum and itself",
                equal_to_each_index!(keyset, Timestamp, min(), min()),
                true,
            ),
            (
                "the maximum and itself",
                equal_to_each_index!(keyset, Timestamp, max(), max()),
                true,
            ),
            (
                "the minimum and the maximum",
                equal_to_each_index!(keyset, Timestamp, min(), max()),
                false,
            ),
        ]);
    }

    /// Every index ties `1.5` and `1.50`, and the three forms of zero. Each
    /// tells `1.5` from `1.6`, and the extremes apart.
    #[cfg(feature = "rust_decimal")]
    #[tokio::test]
    async fn a_decimal_ties_what_the_equality_index_ties() {
        use stack_encrypt::value::Decimal;
        let cipher = stack_cipher().await;
        let keyset = &cipher.default_keyset();
        let decimal =
            |mantissa: i64, scale: u32| Decimal::new(rust_decimal::Decimal::new(mantissa, scale));
        let negative_zero = || Decimal::new(-rust_decimal::Decimal::ZERO);
        let max = || Decimal::new(rust_decimal::Decimal::MAX);
        let min = || Decimal::new(rust_decimal::Decimal::MIN);

        assert_each_index_agrees([
            (
                "1.5 and 1.50",
                equal_to_each_index!(keyset, Decimal, decimal(15, 1), decimal(150, 2)),
                true,
            ),
            (
                "0 and -0",
                equal_to_each_index!(keyset, Decimal, decimal(0, 0), negative_zero()),
                true,
            ),
            (
                "0 and 0.00",
                equal_to_each_index!(keyset, Decimal, decimal(0, 0), decimal(0, 2)),
                true,
            ),
            (
                "1.5 and 1.6",
                equal_to_each_index!(keyset, Decimal, decimal(15, 1), decimal(16, 1)),
                false,
            ),
            (
                "1.5 and 1.51",
                equal_to_each_index!(keyset, Decimal, decimal(15, 1), decimal(151, 2)),
                false,
            ),
            (
                "the maximum and itself",
                equal_to_each_index!(keyset, Decimal, max(), max()),
                true,
            ),
            (
                "the maximum and the one before it",
                equal_to_each_index!(
                    keyset,
                    Decimal,
                    max(),
                    Decimal::new(rust_decimal::Decimal::MAX - rust_decimal::Decimal::ONE)
                ),
                false,
            ),
            (
                "the minimum and the maximum",
                equal_to_each_index!(keyset, Decimal, min(), max()),
                false,
            ),
        ]);
    }
}

mod given_a_value_that_the_index_refuses {
    use recipher_aead::plaintext::{AnySink, Logical, Physical};

    use super::*;

    /// A record of users, with an order index over `u32` on the age.
    fn users() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
           + Encrypts<TextAge>
           + Encrypts<UndefinedAge> {
        record().path(segment!("users")).field(
            "age",
            ciphertext().index(ore::<u32>()).path(segment!("age")),
        )
    }

    /// A record whose age is text.
    #[derive(Encrypt)]
    struct TextAge {
        age: String,
    }

    #[tokio::test]
    async fn names_the_field_whose_value_is_not_of_the_declared_type() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = users()
            .encrypt(
                TextAge {
                    age: "7".to_owned(),
                },
                &keyset,
            )
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert_eq!(
            place(&refused),
            (Some("age"), None, vec![Step::Key(String::from("age"))]),
            "the error should name the field"
        );
        assert_eq!(
            field_type(refused),
            Some(Reason::FieldType),
            "text is not a `u32`"
        );
    }

    /// A value as a host walks an `undefined`. An `undefined` is not a
    /// null: a ciphertext seals it as a value, and opens it as `undefined`.
    struct Undefined;

    impl Encrypt for Undefined {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            sink.scalar(Some(Logical::Undefined), Physical::Null)
        }
    }

    impl Encrypt for &Undefined {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            sink.scalar(Some(Logical::Undefined), Physical::Null)
        }
    }

    impl stack_encrypt::EncryptNull for Undefined {}

    /// A record whose age is `undefined`.
    #[derive(Encrypt)]
    struct UndefinedAge {
        age: Undefined,
    }

    /// An `undefined` is not a null. So an order index refuses it, and the
    /// error names its field.
    #[tokio::test]
    async fn refuses_an_undefined_value_as_not_of_the_declared_type() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = users()
            .encrypt(UndefinedAge { age: Undefined }, &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert_eq!(
            place(&refused),
            (Some("age"), None, vec![Step::Key(String::from("age"))]),
            "the error should name the field"
        );
        assert_eq!(
            field_type(refused),
            Some(Reason::FieldType),
            "an `undefined` has no order term"
        );
    }

    #[tokio::test]
    async fn refuses_a_boolean_in_a_record_as_not_of_the_declared_type() {
        #[derive(Encrypt)]
        struct Flags {
            flag: bool,
        }
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = record()
            .path(segment!("users"))
            .field(
                "flag",
                ciphertext().index(ore::<u32>()).path(segment!("flag")),
            )
            .encrypt(Flags { flag: true }, &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert_eq!(
            field_type(refused),
            Some(Reason::FieldType),
            "a boolean is not a `u32`"
        );
    }

    #[tokio::test]
    async fn refuses_text_with_no_normal_form_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(ope::<String>())
            .path(segment!("users"))
            .encrypt(String::from("a\u{0378}b"), &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::Normalize(_))) if place.is_empty()
            ),
            "text with an unassigned code point should be refused at the root"
        );
    }

    #[tokio::test]
    async fn refuses_text_too_long_for_block_ore_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(ore_block::<String>())
            .path(segment!("users"))
            .encrypt("a".repeat(2000), &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::OreBlockTooLong)) if place.is_empty()
            ),
            "block ORE should refuse text over its limit, at the root"
        );
    }

    /// In a record, the refusal names the field.
    #[tokio::test]
    async fn names_the_field_of_a_record() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let users = record().path(segment!("users")).field(
            "name",
            ciphertext()
                .index(ore_block::<String>())
                .path(segment!("name")),
        );
        let value = HashMap::from([(String::from("name"), "a".repeat(2000))]);

        let refused = users.encrypt(value, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::OreBlockTooLong))
                    if place == [Step::Key(String::from("name"))]
            ),
            "the refusal should name the field"
        );
    }

    /// In a batch, the refusal names the row, then the field.
    #[tokio::test]
    async fn names_the_row_of_a_batch_and_the_field() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let users = sequence().each(record().path(segment!("users")).field(
            "name",
            ciphertext().index(ope::<String>()).path(segment!("name")),
        ));
        let rows = vec![
            HashMap::from([(String::from("name"), String::from("Ada"))]),
            HashMap::from([(String::from("name"), String::from("Grace"))]),
            HashMap::from([(String::from("name"), String::from("a\u{0378}b"))]),
        ];

        let refused = users.encrypt(rows, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((place, Some(2), TermError::Normalize(_)))
                    if place == [Step::Key(String::from("name"))]
            ),
            "the refusal should name the third row, then the field"
        );
    }

    /// In a sequence in a field, the refusal names the field, then the
    /// element.
    #[tokio::test]
    async fn names_the_field_and_the_element_of_a_sequence() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let users = record().path(segment!("users")).field(
            "names",
            sequence().each(
                ciphertext()
                    .index(ore_block::<String>())
                    .path(segment!("names")),
            ),
        );
        let value = HashMap::from([(
            String::from("names"),
            vec![String::from("Ada"), "a".repeat(2000)],
        )]);

        let refused = users.encrypt(value, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::OreBlockTooLong))
                    if place == [Step::Key(String::from("names")), Step::Index(1)]
            ),
            "the refusal should name the field, then the second element"
        );
    }
}

mod given_a_null {
    use recipher_aead::plaintext::{AnySink, Physical};

    use super::*;

    /// A user whose name can be missing. An order index over text does not
    /// answer `op::Eq`, so the equality index goes beside it.
    #[derive(Encrypt, Decrypt, Zeroize, Debug, PartialEq)]
    struct User {
        name: Option<String>,
    }

    /// The declaration of each test states a plaintext that can be null.
    /// An order index takes a null only then.
    fn users() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
           + Encrypts<User>
           + stack_encrypt::decrypt::DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + stack_encrypt::decrypt::Decrypts<User>
           + Clone {
        record().path(segment!("users")).field(
            "name",
            ciphertext()
                .of::<Option<String>>()
                .index(equality())
                .index(ore::<String>())
                .path(segment!("name")),
        )
    }

    /// Where nothing is stated, the order index states its own type, and
    /// never a null. So a null in a field is refused before any key
    /// request, and the error names the field.
    #[tokio::test]
    async fn refuses_it_where_the_plaintext_is_never_null() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = record()
            .path(segment!("users"))
            .field(
                "name",
                ciphertext()
                    .index(equality())
                    .index(ore::<String>())
                    .path(segment!("name")),
            )
            .encrypt(User { name: None }, &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert_eq!(
            place(&refused),
            (Some("name"), None, vec![Step::Key(String::from("name"))]),
            "the error should name the field"
        );
        assert_eq!(
            field_type(refused),
            Some(Reason::FieldType),
            "a plaintext of `String` takes no null"
        );
    }

    #[tokio::test]
    async fn writes_no_order_term_for_it() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let encrypted = users()
            .encrypt(User { name: None }, &keyset)
            .await
            .expect("a null should be sealed");
        let CipherText::Map(fields) = &encrypted else {
            panic!("expected a map of fields, got: {encrypted:?}");
        };
        let keys_of_name = fields
            .iter()
            .find(|(name, _)| name == "name")
            .map(|(_, outputs)| keys(outputs));
        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(
            keys_of_name.as_deref(),
            Some(&["c".to_owned(), "eq".to_owned()][..]),
            "a null should have its ciphertext and its equality term, and no order term"
        );
        assert_eq!(
            opened,
            User { name: None },
            "the null should open as a null"
        );
    }

    #[tokio::test]
    async fn writes_the_order_term_of_a_value_beside_it() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let encrypted = users()
            .encrypt(
                User {
                    name: Some("Ada".to_owned()),
                },
                &keyset,
            )
            .await
            .expect("the value should be sealed");
        let CipherText::Map(fields) = &encrypted else {
            panic!("expected a map of fields, got: {encrypted:?}");
        };
        let keys_of_name = fields
            .iter()
            .find(|(name, _)| name == "name")
            .map(|(_, outputs)| keys(outputs));

        assert_eq!(
            keys_of_name.as_deref(),
            Some(&["c".to_owned(), "eq".to_owned(), "ore".to_owned()][..]),
            "a value should have its ciphertext and both terms"
        );
    }

    #[tokio::test]
    async fn writes_no_order_term_for_a_null_element_of_a_sequence() {
        let cipher = stack_cipher().await;

        let encrypted = sequence()
            .each(
                ciphertext()
                    .of::<Option<u32>>()
                    .index(ope::<u32>())
                    .path(segment!("ages")),
            )
            .encrypt(vec![Some(18u32), None], &cipher.default_keyset())
            .await
            .expect("each element should be sealed");

        let CipherText::Sequence(elements) = encrypted else {
            panic!("expected a sequence, got: {encrypted:?}");
        };
        let each: Vec<Vec<String>> = elements.iter().map(keys).collect();
        assert_eq!(
            each,
            [vec!["c", "ope"], vec!["c"]],
            "a value should have its term, and a null none"
        );
    }

    /// A value as a host walks it. A host walks its null as the scalar
    /// `(None, Physical::Null)`, and not as a call to `null()`. The two
    /// mean the same.
    enum HostValue {
        Null,
        Age(u32),
    }

    impl Encrypt for HostValue {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Null => sink.scalar(None, Physical::Null),
                Self::Age(age) => age.visit(sink),
            }
        }
    }

    /// The null of a host is the null leaf, as the null of text is.
    impl stack_encrypt::EncryptNull for HostValue {}

    /// The elements of `ages`: an age, then a null that a host walks.
    fn ages() -> Vec<HostValue> {
        vec![HostValue::Age(18), HostValue::Null]
    }

    /// Under a plaintext that can be null, each of the three schemes writes
    /// no order term for a null that a host walks. The null is still
    /// sealed, and opens as a null.
    #[tokio::test]
    async fn writes_no_order_term_for_a_null_that_a_host_walks_as_a_scalar() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let ope_ages = || {
            sequence().each(
                ciphertext()
                    .of::<Option<u32>>()
                    .index(ope::<u32>())
                    .path(segment!("ages")),
            )
        };

        let ore = sequence()
            .each(
                ciphertext()
                    .of::<Option<u32>>()
                    .index(ore::<u32>())
                    .path(segment!("ages")),
            )
            .encrypt(ages(), &keyset)
            .await
            .expect("each element should be sealed under ORE");
        let ope = ope_ages()
            .encrypt(ages(), &keyset)
            .await
            .expect("each element should be sealed under OPE");
        let ore_block = sequence()
            .each(
                ciphertext()
                    .of::<Option<u32>>()
                    .index(ore_block::<u32>())
                    .path(segment!("ages")),
            )
            .encrypt(ages(), &keyset)
            .await
            .expect("each element should be sealed under block ORE");
        let each = |encrypted: &StackCipherText| match encrypted {
            CipherText::Sequence(elements) => elements.iter().map(keys).collect::<Vec<_>>(),
            other => panic!("expected a sequence, got: {other:?}"),
        };
        let (ore_keys, ope_keys, ore_block_keys) = (each(&ore), each(&ope), each(&ore_block));
        let opened: Vec<Option<u32>> = ope_ages()
            .decrypt(ope, &cipher)
            .await
            .expect("the sequence should open");

        assert_eq!(ore_keys, [vec!["c", "ore"], vec!["c"]], "ORE");
        assert_eq!(ope_keys, [vec!["c", "ope"], vec!["c"]], "OPE");
        assert_eq!(
            ore_block_keys,
            [vec!["c", "ore_block"], vec!["c"]],
            "block ORE"
        );
        assert_eq!(
            opened,
            [Some(18), None],
            "the null that a host walks should open as a null"
        );
    }

    /// Where nothing is stated, an order index states its own type, and
    /// never a null. So each of the three schemes refuses a null that a
    /// host walks, as it refuses a call to `null()`. The error names the
    /// row, before any key request.
    #[tokio::test]
    async fn refuses_a_null_that_a_host_walks_as_a_scalar_where_the_plaintext_is_never_null() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let ore = sequence()
            .each(ciphertext().index(ore::<u32>()).path(segment!("ages")))
            .encrypt(ages(), &keyset)
            .pending();
        let ope = sequence()
            .each(ciphertext().index(ope::<u32>()).path(segment!("ages")))
            .encrypt(ages(), &keyset)
            .pending();
        let ore_block = sequence()
            .each(
                ciphertext()
                    .index(ore_block::<u32>())
                    .path(segment!("ages")),
            )
            .encrypt(ages(), &keyset)
            .pending();
        let failed = [
            ore.context().has_failed(),
            ope.context().has_failed(),
            ore_block.context().has_failed(),
        ];
        let refused = [ore.await.err(), ope.await.err(), ore_block.await.err()];

        assert_eq!(
            failed, [true; 3],
            "each call should fail before any key is requested"
        );
        for (scheme, refused) in ["ORE", "OPE", "block ORE"].into_iter().zip(refused) {
            assert_eq!(
                place(&refused),
                (None, Some(1), vec![]),
                "the error under {scheme} should name the second row"
            );
            assert_eq!(
                field_type(refused),
                Some(Reason::FieldType),
                "a plaintext of `u32` under {scheme} takes no null"
            );
        }
    }

    /// A user whose nickname can be missing.
    #[derive(Encrypt, Decrypt, Zeroize, Debug, PartialEq)]
    struct Member {
        nickname: Option<String>,
    }

    #[tokio::test]
    async fn seals_a_null_of_text_and_writes_no_order_term_for_it() {
        let cipher = stack_cipher().await;
        let members = || {
            record().path(segment!("members")).field(
                "nickname",
                ciphertext()
                    .of::<Option<String>>()
                    .index(ore_block::<String>())
                    .path(segment!("nickname")),
            )
        };

        let encrypted = members()
            .encrypt(Member { nickname: None }, &cipher.default_keyset())
            .await
            .expect("a record with a null of text should be encrypted");
        let CipherText::Map(fields) = &encrypted else {
            panic!("expected a map of fields, got: {encrypted:?}");
        };
        let nickname: Vec<(String, Vec<String>)> = fields
            .iter()
            .map(|(name, outputs)| (name.clone(), keys(outputs)))
            .collect();
        let opened: Member = members()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(
            nickname,
            [("nickname".to_owned(), vec!["c".to_owned()])],
            "a null of text should be sealed, with no order term"
        );
        assert_eq!(
            opened,
            Member { nickname: None },
            "the null should open as a null"
        );
    }
}

mod given_an_encrypted_value {
    use super::*;

    #[tokio::test]
    async fn decrypts_it_without_reading_the_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = ciphertext()
            .index(ore_block::<u32>())
            .path(segment!("users"))
            .path(segment!("age"));
        let mut encrypted = stored(&keyset, age, 34u32).await;
        // A term that the declaration would refuse, if it read it.
        if let CipherText::Map(outputs) = &mut encrypted {
            for (key, node) in outputs.iter_mut() {
                if key == "ore_block" {
                    *node = CipherText::Term(stack_encrypt::Term::new(vec![0]));
                }
            }
        }

        let opened: u32 = age
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open the value");

        assert_eq!(opened, 34, "the opened value should be the sealed value");
    }

    #[tokio::test]
    async fn decrypts_a_value_that_has_no_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let no_term = stored(&keyset, ciphertext().path(segment!("users")), 34u32).await;

        let opened: u32 = ciphertext()
            .index(ore::<u32>())
            .path(segment!("users"))
            .decrypt(no_term, &cipher)
            .await
            .expect("a value with no term should decrypt");

        assert_eq!(opened, 34, "the opened value should be the sealed value");
    }
}

mod given_a_term_alone {
    use super::*;

    #[tokio::test]
    async fn writes_the_term_that_is_stored_under_the_same_context() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let alone = stored(
            &keyset,
            ope::<u32>()
                .path(segment!("users"))
                .path(segment!("age"))
                .partition(TenantId(7u64)),
            34u32,
        )
        .await;
        let beside = stored(
            &keyset,
            ciphertext()
                .index(ope::<u32>())
                .path(segment!("users"))
                .path(segment!("age"))
                .partition(TenantId(7u64)),
            34u32,
        )
        .await;

        assert_eq!(
            keys(&alone),
            ["ope"],
            "a term alone should write the term only"
        );
        assert_eq!(
            term(&alone, "ope"),
            term(&beside, "ope"),
            "a term alone should be the term stored beside the ciphertext"
        );
    }
}

/// The term of a declaration is the term of the older index of the same
/// scheme. The keyset, the context, and the value are the same. The tests
/// check each kind that an order index takes.
mod given_the_older_derivation {
    use super::*;
    use stack_encrypt::context::AcceptsContext;
    use stack_encrypt::target::EncryptTarget;

    /// The context that the older code is given for the paths `users`,
    /// `age`.
    type OlderContext<T, S> = <<T as EncryptTarget<S>>::ContextInput as AcceptsContext>::Value;

    /// The older ORE term of `value` under `users/age`.
    async fn older_ore<S>(keyset: &KeysetCipher<'_, FakeDataKeySource>, value: S) -> Vec<u8>
    where
        S: EncryptInto + stack_encrypt::Orderable,
        OreTerm<S>: EncryptTarget<S>,
        <OreTerm<S> as EncryptTarget<S>>::ContextInput: AcceptsContext,
        NonEmpty<Label>: Into<OlderContext<OreTerm<S>, S>>,
    {
        let older: OreTerm<S> = value
            .encrypt_into_with_context(keyset, users_age())
            .await
            .expect("the older code should derive the ORE term");
        older.to_bytes()
    }

    /// The older OPE term of `value` under `users/age`.
    async fn older_ope<S>(keyset: &KeysetCipher<'_, FakeDataKeySource>, value: S) -> Vec<u8>
    where
        S: EncryptInto + stack_encrypt::Orderable,
        OpeTerm<S>: EncryptTarget<S>,
        <OpeTerm<S> as EncryptTarget<S>>::ContextInput: AcceptsContext,
        NonEmpty<Label>: Into<OlderContext<OpeTerm<S>, S>>,
    {
        let older: OpeTerm<S> = value
            .encrypt_into_with_context(keyset, users_age())
            .await
            .expect("the older code should derive the OPE term");
        older.to_bytes()
    }

    /// The older block ORE term of `value` under `users/age`.
    async fn older_ore_block<S>(
        keyset: &KeysetCipher<'_, FakeDataKeySource>,
        value: S,
    ) -> OreBlockTerm<S>
    where
        S: EncryptInto + stack_encrypt::Orderable,
        OreBlockTerm<S>: EncryptTarget<S>,
        <OreBlockTerm<S> as EncryptTarget<S>>::ContextInput: AcceptsContext,
        NonEmpty<Label>: Into<OlderContext<OreBlockTerm<S>, S>>,
    {
        value
            .encrypt_into_with_context(keyset, users_age())
            .await
            .expect("the older code should derive the block ORE term")
    }

    /// The three terms that a declaration with each order index stores for
    /// `value` under the paths `users`, `age`: ORE, OPE, and block ORE.
    async fn declared<S, V>(
        keyset: &KeysetCipher<'_, FakeDataKeySource>,
        value: impl Fn() -> V,
    ) -> [Vec<u8>; 3]
    where
        S: OrderValue<Declared = S>,
        V: Encrypt,
        // Whether an order index answers `op::Eq` depends on `S`. So a
        // declaration generic over `S` states that its indexes take it.
        stack_encrypt::encrypt::Indexed<
            stack_encrypt::encrypt::Ciphertext,
            stack_encrypt::encrypt::OrderIndex<stack_encrypt::Ore, S>,
        >: stack_encrypt::encrypt::adapters::OneIndexForEachOperator,
        stack_encrypt::encrypt::Indexed<
            stack_encrypt::encrypt::Ciphertext,
            stack_encrypt::encrypt::OrderIndex<stack_encrypt::Ope, S>,
        >: stack_encrypt::encrypt::adapters::OneIndexForEachOperator,
        stack_encrypt::encrypt::Indexed<
            stack_encrypt::encrypt::Ciphertext,
            stack_encrypt::encrypt::OrderIndex<stack_encrypt::OreBlock, S>,
        >: stack_encrypt::encrypt::adapters::OneIndexForEachOperator,
        stack_encrypt::encrypt::Path<
            stack_encrypt::encrypt::Path<
                stack_encrypt::encrypt::Indexed<
                    stack_encrypt::encrypt::Ciphertext,
                    stack_encrypt::encrypt::OrderIndex<stack_encrypt::Ore, S>,
                >,
                stack_encrypt::context::PathSegment,
            >,
            stack_encrypt::context::PathSegment,
        >: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<V>,
        stack_encrypt::encrypt::Path<
            stack_encrypt::encrypt::Path<
                stack_encrypt::encrypt::Indexed<
                    stack_encrypt::encrypt::Ciphertext,
                    stack_encrypt::encrypt::OrderIndex<stack_encrypt::Ope, S>,
                >,
                stack_encrypt::context::PathSegment,
            >,
            stack_encrypt::context::PathSegment,
        >: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<V>,
        stack_encrypt::encrypt::Path<
            stack_encrypt::encrypt::Path<
                stack_encrypt::encrypt::Indexed<
                    stack_encrypt::encrypt::Ciphertext,
                    stack_encrypt::encrypt::OrderIndex<stack_encrypt::OreBlock, S>,
                >,
                stack_encrypt::context::PathSegment,
            >,
            stack_encrypt::context::PathSegment,
        >: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<V>,
    {
        let ore = stored(
            keyset,
            ciphertext()
                .index(ore::<S>())
                .path(segment!("users"))
                .path(segment!("age")),
            value(),
        )
        .await;
        let ope = stored(
            keyset,
            ciphertext()
                .index(ope::<S>())
                .path(segment!("users"))
                .path(segment!("age")),
            value(),
        )
        .await;
        let block = stored(
            keyset,
            ciphertext()
                .index(ore_block::<S>())
                .path(segment!("users"))
                .path(segment!("age")),
            value(),
        )
        .await;
        [
            term(&ore, "ore"),
            term(&ope, "ope"),
            term(&block, "ore_block"),
        ]
    }

    /// The declaration's three terms of `value()` against the older terms:
    /// ORE and OPE byte for byte. Block ORE has a random nonce in each
    /// term, so its bytes differ each time. Its term is checked by the
    /// scheme's comparison. The older term of the same value orders equal
    /// to it. The older term of `above()`, a value above it, orders above
    /// it.
    async fn agree<S, V>(value: impl Fn() -> V, older: impl Fn() -> S, above: impl Fn() -> S)
    where
        V: Encrypt,
        S: EncryptInto + OrderValue<Declared = S>,
        OreTerm<S>: EncryptTarget<S>,
        <OreTerm<S> as EncryptTarget<S>>::ContextInput: AcceptsContext,
        NonEmpty<Label>: Into<OlderContext<OreTerm<S>, S>>,
        OpeTerm<S>: EncryptTarget<S>,
        <OpeTerm<S> as EncryptTarget<S>>::ContextInput: AcceptsContext,
        NonEmpty<Label>: Into<OlderContext<OpeTerm<S>, S>>,
        OreBlockTerm<S>: EncryptTarget<S>,
        <OreBlockTerm<S> as EncryptTarget<S>>::ContextInput: AcceptsContext,
        NonEmpty<Label>: Into<OlderContext<OreBlockTerm<S>, S>>,
        stack_encrypt::encrypt::Indexed<
            stack_encrypt::encrypt::Ciphertext,
            stack_encrypt::encrypt::OrderIndex<stack_encrypt::Ore, S>,
        >: stack_encrypt::encrypt::adapters::OneIndexForEachOperator,
        stack_encrypt::encrypt::Indexed<
            stack_encrypt::encrypt::Ciphertext,
            stack_encrypt::encrypt::OrderIndex<stack_encrypt::Ope, S>,
        >: stack_encrypt::encrypt::adapters::OneIndexForEachOperator,
        stack_encrypt::encrypt::Indexed<
            stack_encrypt::encrypt::Ciphertext,
            stack_encrypt::encrypt::OrderIndex<stack_encrypt::OreBlock, S>,
        >: stack_encrypt::encrypt::adapters::OneIndexForEachOperator,
        stack_encrypt::encrypt::Path<
            stack_encrypt::encrypt::Path<
                stack_encrypt::encrypt::Indexed<
                    stack_encrypt::encrypt::Ciphertext,
                    stack_encrypt::encrypt::OrderIndex<stack_encrypt::Ore, S>,
                >,
                stack_encrypt::context::PathSegment,
            >,
            stack_encrypt::context::PathSegment,
        >: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<V>,
        stack_encrypt::encrypt::Path<
            stack_encrypt::encrypt::Path<
                stack_encrypt::encrypt::Indexed<
                    stack_encrypt::encrypt::Ciphertext,
                    stack_encrypt::encrypt::OrderIndex<stack_encrypt::Ope, S>,
                >,
                stack_encrypt::context::PathSegment,
            >,
            stack_encrypt::context::PathSegment,
        >: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<V>,
        stack_encrypt::encrypt::Path<
            stack_encrypt::encrypt::Path<
                stack_encrypt::encrypt::Indexed<
                    stack_encrypt::encrypt::Ciphertext,
                    stack_encrypt::encrypt::OrderIndex<stack_encrypt::OreBlock, S>,
                >,
                stack_encrypt::context::PathSegment,
            >,
            stack_encrypt::context::PathSegment,
        >: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<V>,
    {
        let cipher: StackCipher<FakeDataKeySource> = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let kind = std::any::type_name::<S>();

        let [ore, ope, block] = declared::<S, V>(&keyset, value).await;

        assert_eq!(
            ore,
            older_ore(&keyset, older()).await,
            "the ORE term of a declaration should be the older term, for {kind}"
        );
        assert_eq!(
            ope,
            older_ope(&keyset, older()).await,
            "the OPE term of a declaration should be the older term, for {kind}"
        );
        let block = OreBlockTerm::<S>::from_bytes(block).expect("a block ORE term");
        assert_eq!(
            block.compare(&older_ore_block(&keyset, older()).await),
            Some(std::cmp::Ordering::Equal),
            "the block ORE term of a declaration should order as the older term of the same value, for {kind}"
        );
        assert_eq!(
            block.compare(&older_ore_block(&keyset, above()).await),
            Some(std::cmp::Ordering::Less),
            "the block ORE term of a declaration should order below the older term of a value above it, for {kind}"
        );
    }

    #[tokio::test]
    async fn derives_the_terms_of_an_unsigned_integer_of_each_width() {
        agree(|| 60_000u16, || 60_000u16, || 60_001u16).await;
        agree(
            || 4_000_000_000u32,
            || 4_000_000_000u32,
            || 4_000_000_001u32,
        )
        .await;
        agree(|| u64::MAX - 1, || u64::MAX - 1, || u64::MAX).await;
        agree(|| u128::MAX - 1, || u128::MAX - 1, || u128::MAX).await;
    }

    #[tokio::test]
    async fn derives_the_terms_of_a_signed_integer_of_each_width() {
        agree(|| -300i16, || -300i16, || 300i16).await;
        agree(|| -70_000i32, || -70_000i32, || 70_000i32).await;
        agree(|| -5_000_000_000i64, || -5_000_000_000i64, || 0i64).await;
        agree(|| i128::MIN, || i128::MIN, || i128::MAX).await;
    }

    #[tokio::test]
    async fn derives_the_terms_of_a_float_of_each_width() {
        agree(|| -0.0f32, || -0.0f32, || 1.5f32).await;
        agree(|| 2.25f64, || 2.25f64, || 2.5f64).await;
    }

    #[tokio::test]
    async fn derives_the_terms_of_text() {
        agree(
            || String::from("Ada"),
            || String::from("Ada"),
            || String::from("Bob"),
        )
        .await;
        // A reference to text is the text, as for the older index.
        agree(|| "café", || String::from("café"), || String::from("cafés")).await;
    }

    #[cfg(all(feature = "jiff", feature = "rust_decimal"))]
    #[tokio::test]
    async fn derives_the_terms_of_a_date_a_timestamp_and_a_decimal() {
        use stack_encrypt::value::{Date, Decimal, Timestamp};
        let day = |d: i8| Date::new(jiff::civil::date(2024, 2, d));
        let at = |s: i64| {
            Timestamp::new(jiff::Timestamp::new(s, 5).expect("in range")).expect("in range")
        };
        let price = |cents: i64| Decimal::new(rust_decimal::Decimal::new(cents, 2));

        agree(|| day(28), || day(28), || day(29)).await;
        agree(
            || at(1_700_000_000),
            || at(1_700_000_000),
            || at(1_700_000_001),
        )
        .await;
        agree(|| price(150), || price(150), || price(151)).await;
    }

    /// A field of a record gets the term of the type of its value: the walk
    /// gives the type. The term is the older term of that type.
    #[tokio::test]
    async fn derives_the_term_of_a_field_of_a_record_from_the_type_of_its_value() {
        #[derive(Encrypt)]
        struct User {
            age: u16,
        }
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let encrypted = record()
            .path(segment!("users"))
            .field(
                "age",
                ciphertext().index(ore::<u16>()).path(segment!("age")),
            )
            .encrypt(User { age: 60_000 }, &keyset)
            .await
            .expect("the record should be sealed");
        let CipherText::Map(fields) = encrypted else {
            panic!("expected a map of fields, got: {encrypted:?}");
        };
        let age = fields
            .into_iter()
            .find(|(name, _)| name == "age")
            .map(|(_, outputs)| outputs)
            .expect("the field `age`");

        assert_eq!(
            term(&age, "ore"),
            older_ore(&keyset, 60_000u16).await,
            "the term of a field should be the older term of a `u16` under `users/age`"
        );
    }
}

mod given_a_query_of_an_ordering {
    use super::*;

    #[tokio::test]
    async fn sends_the_term_that_is_stored_for_each_index() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let with_ore = ciphertext()
            .index(ore::<u32>())
            .path(segment!("users"))
            .path(segment!("age"));
        let with_ope = ciphertext()
            .index(ope::<u32>())
            .path(segment!("users"))
            .path(segment!("age"));

        let stored_ore = stored(&keyset, with_ore, 40u32).await;
        let stored_ope = stored(&keyset, with_ope, 40u32).await;
        let lt = with_ore.query::<op::Lt>().encrypt(40u32, &keyset).await;
        let lte = with_ore.query::<op::Lte>().encrypt(40u32, &keyset).await;
        let gt = with_ope.query::<op::Gt>().encrypt(40u32, &keyset).await;
        let gte = with_ope.query::<op::Gte>().encrypt(40u32, &keyset).await;

        for (operator, query, stored, key) in [
            ("lt", lt, &stored_ore, "ore"),
            ("lte", lte, &stored_ore, "ore"),
            ("gt", gt, &stored_ope, "ope"),
            ("gte", gte, &stored_ope, "ope"),
        ] {
            let query = query.expect("the query should be derived");
            assert_eq!(
                keys(&query),
                [key],
                "a query of {operator} should write the term only"
            );
            assert_eq!(
                term(&query, key),
                term(stored, key),
                "a query of {operator} should send the term that is stored"
            );
        }
    }

    #[tokio::test]
    async fn sends_a_block_ore_term_that_orders_as_the_stored_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .index(ore_block::<String>())
            .path(segment!("users"))
            .path(segment!("name"));

        let stored = stored(&keyset, name, String::from("Ada")).await;
        let query = name
            .query::<op::Gte>()
            .encrypt("Ada", &keyset)
            .await
            .expect("the query should be derived");
        let stored =
            OreBlockTerm::<String>::from_bytes(term(&stored, "ore_block")).expect("a term");
        let query = OreBlockTerm::<String>::from_bytes(term(&query, "ore_block")).expect("a term");

        assert_eq!(
            query.compare(&stored),
            Some(std::cmp::Ordering::Equal),
            "the full block ORE ciphertext of the query should order equal to the stored term"
        );
    }

    #[tokio::test]
    async fn takes_a_given_partition_on_the_call_and_drops_the_bind() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = ciphertext()
            .index(ore::<u32>())
            .path(segment!("users"))
            .path(segment!("age"))
            .partition(given::<TenantId<u64>>())
            .bind(given::<UniqueId<u128>>());

        let stored = age
            .encrypt(34u32, &keyset)
            .with_partition(TenantId(7))
            .with_bind(UniqueId(1))
            .await
            .expect("the value should be sealed");
        let query = age
            .query::<op::Lt>()
            .encrypt(34u32, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the query should be derived");
        let other_tenant = age
            .query::<op::Lt>()
            .encrypt(34u32, &keyset)
            .with_partition(TenantId(8))
            .await
            .expect("the query should be derived");

        assert_eq!(
            term(&query, "ore"),
            term(&stored, "ore"),
            "the query should be derived under the partition that the call gives"
        );
        assert_ne!(
            term(&other_tenant, "ore"),
            term(&stored, "ore"),
            "the query of another tenant should have another term"
        );
    }

    #[tokio::test]
    async fn refuses_text_with_no_normal_form_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(ore::<String>())
            .path(segment!("users"))
            .query::<op::Lt>()
            .encrypt("a\u{0378}b", &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the query should fail before any key is requested");
        assert!(
            matches!(refused, Some(Error::Term(TermError::Normalize(_)))),
            "the index should refuse text with an unassigned code point, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn sends_the_term_that_is_stored_under_a_segment_that_a_label_refuses() {
        // A path segment is any text that `segment!` takes. The rule of a
        // `Label` refuses each segment here. The first starts with a digit.
        // The second has a `/`. The third has a `(`.
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let fields = [
            ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("2fa_secret")),
            ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("a/b")),
            ciphertext()
                .index(ore::<u32>())
                .path(segment!("users (old)"))
                .path(segment!("age")),
        ];

        for field in fields {
            let stored = stored(&keyset, field, 40u32).await;
            let query = field
                .query::<op::Lt>()
                .encrypt(40u32, &keyset)
                .await
                .expect("the query should be derived");

            assert_eq!(
                term(&query, "ore"),
                term(&stored, "ore"),
                "the query should send the term that is stored"
            );
        }
    }
}

mod given_a_query_of_between {
    use super::*;
    use stack_encrypt::index::RangeQuery;
    use stack_encrypt::target::EncryptTarget;
    use stack_encrypt::Encrypted;

    #[derive(Zeroize)]
    struct Person {
        age: u32,
    }

    #[derive(EncryptTarget)]
    #[stash(struct = Person, scope = "users")]
    struct EncryptedPerson {
        age: Encrypted<OreTerm<u32>>,
    }

    /// The two terms of the sequence under `key`: the low bound, then the
    /// high bound.
    pub(super) fn bounds(encrypted: &StackCipherText, key: &str) -> (Vec<u8>, Vec<u8>) {
        let CipherText::Map(outputs) = encrypted else {
            panic!("expected a map of outputs, got: {encrypted:?}");
        };
        let node = outputs
            .iter()
            .find_map(|(at, node)| (at == key).then_some(node))
            .unwrap_or_else(|| panic!("expected a node under `{key}`, got: {encrypted:?}"));
        match node {
            CipherText::Sequence(terms) => match terms.as_slice() {
                [CipherText::Term(low), CipherText::Term(high)] => {
                    (low.as_bytes().to_vec(), high.as_bytes().to_vec())
                }
                other => panic!("expected two terms, got: {other:?}"),
            },
            other => panic!("expected a sequence of two terms, got: {other:?}"),
        }
    }

    fn age() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
           + Encrypts<u32>
           + stack_encrypt::encrypt::Queries<
        op::Between,
        Query: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<(u32, u32)>,
    > + Clone {
        ciphertext()
            .index(ore::<u32>())
            .path(segment!("users"))
            .path(segment!("age"))
    }

    #[tokio::test]
    async fn sends_the_two_terms_of_the_older_range_query() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let older: RangeQuery<OreTerm<u32>> = EncryptedPerson::AGE
            .between(18u32, 65u32)
            .encrypt(&keyset)
            .await
            .expect("the older code should derive the range");
        let query = age()
            .query::<op::Between>()
            .encrypt((18u32, 65u32), &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["ore"],
            "a query of `op::Between` should write one node, under the key of its index"
        );
        let stored: EncryptedPerson = Person { age: 65 }
            .encrypt_into(&keyset)
            .await
            .expect("the record should be sealed");

        assert_eq!(
            bounds(&query, "ore"),
            (older.lo().to_bytes(), older.hi().to_bytes()),
            "the query should send the low term, then the high term, of the older range query"
        );
        assert_eq!(
            older.hi(),
            &stored.age.terms,
            "the older range query should find the term that the older record stores"
        );
    }

    #[tokio::test]
    async fn sends_the_term_that_is_stored_for_each_bound() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let young = stored(&keyset, age(), 18u32).await;
        let old = stored(&keyset, age(), 65u32).await;
        let query = age()
            .query::<op::Between>()
            .encrypt((18u32, 65u32), &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            bounds(&query, "ore"),
            (term(&young, "ore"), term(&old, "ore")),
            "each bound should have the term that is stored for its value"
        );
    }

    #[tokio::test]
    async fn sends_the_bounds_in_the_order_given() {
        // The older range query does not compare its bounds. Nor does
        // this one: a low bound above the high bound finds nothing.
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let forward = age()
            .query::<op::Between>()
            .encrypt((18u32, 65u32), &keyset)
            .await
            .expect("the query should be derived");
        let backward = age()
            .query::<op::Between>()
            .encrypt((65u32, 18u32), &keyset)
            .await
            .expect("the query should be derived");

        let (low, high) = bounds(&forward, "ore");
        assert_eq!(
            bounds(&backward, "ore"),
            (high, low),
            "the bounds should be sent in the order of the pair"
        );
    }

    #[tokio::test]
    async fn takes_text_by_reference_for_each_bound() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .index(ope::<String>())
            .path(segment!("users"))
            .path(segment!("name"));

        let ada = stored(&keyset, name, String::from("Ada")).await;
        let bob = stored(&keyset, name, String::from("Bob")).await;
        let query = name
            .query::<op::Between>()
            .encrypt(("Ada", "Bob"), &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            bounds(&query, "ope"),
            (term(&ada, "ope"), term(&bob, "ope")),
            "a bound given by reference should have the term of the text it refers to"
        );
    }

    #[tokio::test]
    async fn writes_the_label_nodes_before_the_bounds() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = ciphertext()
            .index(ore_block::<u32>())
            .path(label(segment!("users")))
            .path(label(segment!("age")))
            .partition(label(TenantId(7u64)));

        let stored = stored(&keyset, age, 40u32).await;
        let query = age
            .query::<op::Between>()
            .encrypt((18u32, 65u32), &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["path", "tenant_id", "ore_block"],
            "a query of `op::Between` should write the label nodes, then the two terms"
        );
        assert_eq!(
            label_nodes(&query),
            label_nodes(&stored),
            "the label nodes of the query should have the bytes of the stored ones"
        );
    }

    #[tokio::test]
    async fn refuses_a_bound_that_block_ore_cannot_take_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(ore_block::<String>())
            .path(segment!("users"))
            .query::<op::Between>()
            .encrypt((String::from("Ada"), "a".repeat(2000)), &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the query should fail before any key is requested");
        assert!(
            matches!(refused, Some(Error::Term(TermError::OreBlockTooLong))),
            "block ORE should refuse a bound over its limit, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_bound_with_no_normal_form_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(ore::<String>())
            .path(segment!("users"))
            .query::<op::Between>()
            .encrypt(("a\u{0378}b", "z"), &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the query should fail before any key is requested");
        assert!(
            matches!(refused, Some(Error::Term(TermError::Normalize(_)))),
            "the index should refuse text with an unassigned code point, got: {refused:?}"
        );
    }
}

/// A query of an ordering writes the label nodes of the stored value before
/// its term, as a query of `op::Eq` does. The `path` node comes first, then
/// the node of each labelled partition.
mod given_a_query_of_an_ordering_under_labels {
    use super::*;

    #[tokio::test]
    async fn writes_the_path_node_of_a_labelled_path_then_the_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = ciphertext()
            .index(ore::<u32>())
            .path(label(segment!("users")))
            .path(label(segment!("age")));

        let stored = stored(&keyset, age, 40u32).await;
        let query = age
            .query::<op::Lt>()
            .encrypt(40u32, &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["path", "ore"],
            "a query of an ordering should write the label of its path, then the term"
        );
        assert_eq!(
            label_nodes(&query),
            label_nodes(&stored),
            "the `path` node of the query should have the bytes of the stored one"
        );
        assert_eq!(
            term(&query, "ore"),
            term(&stored, "ore"),
            "the query should send the term that is stored"
        );
    }

    #[tokio::test]
    async fn writes_the_partition_node_of_a_labelled_partition_then_the_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = ciphertext()
            .index(ope::<u32>())
            .path(segment!("users"))
            .path(segment!("age"))
            .partition(label(given::<TenantId<u64>>()));

        let stored = age
            .encrypt(40u32, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the value should be sealed");
        let query = age
            .query::<op::Gte>()
            .encrypt(40u32, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["tenant_id", "ope"],
            "a query of an ordering should write the label of its partition, then the term"
        );
        assert_eq!(
            label_nodes(&query),
            label_nodes(&stored),
            "the `tenant_id` node of the query should have the bytes of the stored one"
        );
        assert_eq!(
            term(&query, "ope"),
            term(&stored, "ope"),
            "the query should send the term that is stored"
        );
    }

    #[tokio::test]
    async fn writes_the_path_node_then_the_partition_node_then_the_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let name = ciphertext()
            .index(ore_block::<String>())
            .path(label(segment!("users")))
            .path(label(segment!("name")))
            .partition(label(TenantId(7u64)));

        let stored = stored(&keyset, name, String::from("Ada")).await;
        let query = name
            .query::<op::Gt>()
            .encrypt("Ada", &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["path", "tenant_id", "ore_block"],
            "a query should write the label of its path, then the label of its partition, \
             then the term"
        );
        assert_eq!(
            label_nodes(&query),
            label_nodes(&stored),
            "the query should write the label nodes of the stored value, with the same bytes \
             and in the same order"
        );
    }
}

mod given_an_integer_literal {
    use super::given_a_query_of_between::bounds;
    use super::*;

    #[tokio::test]
    async fn queries_at_the_declared_type() {
        // A literal with no suffix takes the type of the order index: here
        // `u32`, and not `i32`. So the query finds the stored value.
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let age = ciphertext()
            .index(ore::<u32>())
            .path(segment!("users"))
            .path(segment!("age"));

        let stored = stored(&keyset, age, 40u32).await;
        let query = age
            .query::<op::Lt>()
            .encrypt(40, &keyset)
            .await
            .expect("the query should be derived");
        let range = age
            .query::<op::Between>()
            .encrypt((40, 40), &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            term(&query, "ore"),
            term(&stored, "ore"),
            "the query of `40` should send the term of `40u32`"
        );
        assert_eq!(
            bounds(&range, "ore"),
            (term(&stored, "ore"), term(&stored, "ore")),
            "each bound of `(40, 40)` should send the term of `40u32`"
        );
    }
}

/// A value whose type is known only at run time, such as the value of a
/// field of a binding, is a frame. The walk gives each scalar of it at the
/// type that the frame holds. The order index converts the scalar to its
/// declared type.
#[cfg(feature = "dynamic")]
mod given_a_value_whose_type_is_known_at_run_time {

    use super::*;
    use common::frames::frame;
    use stack_encrypt::dynamic::frame::OwnedFrame;

    /// A record of users, with an order index over `u32` on the age.
    fn users() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
           + Encrypts<HashMap<String, OwnedFrame>>
           + Encrypts<Person> {
        record().path(segment!("users")).field(
            "age",
            ciphertext().index(ore::<u32>()).path(segment!("age")),
        )
    }

    /// A user, with the age of the declared type.
    #[derive(Encrypt)]
    struct Person {
        age: u32,
    }

    /// A row of `users()` whose age is `age`, as a frame.
    fn row(age: OwnedFrame) -> HashMap<String, OwnedFrame> {
        HashMap::from([(String::from("age"), age)])
    }

    /// The ORE term of the field `age` in `encrypted`.
    fn age_term(encrypted: &StackCipherText) -> Vec<u8> {
        let CipherText::Map(fields) = encrypted else {
            panic!("expected a map of fields, got: {encrypted:?}");
        };
        let (_, outputs) = fields
            .iter()
            .find(|(name, _)| name == "age")
            .expect("the record should have the field `age`");
        term(outputs, "ore")
    }

    #[tokio::test]
    async fn derives_the_term_of_the_declared_type_in_a_field_of_a_record() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let declared = age_term(&stored(&keyset, users(), Person { age: 34 }).await);
        let narrower = age_term(&stored(&keyset, users(), row(frame(34u16))).await);
        let wider = age_term(&stored(&keyset, users(), row(frame(34u64))).await);

        assert_eq!(
            narrower, declared,
            "a `u16` of 34 should have the term of `34u32`"
        );
        assert_eq!(
            wider, declared,
            "a `u64` of 34 should have the term of `34u32`"
        );
    }

    #[tokio::test]
    async fn derives_the_term_of_the_declared_type_for_each_element_of_a_sequence() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let ages = sequence().each(
            ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("age")),
        );
        let declared = stored(
            &keyset,
            ciphertext()
                .index(ore::<u32>())
                .path(segment!("users"))
                .path(segment!("age")),
            34u32,
        )
        .await;

        let encrypted = ages
            .encrypt(vec![frame(34u16), frame(34u64)], &keyset)
            .await
            .expect("each element should be sealed");
        let CipherText::Sequence(elements) = encrypted else {
            panic!("expected a sequence, got: {encrypted:?}");
        };

        for element in &elements {
            assert_eq!(
                term(element, "ore"),
                term(&declared, "ore"),
                "34 of any width should have the term of `34u32`"
            );
        }
    }

    #[tokio::test]
    async fn refuses_a_value_that_does_not_convert_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        for age in [frame(u64::MAX), frame(-1i32), frame("34"), frame(34.0f64)] {
            let call = users().encrypt(row(age), &keyset).pending();

            let failed = call.context().has_failed();
            let refused = call.await.err();

            assert!(failed, "the call should fail before any key is requested");
            assert_eq!(
                field_type(refused),
                Some(Reason::FieldType),
                "a value that does not convert to `u32` should be refused"
            );
        }
    }

    #[tokio::test]
    async fn refuses_an_element_that_does_not_convert_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = sequence()
            .each(ciphertext().index(ore::<u32>()).path(segment!("ages")))
            .encrypt(vec![frame(34u32), frame(u64::MAX)], &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert_eq!(
            place(&refused),
            (None, Some(1), Vec::new()),
            "the error should name the row of the element"
        );
        assert_eq!(
            field_type(refused),
            Some(Reason::FieldType),
            "an element that does not fit `u32` should be refused"
        );
    }

    /// A value of another type is refused at its place in the value. The
    /// refusal names the field, each element on the way, and the row of a
    /// batch. These are the cases that the compiler does not check.
    mod where_the_refused_value_is {
        use stack_encrypt::error::refusal::Step;

        use super::*;

        /// The field, the row, and the steps of the place of `refused`.
        fn place_of(refused: Option<Error>) -> (Option<String>, Option<usize>, Vec<Step>) {
            match refused {
                Some(Error::Input(refusal)) => (
                    refusal.field().map(str::to_owned),
                    refusal.row(),
                    refusal
                        .location()
                        .map(|place| place.steps().to_vec())
                        .unwrap_or_default(),
                ),
                other => panic!("expected the refusal of an input, got: {other:?}"),
            }
        }

        fn age() -> Step {
            Step::Key(String::from("age"))
        }

        #[tokio::test]
        async fn names_the_field_of_one_record() {
            let cipher = stack_cipher().await;
            let keyset = cipher.default_keyset();

            let refused = users().encrypt(row(frame(u64::MAX)), &keyset).await.err();

            assert_eq!(
                place_of(refused),
                (Some(String::from("age")), None, vec![age()]),
                "the refusal should name the field, and no row"
            );
        }

        #[tokio::test]
        async fn names_the_row_and_the_field_in_a_batch() {
            let cipher = stack_cipher().await;
            let keyset = cipher.default_keyset();

            let row_of_users = record().path(segment!("users")).field(
                "age",
                ciphertext().index(ore::<u32>()).path(segment!("age")),
            );

            let refused = sequence()
                .each(row_of_users)
                .encrypt(vec![row(frame(34u32)), row(frame(u64::MAX))], &keyset)
                .await
                .err();

            assert_eq!(
                place_of(refused),
                (Some(String::from("age")), Some(1), vec![age()]),
                "the refusal should name the second row, then the field"
            );
        }

        #[tokio::test]
        async fn names_the_field_and_the_element_of_a_sequence_in_a_field() {
            let cipher = stack_cipher().await;
            let keyset = cipher.default_keyset();
            let ages = record().path(segment!("users")).field(
                "ages",
                sequence().each(ciphertext().index(ore::<u32>()).path(segment!("ages"))),
            );
            let value =
                HashMap::from([(String::from("ages"), vec![frame(34u32), frame(u64::MAX)])]);

            let refused = ages.encrypt(value, &keyset).await.err();

            assert_eq!(
                place_of(refused),
                (
                    Some(String::from("ages")),
                    None,
                    vec![Step::Key(String::from("ages")), Step::Index(1)]
                ),
                "the refusal should name the field, then the second element"
            );
        }
    }
}
