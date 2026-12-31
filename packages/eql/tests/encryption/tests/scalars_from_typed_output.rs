//! The stored EQL v4 scalar types other than text, built from the typed
//! output of a declaration, and opened by it.
//!
//! Each number, date, and timestamp family has a storage type, an equality
//! type, and three order types. A number has no equality term beside its order term, because its
//! order index answers `=` too. So each type has one declaration:
//!
//! | Type | Declaration |
//! |---|---|
//! | `Integer` | `ciphertext().of::<i32>()` |
//! | `IntegerEq` | `ciphertext().of::<i32>().index(equality())` |
//! | `IntegerOrdOre` | `ciphertext().of::<i32>().index(ore_block::<i32>())` |
//! | `IntegerOrd`, `IntegerOrdOpe` | `ciphertext().of::<i32>().index(ope::<i32>())` |
//!
//! Each declaration has a path of two labels: the table, then the column.
//! A test compares the value of the declaration with the value of the
//! older target. It does so for each type and each edge value of its
//! family, with one keyset and column:
//!
//! - `v`, `i`, `hm`, and `op` are equal. A block ORE term has a random
//!   nonce. So the test compares the order of the two `ob` terms: they
//!   tie.
//! - The older target opens the `c` of the declaration, and the
//!   declaration opens the `c` of the older target, through `into_output`.
//! - The declaration refuses the value of another column before it asks
//!   for a key.
//! - A declaration with a labelled tenant stores it in `l`, and opens the
//!   value with it after a round trip through JSON.
//!
//! A storage type and an equality type are also built from a declaration
//! of an `Option` of the plaintext. A test checks this for `Integer` and
//! `IntegerEq`, with a null and with a value. Each side opens the value of
//! the other.
//!
//! The `boolean` family has one type, `Boolean`, with no term. The
//! declaration of a `Boolean` is `ciphertext().of::<bool>()`, or
//! `of::<Option<bool>>()`.
//! The tests above run for it too, with `true` and `false`. Two more tests
//! cover it. The way back refuses the `c` of an `i32` in a `Boolean`,
//! before any key request. A declaration opens the frozen `active` column
//! of `fixtures/stored_v4_rows_v1.json` through `into_output`.
//!
//! Each plaintext here has a fixed width. So the way back refuses a `c` of
//! another width before any key request. A `c` of another type of the same
//! width, an `f32` for an `i32`, passes the way back. Decryption refuses it
//! after a key request.
//!
//! The tests compare a plaintext by its frame. So a NaN is compared by its bits,
//! and a date, a timestamp, or a decimal needs no `PartialEq`.

mod common;

use std::sync::{Arc, Mutex};

use eql_bindings::encryption::IntoOutput as _;
use eql_bindings::v4::{bigint, date, double, integer, numeric, real, smallint, timestamp};
use eql_bindings::Identifier;
use stack_encrypt::context::{label, TenantId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::dynamic::frame::OwnedFrame;
use stack_encrypt::encrypt::{
    ciphertext, equality, ope, ore_block, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::output::Reader as _;
use stack_encrypt::{segment, DecryptFrom as _, Encrypt, EncryptInto as _, Error, NonEmpty};

/// What the key source of the tests has been asked for.
type Calls = Arc<Mutex<common::Calls>>;

/// The column `ledger`, `entry`, as the older target takes it.
fn column() -> NonEmpty<Identifier> {
    Identifier::for_column("ledger", "entry").expect("a column")
}

/// The frame of `value`: its type and its bytes.
fn frame<T>(value: T) -> Vec<u8>
where
    T: Encrypt,
{
    OwnedFrame::of(value)
        .expect("the value should have a frame")
        .frame()
        .as_bytes()
        .to_vec()
}

/// The number of data keys that the key source has been asked for.
fn keys_requested(calls: &Calls) -> usize {
    let calls = calls.lock().expect("the lock");
    calls.generate.len() + calls.retrieve.len()
}

/// `stored` with `i` naming the column `ledger`, `other`.
fn moved<STORED>(stored: &STORED) -> STORED
where
    STORED: serde::Serialize + serde::de::DeserializeOwned,
{
    let mut json = serde_json::to_value(stored).expect("an EQL value is JSON");
    json["i"]["c"] = serde_json::json!("other");
    serde_json::from_value(json).expect("the JSON should be the same EQL type")
}

/// The tests of one stored type, built by the declaration that the macro
/// `$declaration` writes.
///
/// `$terms` compares the terms of the declaration (`$declared`) with the
/// terms of the older target (`$older`) for the value named `$name`.
macro_rules! stored_type {
    (
        $test:ident: $type:ty, $declaration:ident,
        |$name:ident, $declared:ident, $older:ident| $terms:block
    ) => {
        #[tokio::test]
        async fn $test() {
            let (cipher, calls) = common::cipher().await;
            let keyset = cipher.default_keyset();
            for &($name, value) in VALUES {
                let $declared: $type = $declaration!()
                    .encrypt(value(), &keyset)
                    .typed()
                    .await
                    .unwrap_or_else(|error| panic!("{}: the declaration should seal: {error}", $name))
                    .transcode()
                    .unwrap_or_else(|error| panic!("{}: the EQL type should be built: {error}", $name));
                let $older: $type = value()
                    .encrypt_into_with_context(&keyset, column())
                    .await
                    .unwrap_or_else(|error| panic!("{}: the older target should seal: {error}", $name));

                assert_eq!($declared.v, $older.v, "{}: the two should have one `v`", $name);
                assert_eq!($declared.i, $older.i, "{}: the two should have one `i`", $name);
                $terms
                assert!(
                    $declared.l.is_empty(),
                    "{}: a declaration with no label but its path should write no `l`",
                    $name
                );

                let opened: Plaintext =
                    Plaintext::decrypt_from_with_context($declared.clone(), &cipher, column())
                        .await
                        .unwrap_or_else(|error| {
                            panic!("{}: the older target should open the value of the declaration: {error}", $name)
                        });
                assert_eq!(
                    frame(opened),
                    frame(value()),
                    "{}: the older target should open the value that the declaration sealed",
                    $name
                );

                let output = $older.clone().into_output().unwrap_or_else(|error| {
                    panic!("{}: the typed output should be built from the older value: {error}", $name)
                });
                let opened: Plaintext = $declaration!()
                    .decrypt_typed(output, &cipher)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("{}: the declaration should open the value of the older target: {error}", $name)
                    });
                assert_eq!(
                    frame(opened),
                    frame(value()),
                    "{}: the declaration should open the value that the older target sealed",
                    $name
                );

                let before = keys_requested(&calls);
                let output = moved(&$declared).into_output().unwrap_or_else(|error| {
                    panic!("{}: the typed output should be built: {error}", $name)
                });
                let refused: Result<Plaintext, Error> =
                    $declaration!().decrypt_typed(output, &cipher).await;
                assert!(
                    matches!(refused, Err(Error::ContextMismatch { .. })),
                    "{}: the value of another column should be refused, got: {:?}",
                    $name,
                    refused.err()
                );
                assert_eq!(
                    keys_requested(&calls),
                    before,
                    "{}: no key should be requested for another column",
                    $name
                );

                let tenant: $type = $declaration!()
                    .partition(label(TenantId(42u64)))
                    .encrypt(value(), &keyset)
                    .typed()
                    .await
                    .unwrap_or_else(|error| panic!("{}: the declaration should seal: {error}", $name))
                    .transcode()
                    .unwrap_or_else(|error| panic!("{}: the EQL type should be built: {error}", $name));
                assert_eq!(
                    serde_json::to_value(&tenant.l).expect("the JSON of l"),
                    serde_json::json!({ "tenant_id": 42 }),
                    "{}: `l` should have the tenant 42 as a JSON number",
                    $name
                );
                let json = serde_json::to_string(&tenant).expect("an EQL value is JSON");
                let tenant: $type =
                    serde_json::from_str(&json).expect("the JSON should be the same EQL type");
                let output = tenant.into_output().unwrap_or_else(|error| {
                    panic!("{}: the typed output should be built with its tenant: {error}", $name)
                });
                let opened: Plaintext = $declaration!()
                    .partition(label(TenantId(42u64)))
                    .decrypt_typed(output, &cipher)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("{}: the declaration should open the value with its tenant: {error}", $name)
                    });
                assert_eq!(
                    frame(opened),
                    frame(value()),
                    "{}: the declaration should open the value that it sealed for the tenant",
                    $name
                );
            }
        }
    };
}

/// The tests of one family. `$plaintext` is the type of its values.
/// `$values` are its edge values, each with a name.
macro_rules! family {
    (
        $family:ident: $eql:ident, $plaintext:ty,
        values = [$($value_name:literal => $value:expr),+ $(,)?],
        storage = $storage:ident,
        eq = $eq:ident,
        ord_ore = $ord_ore:ident,
        ord = $ord:ident,
        ord_ope = $ord_ope:ident $(,)?
    ) => {
        mod $family {
            use super::*;

            /// The plaintext of the family.
            type Plaintext = $plaintext;

            /// The edge values of the family, each with a name.
            const VALUES: &[(&str, fn() -> Plaintext)] = &[$(($value_name, || $value)),+];

            /// A ciphertext with no index.
            macro_rules! storage {
                () => {
                    ciphertext()
                        .of::<$plaintext>()
                        .path(label(segment!("ledger")))
                        .path(label(segment!("entry")))
                };
            }

            /// A ciphertext with an equality index.
            macro_rules! eq {
                () => {
                    ciphertext()
                        .of::<$plaintext>()
                        .index(equality())
                        .path(label(segment!("ledger")))
                        .path(label(segment!("entry")))
                };
            }

            /// A ciphertext with a block ORE index.
            macro_rules! ord_ore {
                () => {
                    ciphertext()
                        .of::<$plaintext>()
                        .index(ore_block::<$plaintext>())
                        .path(label(segment!("ledger")))
                        .path(label(segment!("entry")))
                };
            }

            /// A ciphertext with an OPE index.
            macro_rules! ope {
                () => {
                    ciphertext()
                        .of::<$plaintext>()
                        .index(ope::<$plaintext>())
                        .path(label(segment!("ledger")))
                        .path(label(segment!("entry")))
                };
            }

            stored_type!(builds_the_storage_type_as_the_older_target_does_and_each_opens_the_other: $eql::$storage, storage, |name, declared, older| {
                let _ = (&declared, &older, name);
            });

            stored_type!(builds_the_eq_type_as_the_older_target_does_and_each_opens_the_other: $eql::$eq, eq, |name, declared, older| {
                assert_eq!(declared.hm, older.hm, "{name}: the two should have one `hm`");
            });

            stored_type!(builds_the_ord_ore_type_as_the_older_target_does_and_each_opens_the_other: $eql::$ord_ore, ord_ore, |name, declared, older| {
                let ob = |stored: &$eql::$ord_ore| {
                    serde_json::to_value(&stored.ob).expect("an `ob` term is JSON")
                };
                assert_eq!(
                    common::ob_order(stringify!($ord_ore), &ob(&older), &ob(&declared)),
                    std::cmp::Ordering::Equal,
                    "{name}: the `ob` of the declaration should tie the `ob` of the older target"
                );
            });

            stored_type!(builds_the_ord_type_as_the_older_target_does_and_each_opens_the_other: $eql::$ord, ope, |name, declared, older| {
                assert_eq!(declared.op, older.op, "{name}: the two should have one `op`");
            });

            stored_type!(builds_the_ord_ope_type_as_the_older_target_does_and_each_opens_the_other: $eql::$ord_ope, ope, |name, declared, older| {
                assert_eq!(declared.op, older.op, "{name}: the two should have one `op`");
            });
        }
    };
}

family! {
    given_the_edge_values_of_the_smallint_family: smallint, i16,
    values = ["the minimum" => i16::MIN, "the maximum" => i16::MAX, "zero" => 0, "minus one" => -1],
    storage = Smallint, eq = SmallintEq, ord_ore = SmallintOrdOre, ord = SmallintOrd, ord_ope = SmallintOrdOpe,
}

family! {
    given_the_edge_values_of_the_integer_family: integer, i32,
    values = ["the minimum" => i32::MIN, "the maximum" => i32::MAX, "zero" => 0, "minus one" => -1],
    storage = Integer, eq = IntegerEq, ord_ore = IntegerOrdOre, ord = IntegerOrd, ord_ope = IntegerOrdOpe,
}

family! {
    given_the_edge_values_of_the_bigint_family: bigint, i64,
    values = ["the minimum" => i64::MIN, "the maximum" => i64::MAX, "zero" => 0, "minus one" => -1],
    storage = Bigint, eq = BigintEq, ord_ore = BigintOrdOre, ord = BigintOrd, ord_ope = BigintOrdOpe,
}

family! {
    given_the_edge_values_of_the_real_family: real, f32,
    values = [
        "the minimum" => f32::MIN,
        "the maximum" => f32::MAX,
        "zero" => 0.0,
        "minus zero" => -0.0,
        "minus one and a half" => -1.5,
        "minus infinity" => f32::NEG_INFINITY,
        "infinity" => f32::INFINITY,
        "NaN" => f32::NAN,
    ],
    storage = Real, eq = RealEq, ord_ore = RealOrdOre, ord = RealOrd, ord_ope = RealOrdOpe,
}

family! {
    given_the_edge_values_of_the_double_family: double, f64,
    values = [
        "the minimum" => f64::MIN,
        "the maximum" => f64::MAX,
        "zero" => 0.0,
        "minus zero" => -0.0,
        "minus one and a half" => -1.5,
        "minus infinity" => f64::NEG_INFINITY,
        "infinity" => f64::INFINITY,
        "NaN" => f64::NAN,
    ],
    storage = Double, eq = DoubleEq, ord_ore = DoubleOrdOre, ord = DoubleOrd, ord_ope = DoubleOrdOpe,
}

family! {
    given_the_edge_values_of_the_numeric_family: numeric, eql_bindings::v4::plaintext::Decimal,
    values = [
        "zero" => common::decimal_of(0, 0),
        "minus a cent" => common::decimal_of(-1, 2),
        "the largest mantissa" => common::decimal_of(79_228_162_514_264_337_593_543_950_335, 0),
        "the smallest mantissa" => common::decimal_of(-79_228_162_514_264_337_593_543_950_335, 0),
        "the largest scale" => common::decimal_of(1, 28),
    ],
    storage = Numeric, eq = NumericEq, ord_ore = NumericOrdOre, ord = NumericOrd, ord_ope = NumericOrdOpe,
}

family! {
    given_the_edge_values_of_the_date_family: date, eql_bindings::v4::plaintext::Date,
    values = [
        "1970-01-01" => common::date_of_days(0),
        "a day before 1970" => common::date_of_days(-1),
        "1969-07-20" => common::date_of_days(-165),
        "the first day of the year 1" => common::date_of_days(-719_162),
        "the last day of the year 9999" => common::date_of_days(2_932_896),
    ],
    storage = Date, eq = DateEq, ord_ore = DateOrdOre, ord = DateOrd, ord_ope = DateOrdOpe,
}

family! {
    given_the_edge_values_of_the_timestamp_family: timestamp, eql_bindings::v4::plaintext::Timestamp,
    values = [
        "the epoch" => common::timestamp_of(0, 0),
        "a microsecond before the epoch" => common::timestamp_of(-1, 999_999_000),
        "a time with a zone, 2024-03-10T02:30:00-05:00" => {
            let instant: jiff::Timestamp =
                "2024-03-10T02:30:00-05:00".parse().expect("a time with a zone");
            eql_bindings::v4::plaintext::Timestamp::new(instant).expect("an instant in range")
        },
        "1900-01-01" => common::timestamp_of(-2_208_988_800, 0),
        "the first instant of jiff" => eql_bindings::v4::plaintext::Timestamp::new(jiff::Timestamp::MIN)
            .expect("an instant in range"),
        "the last instant of jiff" => eql_bindings::v4::plaintext::Timestamp::new(jiff::Timestamp::MAX)
            .expect("an instant in range"),
    ],
    storage = Timestamp, eq = TimestampEq, ord_ore = TimestampOrdOre, ord = TimestampOrd, ord_ope = TimestampOrdOpe,
}

mod given_an_integer_eq_whose_c_is_the_sealed_value_of_an_i64 {
    use eql_bindings::encryption::OutputError;
    use stack_encrypt::index::EqualityTerm;
    use stack_encrypt::output::{Encrypted, HList};
    use stack_encrypt::SealedValueError;

    use super::*;

    /// The compiler refuses a declaration of an `i64` for an `IntegerEq`.
    /// JSON can still carry the `c` of a `BigintEq` into an `IntegerEq`.
    /// The way back refuses it before any key request: the sealed value
    /// does not have the length of an `i32`.
    #[tokio::test]
    async fn into_output_refuses_it_before_any_key_request() {
        let (cipher, calls) = common::cipher().await;
        let bigint: bigint::BigintEq = ciphertext()
            .of::<i64>()
            .index(equality())
            .path(label(segment!("ledger")))
            .path(label(segment!("entry")))
            .encrypt(i64::MAX, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal an i64")
            .transcode()
            .expect("a BigintEq");
        let json = serde_json::to_value(&bigint).expect("a BigintEq is JSON");
        let stored: integer::IntegerEq =
            serde_json::from_value(json).expect("the JSON of a BigintEq reads as an IntegerEq");
        let before = keys_requested(&calls);

        let refused: Result<Encrypted<i32, HList![EqualityTerm]>, _> = stored.into_output();

        assert!(
            matches!(
                refused,
                Err(OutputError::SealedValue(
                    SealedValueError::PlaintextLength { .. }
                ))
            ),
            "the sealed value of an i64 should be refused as an i32, got: {:?}",
            refused.err()
        );
        assert_eq!(
            keys_requested(&calls),
            before,
            "the refusal should come before any key request"
        );
    }
}

mod given_an_integer_whose_c_is_the_sealed_value_of_an_f32 {
    use super::*;

    /// The declaration of the column `ledger`, `entry`, over an `i32`.
    macro_rules! entry {
        () => {
            ciphertext()
                .of::<i32>()
                .path(label(segment!("ledger")))
                .path(label(segment!("entry")))
        };
    }

    /// An `f32` and an `i32` have one width, so the way back has no length
    /// to tell them apart. Decryption refuses the value after a key request.
    #[tokio::test]
    async fn is_given_back_and_refused_when_it_is_opened_after_a_key_request() {
        let (cipher, calls) = common::cipher().await;
        let real: real::Real = ciphertext()
            .of::<f32>()
            .path(label(segment!("ledger")))
            .path(label(segment!("entry")))
            .encrypt(1.5f32, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal an f32")
            .transcode()
            .expect("a Real");
        let json = serde_json::to_value(&real).expect("a Real is JSON");
        let stored: integer::Integer =
            serde_json::from_value(json).expect("the JSON of a Real reads as an Integer");

        let output = stored
            .into_output()
            .expect("the check before a key request should not see the type of `c`");
        let before = keys_requested(&calls);
        let result: Result<i32, Error> = entry!().decrypt_typed(output, &cipher).await;

        assert!(
            matches!(result, Err(Error::OpenedType { .. })),
            "a sealed f32 should not open as an i32, got: {result:?}"
        );
        assert!(
            keys_requested(&calls) > before,
            "the refusal should come after a key request"
        );
    }
}

/// The test of one stored type, built by the declaration that the macro
/// `$declaration` writes, for a null and for `$value`, a `$plaintext`.
///
/// `$terms` compares the terms of the declaration (`$declared`) with the
/// terms of the older target (`$older`) for the value named `$name`.
macro_rules! nullable_type {
    (
        $test:ident: $type:ty, $plaintext:ty, $value:expr, $declaration:ident,
        |$name:ident, $declared:ident, $older:ident| $terms:block
    ) => {
        #[tokio::test]
        async fn $test() {
            let (cipher, _) = common::cipher().await;
            let keyset = cipher.default_keyset();
            for ($name, value) in [("a null", None), ("a value", Some::<$plaintext>($value))] {
                let $declared: $type = $declaration!()
                    .encrypt(value, &keyset)
                    .typed()
                    .await
                    .unwrap_or_else(|error| panic!("{}: the declaration should seal: {error}", $name))
                    .transcode()
                    .unwrap_or_else(|error| panic!("{}: the EQL type should be built: {error}", $name));
                let $older: $type = value
                    .encrypt_into_with_context(&keyset, column())
                    .await
                    .unwrap_or_else(|error| panic!("{}: the older target should seal: {error}", $name));

                assert_eq!($declared.v, $older.v, "{}: the two should have one `v`", $name);
                assert_eq!($declared.i, $older.i, "{}: the two should have one `i`", $name);
                $terms

                let opened: Option<$plaintext> =
                    Option::<$plaintext>::decrypt_from_with_context($declared, &cipher, column())
                        .await
                        .unwrap_or_else(|error| {
                            panic!("{}: the older target should open the value of the declaration: {error}", $name)
                        });
                assert_eq!(
                    opened, value,
                    "{}: the older target should open the value that the declaration sealed",
                    $name
                );

                let output = $older.into_output().unwrap_or_else(|error| {
                    panic!("{}: the typed output should be built from the older value: {error}", $name)
                });
                let opened: Option<$plaintext> = $declaration!()
                    .decrypt_typed(output, &cipher)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("{}: the declaration should open the value of the older target: {error}", $name)
                    });
                assert_eq!(
                    opened, value,
                    "{}: the declaration should open the value that the older target sealed",
                    $name
                );
            }
        }
    };
}

mod given_a_declaration_of_an_option_of_an_integer {
    use super::*;

    /// The declaration of the column `ledger`, `entry`, over an integer that
    /// can be null, with no index.
    macro_rules! nullable_storage {
        () => {
            ciphertext()
                .of::<Option<i32>>()
                .path(label(segment!("ledger")))
                .path(label(segment!("entry")))
        };
    }

    /// The declaration of the column `ledger`, `entry`, over an integer that
    /// can be null, with an equality index.
    macro_rules! nullable_eq {
        () => {
            ciphertext()
                .of::<Option<i32>>()
                .index(equality())
                .path(label(segment!("ledger")))
                .path(label(segment!("entry")))
        };
    }

    nullable_type!(
        builds_the_storage_type_as_the_older_target_does_and_each_opens_the_other:
        integer::Integer, i32, 7, nullable_storage,
        |name, declared, older| {
            let _ = (&declared, &older, name);
        }
    );

    nullable_type!(
        builds_the_eq_type_as_the_older_target_does_and_each_opens_the_other:
        integer::IntegerEq, i32, 7, nullable_eq,
        |name, declared, older| {
            assert_eq!(declared.hm, older.hm, "{name}: the two should have one `hm`");
        }
    );
}

mod given_the_values_of_the_boolean_family {
    use eql_bindings::v4::boolean;

    use super::*;

    /// The plaintext of the family.
    type Plaintext = bool;

    /// A value of the family, with its name.
    type NamedValue = (&'static str, fn() -> Plaintext);

    /// The values of the family, each with a name.
    const VALUES: &[NamedValue] = &[("true", || true), ("false", || false)];

    /// A ciphertext of a `bool`, with no index: `Boolean` has no term.
    macro_rules! storage {
        () => {
            ciphertext()
                .of::<bool>()
                .path(label(segment!("ledger")))
                .path(label(segment!("entry")))
        };
    }

    /// A ciphertext of a `bool` that can be null, with no index.
    macro_rules! nullable_storage {
        () => {
            ciphertext()
                .of::<Option<bool>>()
                .path(label(segment!("ledger")))
                .path(label(segment!("entry")))
        };
    }

    stored_type!(builds_the_boolean_type_as_the_older_target_does_and_each_opens_the_other: boolean::Boolean, storage, |name, declared, older| {
        let _ = (&declared, &older, name);
    });

    nullable_type!(
        builds_the_boolean_type_of_an_option_as_the_older_target_does_and_each_opens_the_other:
        boolean::Boolean, bool, true, nullable_storage,
        |name, declared, older| {
            let _ = (&declared, &older, name);
        }
    );

    /// JSON can carry the `c` of an `Integer` into a `Boolean`. A `bool`
    /// has a fixed width, and an `i32` has another. So the way back refuses
    /// it before any key request.
    #[tokio::test]
    async fn into_output_refuses_the_c_of_an_integer_before_any_key_request() {
        use eql_bindings::encryption::OutputError;
        use stack_encrypt::output::{Encrypted, HList};
        use stack_encrypt::SealedValueError;

        let (cipher, calls) = common::cipher().await;
        let integer: integer::Integer = ciphertext()
            .of::<i32>()
            .path(label(segment!("ledger")))
            .path(label(segment!("entry")))
            .encrypt(1i32, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal an i32")
            .transcode()
            .expect("an Integer");
        let json = serde_json::to_value(&integer).expect("an Integer is JSON");
        let stored: boolean::Boolean =
            serde_json::from_value(json).expect("the JSON of an Integer reads as a Boolean");
        let before = keys_requested(&calls);

        let refused: Result<Encrypted<bool, HList![]>, _> = stored.into_output();

        assert!(
            matches!(
                refused,
                Err(OutputError::SealedValue(
                    SealedValueError::PlaintextLength { .. }
                ))
            ),
            "the sealed value of an i32 should be refused as a bool, got: {:?}",
            refused.err()
        );
        assert_eq!(
            keys_requested(&calls),
            before,
            "the refusal should come before any key request"
        );
    }

    /// The Go SDK stored the rows of `fixtures/stored_v4_rows_v1.json`
    /// through the older target. Nothing writes that file. The column
    /// `active` of its rows has `true` and `false`. A declaration of the
    /// column opens each one through `into_output`.
    #[tokio::test]
    async fn opens_the_frozen_active_column_that_the_go_sdk_stored() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/stored_v4_rows_v1.json");
        let fixture: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(path).expect("fixtures/stored_v4_rows_v1.json is committed"),
        )
        .expect("the fixture is JSON");
        let seed: [u8; 32] = fixture["seed"]
            .as_str()
            .expect("the fixture has a seed")
            .as_bytes()
            .try_into()
            .expect("a seed of 32 bytes");
        let cipher = stack_encrypt::StackCipher::builder()
            .kms(stack_kms::DeterministicSource::new(seed))
            .init()
            .await
            .expect("a cipher over the seed of the fixture");
        let rows = fixture["rows"].as_array().expect("the fixture has rows");
        let mut seen = Vec::new();

        for row in rows {
            let expected = row["plaintext"]["active"]
                .as_bool()
                .expect("the plaintext of `active` is a bool");
            let stored: boolean::Boolean = serde_json::from_value(row["stored"]["active"].clone())
                .expect("the stored `active` is a Boolean");
            let output = stored
                .into_output()
                .expect("the typed output should be built from the frozen value");
            let opened: bool = ciphertext()
                .of::<bool>()
                .path(label(segment!("profiles")))
                .path(label(segment!("active")))
                .decrypt_typed(output, &cipher)
                .await
                .expect("the declaration should open the frozen value");

            assert_eq!(
                opened, expected,
                "the declaration should open the value that the Go SDK stored"
            );
            seen.push(opened);
        }
        seen.sort_unstable();
        assert_eq!(
            seen,
            [false, true],
            "the frozen rows should store `false` once and `true` once"
        );
    }
}
