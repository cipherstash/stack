//! The EQL v4 types through Stack Encrypt's API: `EncryptTarget` and
//! `DecryptSource`, called as `value.encrypt_into_with_context(..)` and
//! `P::decrypt_from(..)`.
//!
//! `v4_terms.rs` checks the bytes that each type writes against known answers.
//! This file checks what a known answer cannot, for every stored type and
//! every derived query type:
//!
//! - The ciphertext `c` opens, under the column the value stores and under the
//!   column the reader expects. `c` is sealed under a new nonce each time, so
//!   its bytes differ every time.
//! - The block ORE (order-revealing encryption) term `ob` also contains a
//!   nonce. Two terms of one value have different bytes. The test checks that
//!   they still order as equal.
//! - Every other term is the same each time a value is written, and so is
//!   every query operand.
//! - Both forms of null behave as before. A type encrypted from an `Option`
//!   seals a null. An `Option` of a type stores a database NULL for `None`.
//! - A value is refused under another column before any key is requested.

mod common;

use std::str::FromStr;

use eql_bindings::v4::plaintext::{
    Date as DateValue, Decimal as DecimalValue, Timestamp as TimestampValue,
};
use eql_bindings::v4::{
    bigint, boolean, date, double, integer, numeric, real, smallint, text, timestamp,
};
use eql_bindings::Identifier;
use jiff::civil::Date as CivilDate;
use serde::Serialize;
use stack_encrypt::index::OreBlockTerm;
use stack_encrypt::{DecryptFrom, EncryptInto, NonEmpty};

fn column() -> NonEmpty<Identifier> {
    Identifier::for_column("users", "entry").unwrap()
}

fn other_column() -> NonEmpty<Identifier> {
    Identifier::for_column("users", "other").unwrap()
}

/// A stored payload without its ciphertext: the envelope and every term.
fn terms_of<T: Serialize>(stored: &T) -> serde_json::Value {
    let mut json = serde_json::to_value(stored).unwrap();
    let object = json.as_object_mut().unwrap();
    assert!(object.remove("c").is_some(), "a stored value carries `c`");
    json
}

/// Checks that two stored payloads of one value have the same envelope and
/// the same terms.
///
/// The block ORE term `ob` is compared by the ORE scheme, not by its bytes.
/// The right half of the term contains a random nonce, as the ciphertext
/// does. So one value gives different bytes each time. Two terms of one value
/// still compare as equal.
fn assert_same_terms<T: Serialize>(first: &T, second: &T, name: &str) {
    let mut first = terms_of(first);
    let mut second = terms_of(second);
    let ob = |json: &mut serde_json::Value| {
        json.as_object_mut()
            .unwrap()
            .remove("ob")
            .map(|ob| serde_json::from_value::<OreBlockTerm<String>>(ob).unwrap())
    };
    match (ob(&mut first), ob(&mut second)) {
        (Some(a), Some(b)) => assert!(a == b, "{name}: the block ORE terms order equal"),
        (None, None) => {}
        _ => panic!("{name}: only one write has a block ORE term"),
    }
    assert_eq!(
        first, second,
        "{name}: one value under one column derives the same terms each time"
    );
}

fn date(text: &str) -> DateValue {
    DateValue::from(text.parse::<CivilDate>().unwrap())
}

fn timestamp(text: &str) -> TimestampValue {
    let instant: jiff::Timestamp = text.parse().unwrap();
    TimestampValue::try_from(instant).unwrap()
}

fn decimal(text: &str) -> DecimalValue {
    DecimalValue::from(rust_decimal::Decimal::from_str(text).unwrap())
}

/// A plaintext as a value that can be compared. The date, timestamp, and
/// decimal plaintexts do not implement `PartialEq`. The test compares them as
/// the jiff and rust_decimal values they convert to.
trait Seen {
    type View: PartialEq + std::fmt::Debug;
    fn view(&self) -> Self::View;
}
macro_rules! seen_as_itself {
    ($($ty:ty),+) => {$(
        impl Seen for $ty {
            type View = $ty;
            fn view(&self) -> $ty {
                self.clone()
            }
        }
    )+};
}
seen_as_itself!(String, i16, i32, i64, f32, f64, bool);
impl<T: Seen> Seen for Option<T> {
    type View = Option<T::View>;
    fn view(&self) -> Self::View {
        self.as_ref().map(Seen::view)
    }
}
impl Seen for DateValue {
    type View = CivilDate;
    fn view(&self) -> CivilDate {
        self.to_jiff()
    }
}
impl Seen for TimestampValue {
    type View = jiff::Timestamp;
    fn view(&self) -> jiff::Timestamp {
        self.to_jiff()
    }
}
impl Seen for DecimalValue {
    type View = String;
    fn view(&self) -> String {
        self.to_decimal().to_string()
    }
}

/// Writes each stored type twice, from the same plaintext under the same
/// column. The plaintext is built again for each write: it is not `Clone`. Checks that the terms match, and that each ciphertext opens: under
/// the column it stores, and under the column the reader expects.
macro_rules! stored_round_trips {
    ($keyset:expr, $plaintext:ty, $value:expr, [$($ty:ty),+ $(,)?]) => {$({
        let value: $plaintext = $value;
        let again: $plaintext = $value;
        let first: $ty = again
            .encrypt_into_with_context(&$keyset, column())
            .await
            .unwrap();
        let again: $plaintext = $value;
        let second: $ty = again
            .encrypt_into_with_context(&$keyset, column())
            .await
            .unwrap();
        assert_same_terms(&first, &second, stringify!($ty));

        let opened = <$plaintext>::decrypt_from(first, &$keyset).await.unwrap();
        assert_eq!(opened.view(), value.view(), "{}: opens under the stored column", stringify!($ty));
        let opened = <$plaintext>::decrypt_from_with_context(second, &$keyset, column())
            .await
            .unwrap();
        assert_eq!(opened.view(), value.view(), "{}: the stored column is the one expected", stringify!($ty));
    })+};
}

/// Builds each query type twice, and checks that the operands match. A query
/// operand contains no ciphertext, so the whole payload must match. A block
/// ORE operand is compared by the ORE scheme, as the type's `PartialEq` does.
macro_rules! query_is_stable {
    ($keyset:expr, $plaintext:ty, $value:expr, [$($ty:ty),+ $(,)?]) => {$({
        let again: $plaintext = $value;
        let first: $ty = again
            .encrypt_into_with_context(&$keyset, column())
            .await
            .unwrap();
        let again: $plaintext = $value;
        let second: $ty = again
            .encrypt_into_with_context(&$keyset, column())
            .await
            .unwrap();
        assert_eq!(
            first,
            second,
            "{}: one value under one column builds the same operand each time",
            stringify!($ty)
        );
    })+};
}

mod every_stored_type {
    use super::*;

    #[tokio::test]
    async fn text() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        use text::*;
        stored_round_trips!(
            keyset,
            String,
            "Ada Lovelace".to_owned(),
            [
                Text,
                TextEq,
                TextMatch,
                TextOrdOre,
                TextOrd,
                TextOrdOpe,
                TextSearchOre,
                TextSearch
            ]
        );
    }

    #[tokio::test]
    async fn integers() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        {
            use integer::*;
            stored_round_trips!(
                keyset,
                i32,
                -42,
                [Integer, IntegerEq, IntegerOrdOre, IntegerOrd, IntegerOrdOpe]
            );
        }
        {
            use smallint::*;
            stored_round_trips!(
                keyset,
                i16,
                7,
                [
                    Smallint,
                    SmallintEq,
                    SmallintOrdOre,
                    SmallintOrd,
                    SmallintOrdOpe
                ]
            );
        }
        {
            use bigint::*;
            stored_round_trips!(
                keyset,
                i64,
                1 << 40,
                [Bigint, BigintEq, BigintOrdOre, BigintOrd, BigintOrdOpe]
            );
        }
    }

    #[tokio::test]
    async fn floats_and_booleans() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        {
            use double::*;
            stored_round_trips!(
                keyset,
                f64,
                -2.5,
                [Double, DoubleEq, DoubleOrdOre, DoubleOrd, DoubleOrdOpe]
            );
        }
        {
            use real::*;
            stored_round_trips!(
                keyset,
                f32,
                0.25,
                [Real, RealEq, RealOrdOre, RealOrd, RealOrdOpe]
            );
        }
        stored_round_trips!(keyset, bool, true, [boolean::Boolean]);
    }

    #[tokio::test]
    async fn dates_timestamps_and_decimals() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        {
            use date::*;
            stored_round_trips!(
                keyset,
                DateValue,
                date("2024-02-29"),
                [Date, DateEq, DateOrdOre, DateOrd, DateOrdOpe]
            );
        }
        {
            use timestamp::*;
            stored_round_trips!(
                keyset,
                TimestampValue,
                timestamp("2024-02-29T12:34:56.123456789Z"),
                [
                    Timestamp,
                    TimestampEq,
                    TimestampOrdOre,
                    TimestampOrd,
                    TimestampOrdOpe
                ]
            );
        }
        {
            use numeric::*;
            stored_round_trips!(
                keyset,
                DecimalValue,
                decimal("-1234.5600"),
                [Numeric, NumericEq, NumericOrdOre, NumericOrd, NumericOrdOpe]
            );
        }
    }
}

mod every_query_type {
    use super::*;

    #[tokio::test]
    async fn text() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        use text::*;
        query_is_stable!(
            keyset,
            String,
            "Ada Lovelace".to_owned(),
            [
                TextEqQuery,
                TextMatchQuery,
                TextOrdOreQuery,
                TextOrdQuery,
                TextOrdOpeQuery,
                TextSearchOreEqualityQuery,
                TextSearchOreOrderQuery,
                TextSearchOreMatchQuery,
                TextSearchEqualityQuery,
                TextSearchOrderQuery,
                TextSearchMatchQuery,
            ]
        );
    }

    #[tokio::test]
    async fn numbers() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        {
            use integer::*;
            query_is_stable!(
                keyset,
                i32,
                -42,
                [
                    IntegerEqQuery,
                    IntegerOrdOreQuery,
                    IntegerOrdQuery,
                    IntegerOrdOpeQuery
                ]
            );
        }
        {
            use smallint::*;
            query_is_stable!(
                keyset,
                i16,
                7,
                [
                    SmallintEqQuery,
                    SmallintOrdOreQuery,
                    SmallintOrdQuery,
                    SmallintOrdOpeQuery
                ]
            );
        }
        {
            use bigint::*;
            query_is_stable!(
                keyset,
                i64,
                1 << 40,
                [
                    BigintEqQuery,
                    BigintOrdOreQuery,
                    BigintOrdQuery,
                    BigintOrdOpeQuery
                ]
            );
        }
        {
            use double::*;
            query_is_stable!(
                keyset,
                f64,
                -2.5,
                [
                    DoubleEqQuery,
                    DoubleOrdOreQuery,
                    DoubleOrdQuery,
                    DoubleOrdOpeQuery
                ]
            );
        }
        {
            use real::*;
            query_is_stable!(
                keyset,
                f32,
                0.25,
                [RealEqQuery, RealOrdOreQuery, RealOrdQuery, RealOrdOpeQuery]
            );
        }
    }

    #[tokio::test]
    async fn dates_timestamps_and_decimals() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        {
            use date::*;
            query_is_stable!(
                keyset,
                DateValue,
                date("2024-02-29"),
                [DateEqQuery, DateOrdOreQuery, DateOrdQuery, DateOrdOpeQuery]
            );
        }
        {
            use timestamp::*;
            query_is_stable!(
                keyset,
                TimestampValue,
                timestamp("2024-02-29T12:34:56.123456789Z"),
                [
                    TimestampEqQuery,
                    TimestampOrdOreQuery,
                    TimestampOrdQuery,
                    TimestampOrdOpeQuery
                ]
            );
        }
        {
            use numeric::*;
            query_is_stable!(
                keyset,
                DecimalValue,
                decimal("-1234.5600"),
                [
                    NumericEqQuery,
                    NumericOrdOreQuery,
                    NumericOrdQuery,
                    NumericOrdOpeQuery
                ]
            );
        }
    }
}

mod a_null {
    use super::*;

    // A type encrypted from an `Option` seals a null: a stored value, under a
    // key, with the terms of a null.
    #[tokio::test]
    async fn sealed_by_a_type_over_an_option_has_stable_terms_and_opens_as_none() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        stored_round_trips!(keyset, Option<String>, None, [text::Text, text::TextEq]);
        stored_round_trips!(
            keyset,
            Option<i32>,
            None,
            [integer::Integer, integer::IntegerEq]
        );
        stored_round_trips!(
            keyset,
            Option<i16>,
            None,
            [smallint::Smallint, smallint::SmallintEq]
        );
        stored_round_trips!(
            keyset,
            Option<i64>,
            None,
            [bigint::Bigint, bigint::BigintEq]
        );
        stored_round_trips!(
            keyset,
            Option<f64>,
            None,
            [double::Double, double::DoubleEq]
        );
        stored_round_trips!(keyset, Option<f32>, None, [real::Real, real::RealEq]);
        stored_round_trips!(keyset, Option<bool>, None, [boolean::Boolean]);
        stored_round_trips!(keyset, Option<DateValue>, None, [date::Date, date::DateEq]);
        stored_round_trips!(
            keyset,
            Option<TimestampValue>,
            None,
            [timestamp::Timestamp, timestamp::TimestampEq]
        );
        stored_round_trips!(
            keyset,
            Option<DecimalValue>,
            None,
            [numeric::Numeric, numeric::NumericEq]
        );
        query_is_stable!(keyset, Option<String>, None, [text::TextEqQuery]);
        query_is_stable!(keyset, Option<i32>, None, [integer::IntegerEqQuery]);
        query_is_stable!(keyset, Option<i16>, None, [smallint::SmallintEqQuery]);
        query_is_stable!(keyset, Option<i64>, None, [bigint::BigintEqQuery]);
        query_is_stable!(keyset, Option<f64>, None, [double::DoubleEqQuery]);
        query_is_stable!(keyset, Option<f32>, None, [real::RealEqQuery]);
        query_is_stable!(keyset, Option<DateValue>, None, [date::DateEqQuery]);
        query_is_stable!(
            keyset,
            Option<TimestampValue>,
            None,
            [timestamp::TimestampEqQuery]
        );
        query_is_stable!(
            keyset,
            Option<DecimalValue>,
            None,
            [numeric::NumericEqQuery]
        );
    }

    // The two forms are not read as each other. A sealed null is a stored
    // value of its own type. `Option<TextEq>` opens it as that type. A
    // `String` cannot be read out of it.
    #[tokio::test]
    async fn sealed_is_not_read_as_a_database_null() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let sealed: text::TextEq = None::<String>
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();

        let result = Option::<String>::decrypt_from(Some(sealed.clone()), &keyset).await;
        assert!(
            matches!(result, Err(stack_encrypt::Error::OpenedType { .. })),
            "a sealed null is not a String: {:?}",
            result.err()
        );
        // Read as a sealed null, the value opens as `None`.
        assert_eq!(
            Option::<String>::decrypt_from(sealed, &keyset)
                .await
                .unwrap(),
            None
        );
    }

    // An `Option` of a type stores nothing for `None`. The column is a
    // database NULL.
    #[tokio::test]
    async fn as_an_option_of_a_type_is_a_database_null() {
        let (cipher, calls) = common::cipher().await;
        let keyset = cipher.default_keyset();

        let absent: Option<text::TextEq> = None::<String>
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert!(absent.is_none());
        assert!(
            calls.lock().unwrap().generate.is_empty(),
            "a NULL needs no key"
        );
        assert_eq!(
            Option::<String>::decrypt_from(absent, &keyset)
                .await
                .unwrap(),
            None
        );
        assert!(
            calls.lock().unwrap().retrieve.is_empty(),
            "a NULL needs no key"
        );

        // A present value is the type alone, with the terms of the value.
        let present: Option<text::TextEq> = Some("ada@example.com".to_owned())
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        let plain: text::TextEq = "ada@example.com"
            .to_owned()
            .encrypt_into_with_context(&keyset, column())
            .await
            .unwrap();
        assert_same_terms(present.as_ref().unwrap(), &plain, "Option<TextEq>");
        assert_eq!(
            Option::<String>::decrypt_from(present, &keyset)
                .await
                .unwrap(),
            Some("ada@example.com".to_owned())
        );
    }
}

#[tokio::test]
async fn a_value_is_refused_under_another_column_before_any_key_is_requested() {
    let (cipher, calls) = common::cipher().await;
    let keyset = cipher.default_keyset();
    let stored: text::TextEq = "ada@example.com"
        .to_owned()
        .encrypt_into_with_context(&keyset, column())
        .await
        .unwrap();

    let result = String::decrypt_from_with_context(stored, &keyset, other_column()).await;
    assert!(result.is_err(), "a value from another column is refused");
    assert!(
        calls.lock().unwrap().retrieve.is_empty(),
        "the column is checked before any key is requested"
    );
}

// The positive twins of the `compile_fail` examples in
// `eql_bindings::encryption`. A `compile_fail` example passes on any compile
// error, including a misspelt path. These twins make sure that each example
// fails for the reason it names.
#[test]
fn the_traits_the_compile_fail_examples_refuse_exist_for_the_right_shapes() {
    use eql_bindings::Identifier;
    use stack_encrypt::context::AcceptsContext;
    use stack_encrypt::target::{DecryptSource, EncryptTarget};
    fn decrypts<T: DecryptSource<String>>() {}
    // The context a caller passes is the column identifier.
    fn encrypts<T>()
    where
        T: EncryptTarget<String>,
        T::ContextInput: AcceptsContext<Value = NonEmpty<Identifier>>,
    {
    }
    decrypts::<text::TextEq>();
    encrypts::<text::TextEq>();
    encrypts::<text::TextEqQuery>();
}

/// How many copies of the plaintext the ciphertext `c` makes: none. The
/// owned form that `encrypt_into` runs moves the plaintext into the seal.
/// The borrowed form, which a collection runs for each element, reads it in
/// place.
mod the_ciphertext {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use eql_bindings::v4::terms::Ciphertext;
    use recipher_aead::plaintext::AnySink;
    use stack_encrypt::context::{AeadContext, RequiredContext};
    use stack_encrypt::target::EncryptTarget;
    use stack_encrypt::{nonempty, Encrypt, EncryptNull};
    use zeroize::Zeroize;

    /// A `String` that counts its clones.
    struct Counted {
        text: String,
        clones: Arc<AtomicUsize>,
    }
    impl Clone for Counted {
        fn clone(&self) -> Self {
            let _ = self.clones.fetch_add(1, Ordering::SeqCst);
            Self {
                text: self.text.clone(),
                clones: self.clones.clone(),
            }
        }
    }
    impl Encrypt for Counted {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.text.visit(sink)
        }
    }

    impl EncryptNull for Counted {}
    /// Sealing a borrowed value reads the text in place.
    impl Encrypt for &Counted {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.text.as_str().visit(sink)
        }
    }
    /// The counter is not secret.
    impl Zeroize for Counted {
        fn zeroize(&mut self) {
            self.text.zeroize();
        }
    }

    fn counted() -> (Counted, Arc<AtomicUsize>) {
        let clones = Arc::new(AtomicUsize::new(0));
        let value = Counted {
            text: "ada@example.com".to_owned(),
            clones: clones.clone(),
        };
        (value, clones)
    }

    fn aead() -> RequiredContext<AeadContext> {
        RequiredContext::from(AeadContext::from(nonempty!("users").with("email")))
    }

    #[tokio::test]
    async fn neither_the_owned_form_nor_the_borrowed_form_copies_the_plaintext() {
        let (cipher, _) = common::cipher().await;
        let keyset = cipher.default_keyset();

        let (value, clones) = counted();
        let owned: Ciphertext = keyset
            .run(
                <Ciphertext as EncryptTarget<Counted>>::owned_encryption(),
                value,
                aead(),
            )
            .await
            .unwrap();
        assert_eq!(clones.load(Ordering::SeqCst), 0, "the owned form");
        let opened: String = String::decrypt_from_with_context(owned, &cipher, aead())
            .await
            .unwrap();
        assert_eq!(
            opened, "ada@example.com",
            "the moved value is what is sealed"
        );

        let (value, clones) = counted();
        let borrowed: Ciphertext = keyset
            .run(
                <Ciphertext as EncryptTarget<Counted>>::encryption(),
                &value,
                aead(),
            )
            .await
            .unwrap();
        assert_eq!(clones.load(Ordering::SeqCst), 0, "the borrowed form");
        let opened: String = String::decrypt_from_with_context(borrowed, &cipher, aead())
            .await
            .unwrap();
        assert_eq!(opened, "ada@example.com", "the borrowed value is sealed");
    }

    /// A refused context requests no key.
    #[tokio::test]
    async fn the_owned_form_refuses_an_empty_part_before_any_key_is_requested() {
        use stack_encrypt::context::Scope;
        let (cipher, calls) = common::cipher().await;
        let keyset = cipher.default_keyset();
        let (value, clones) = counted();
        let refused = keyset
            .run(
                <Ciphertext as EncryptTarget<Counted>>::owned_encryption(),
                value,
                RequiredContext::from(AeadContext::from(Scope::new(String::new()))),
            )
            .await;
        assert!(refused.is_err(), "an empty scope is refused");
        assert_eq!(clones.load(Ordering::SeqCst), 0);
        assert!(calls.lock().unwrap().generate.is_empty(), "no key");
    }
}
