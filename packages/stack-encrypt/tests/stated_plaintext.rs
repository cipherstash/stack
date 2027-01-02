//! A ciphertext that states its plaintext with `of`.
//!
//! The compiler checks the value given to `encrypt`, and the type that
//! `decrypt` opens into. The compile-fail cases are in `tests/ui`. This
//! file tests the values that a stated plaintext takes, and the checks
//! that the sink makes when the code runs.

mod common;

use std::sync::atomic::Ordering;

use common::counting_cipher;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, passthrough, record, sequence, Declaration as _,
    EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::{Reason, Step};
use stack_encrypt::output::{
    Ciphertext, Encrypted, Entry, HCons, IntoLeaf as _, Map, UnderContext,
};
use stack_encrypt::{segment, Decrypt, Encrypt, Error, NonEmpty, Protected};
use zeroize::Zeroize;

/// The reason and the location of a refusal of the input.
fn refusal(refused: Option<Error>) -> Option<(Reason, Vec<Step>)> {
    match refused {
        Some(Error::Input(refusal)) => Some((
            refusal
                .reason()
                .expect("a refusal of the input should have a reason"),
            refusal
                .location()
                .map(|location| location.steps().to_vec())
                .unwrap_or_default(),
        )),
        _ => None,
    }
}

/// The steps to the field `name` of a record.
fn at_field(name: &str) -> Vec<Step> {
    vec![Step::Key(String::from(name))]
}

mod given_a_ciphertext_of_a_stated_plaintext {
    use super::*;

    #[tokio::test]
    async fn seals_each_value_that_is_stored_as_the_plaintext() {
        let (cipher, _, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let age = || ciphertext().of::<i32>().path(segment!("age"));
        let name = || ciphertext().of::<String>().path(segment!("name"));

        age()
            .encrypt(7, &keyset)
            .await
            .expect("an integer literal with no suffix should be sealed as an i32");
        age()
            .encrypt(&7, &keyset)
            .await
            .expect("a borrowed i32 should be sealed");
        age()
            .encrypt(Protected::new(7), &keyset)
            .await
            .expect("a protected i32 should be sealed");
        name()
            .encrypt("ada", &keyset)
            .await
            .expect("a &str should be sealed as a String");
        name()
            .encrypt(String::from("ada"), &keyset)
            .await
            .expect("a String should be sealed");
    }

    #[tokio::test]
    async fn opens_into_the_plaintext_or_an_option_of_it() {
        let (cipher, _, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let age = || ciphertext().of::<i32>().path(segment!("age"));

        let stored = age()
            .encrypt(7, &keyset)
            .await
            .expect("the i32 should be sealed");
        let opened: i32 = age()
            .decrypt(stored, &cipher)
            .await
            .expect("the i32 should open");
        assert_eq!(opened, 7, "an i32 should open as an i32");

        let stored = age()
            .encrypt(7, &keyset)
            .await
            .expect("the i32 should be sealed");
        let opened: Option<i32> = age()
            .decrypt(stored, &cipher)
            .await
            .expect("the i32 should open");
        assert_eq!(opened, Some(7), "an i32 should open as an Option<i32>");
    }
}

mod given_a_literal_with_no_suffix {
    use super::*;

    // The sink refuses a scalar of another kind when the code runs. So a
    // literal that is sealed has the stated type, and not `i32` or `f64`.

    #[tokio::test]
    async fn seals_an_integer_literal_as_the_stated_integer() {
        let (cipher, _, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let balance = || ciphertext().of::<i64>().path(segment!("balance"));

        let stored = balance()
            .encrypt(7, &keyset)
            .await
            .expect("an integer literal should be sealed as an i64");
        let opened: i64 = balance()
            .decrypt(stored, &cipher)
            .await
            .expect("the i64 should open");
        assert_eq!(opened, 7, "the literal should open as an i64");

        balance()
            .encrypt(&-7, &keyset)
            .await
            .expect("a borrowed integer literal should be sealed as an i64");
        ciphertext()
            .of::<u16>()
            .path(segment!("port"))
            .encrypt(7, &keyset)
            .await
            .expect("an integer literal should be sealed as a u16");
        ciphertext()
            .of::<u128>()
            .path(segment!("count"))
            .encrypt(7, &keyset)
            .await
            .expect("an integer literal should be sealed as a u128");
    }

    #[tokio::test]
    async fn seals_a_float_literal_as_the_stated_float() {
        let (cipher, _, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let ratio = || ciphertext().of::<f32>().path(segment!("ratio"));

        let stored = ratio()
            .encrypt(1.5, &keyset)
            .await
            .expect("a float literal should be sealed as an f32");
        let opened: f32 = ratio()
            .decrypt(stored, &cipher)
            .await
            .expect("the f32 should open");
        assert_eq!(opened, 1.5, "the literal should open as an f32");

        ciphertext()
            .of::<f64>()
            .path(segment!("ratio"))
            .encrypt(1.5, &keyset)
            .await
            .expect("a float literal should be sealed as an f64");
    }

    #[tokio::test]
    async fn seals_a_literal_and_a_some_of_one_for_a_plaintext_that_can_be_null() {
        let (cipher, _, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let balance = || ciphertext().of::<Option<i64>>().path(segment!("balance"));

        balance()
            .encrypt(7, &keyset)
            .await
            .expect("an integer literal should be sealed as an i64");
        let stored = balance()
            .encrypt(Some(7), &keyset)
            .await
            .expect("a Some of an integer literal should be sealed as an i64");
        let opened: Option<i64> = balance()
            .decrypt(stored, &cipher)
            .await
            .expect("the i64 should open");
        assert_eq!(opened, Some(7), "the literal should open as an i64");

        ciphertext()
            .of::<Option<f64>>()
            .path(segment!("ratio"))
            .encrypt(Some(1.5), &keyset)
            .await
            .expect("a Some of a float literal should be sealed as an f64");
    }
}

mod given_a_stated_plaintext_that_can_be_null {
    use super::*;

    #[tokio::test]
    async fn seals_a_value_or_a_null() {
        let (cipher, _, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let age = || ciphertext().of::<Option<i32>>().path(segment!("age"));

        age()
            .encrypt(7, &keyset)
            .await
            .expect("an i32 should be sealed");
        age()
            .encrypt(Some(&7), &keyset)
            .await
            .expect("a borrowed Some should be sealed");

        let stored = age()
            .encrypt(None::<i32>, &keyset)
            .await
            .expect("a null should be sealed");
        let opened: Option<i32> = age()
            .decrypt(stored, &cipher)
            .await
            .expect("the null should open");
        assert_eq!(opened, None, "a null should open as None");
    }
}

mod given_a_null_that_a_host_walks_as_a_scalar {
    use super::*;
    use recipher_aead::plaintext::{AnySink, Physical};
    use stack_encrypt::{CipherText, StackCipherText};

    /// A value as a host walks it. A host walks its null as the scalar
    /// `(None, Physical::Null)`, and not as a call to `null()`.
    enum HostValue {
        Null,
        Age(u32),
        Name(&'static str),
        Wide(Option<i64>),
    }

    impl recipher_aead::Encrypt for HostValue {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Null => sink.scalar(None, Physical::Null),
                Self::Age(age) => age.visit(sink),
                Self::Name(name) => name.visit(sink),
                Self::Wide(wide) => wide.visit(sink),
            }
        }
    }

    /// A null of a host is the plain null, as the null of text is.
    impl recipher_aead::plaintext::EncryptNull for HostValue {}

    /// The length of the stored bytes of each sealed value, in order.
    fn lengths(encrypted: &StackCipherText) -> Vec<usize> {
        match encrypted {
            CipherText::Single(sealed) => vec![sealed.to_bytes().len()],
            CipherText::Sequence(nodes) => nodes.iter().flat_map(lengths).collect(),
            CipherText::Map(entries) => {
                entries.iter().flat_map(|(_, node)| lengths(node)).collect()
            }
            _ => Vec::new(),
        }
    }

    #[tokio::test]
    async fn seals_the_null_of_a_fixed_width_kind_as_long_as_a_value() {
        let (cipher, _, _) = counting_cipher().await;
        let ages = || sequence().each(ciphertext().of::<Option<u32>>().path(segment!("ages")));

        let stored = ages()
            .encrypt(
                vec![HostValue::Age(7), HostValue::Null],
                &cipher.default_keyset(),
            )
            .await
            .expect("a null that a host walks should be sealed under an Option<u32>");
        let sealed = lengths(&stored);
        assert_eq!(
            sealed.len(),
            2,
            "the sequence should have two sealed values"
        );
        assert_eq!(
            sealed[0], sealed[1],
            "the null should be sealed as long as a u32"
        );

        let opened: Vec<Option<u32>> = ages()
            .decrypt(stored, &cipher)
            .await
            .expect("the sequence should open");
        assert_eq!(opened, [Some(7), None], "the null should open as None");
    }

    #[tokio::test]
    async fn seals_the_null_of_text_as_the_plain_null() {
        let (cipher, _, _) = counting_cipher().await;
        let names = || sequence().each(ciphertext().of::<Option<String>>().path(segment!("names")));

        let stored = names()
            .encrypt(
                vec![HostValue::Name(""), HostValue::Name("ada"), HostValue::Null],
                &cipher.default_keyset(),
            )
            .await
            .expect("a null that a host walks should be sealed under an Option<String>");
        let sealed = lengths(&stored);
        assert_eq!(
            sealed.len(),
            3,
            "the sequence should have three sealed values"
        );
        assert_eq!(
            sealed[2], sealed[0],
            "the null should be sealed as the plain null, as long as an empty text"
        );

        let opened: Vec<Option<String>> = names()
            .decrypt(stored, &cipher)
            .await
            .expect("the sequence should open");
        assert_eq!(
            opened,
            [Some(String::new()), Some(String::from("ada")), None],
            "the null should open as None"
        );
    }

    #[tokio::test]
    async fn refuses_the_null_when_the_plaintext_is_not_an_option() {
        let (cipher, generates, _) = counting_cipher().await;
        let ages = sequence().each(ciphertext().of::<u32>().path(segment!("ages")));

        let refused = ages
            .encrypt(
                vec![HostValue::Null, HostValue::Age(7)],
                &cipher.default_keyset(),
            )
            .await
            .err();
        assert_eq!(
            refusal(refused).map(|(reason, _)| reason),
            Some(Reason::FieldType),
            "a null that a host walks should be refused under a u32"
        );
        assert_eq!(
            generates.load(Ordering::SeqCst),
            0,
            "a refused null should request no key"
        );
    }

    #[tokio::test]
    async fn refuses_the_typed_null_of_another_type() {
        let (cipher, generates, _) = counting_cipher().await;
        let ages = sequence().each(ciphertext().of::<Option<u32>>().path(segment!("ages")));

        let refused = ages
            .encrypt(
                vec![HostValue::Wide(None), HostValue::Age(7)],
                &cipher.default_keyset(),
            )
            .await
            .err();
        assert_eq!(
            refusal(refused).map(|(reason, _)| reason),
            Some(Reason::FieldType),
            "the typed null of an i64 should be refused under an Option<u32>"
        );
        assert_eq!(
            generates.load(Ordering::SeqCst),
            0,
            "a refused null should request no key"
        );
    }
}

mod given_a_field_of_a_stated_plaintext {
    use super::*;

    #[derive(Encrypt)]
    struct Wide {
        age: i64,
    }

    #[derive(Encrypt)]
    struct Text {
        age: String,
    }

    #[derive(Encrypt)]
    struct Missing {
        age: Option<i32>,
    }

    #[derive(Encrypt)]
    struct MissingWide {
        age: Option<i64>,
    }

    #[tokio::test]
    async fn refuses_a_value_of_another_kind_before_any_key_request() {
        let (cipher, generates, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let people = || {
            record()
                .path(segment!("people"))
                .field("age", ciphertext().of::<i32>().path(segment!("age")))
        };

        let refused = people().encrypt(Wide { age: 7 }, &keyset).await.err();
        assert_eq!(
            refusal(refused),
            Some((Reason::FieldType, at_field("age"))),
            "an i64 should be refused at a field of an i32"
        );
        let refused = people()
            .encrypt(
                Text {
                    age: String::from("seven"),
                },
                &keyset,
            )
            .await
            .err();
        assert_eq!(
            refusal(refused),
            Some((Reason::FieldType, at_field("age"))),
            "text should be refused at a field of an i32"
        );
        assert_eq!(
            generates.load(Ordering::SeqCst),
            0,
            "a refused value should request no key"
        );
    }

    #[tokio::test]
    async fn refuses_a_null_when_the_plaintext_is_not_an_option() {
        let (cipher, generates, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let people = || {
            record()
                .path(segment!("people"))
                .field("age", ciphertext().of::<i32>().path(segment!("age")))
        };

        let refused = people().encrypt(Missing { age: None }, &keyset).await.err();
        assert_eq!(
            refusal(refused),
            Some((Reason::FieldType, at_field("age"))),
            "a null should be refused at a field of an i32"
        );
        assert_eq!(
            generates.load(Ordering::SeqCst),
            0,
            "a refused null should request no key"
        );
    }

    #[tokio::test]
    async fn takes_only_the_null_of_its_type_when_the_plaintext_is_an_option() {
        let (cipher, generates, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let people = || {
            record().path(segment!("people")).field(
                "age",
                ciphertext().of::<Option<i32>>().path(segment!("age")),
            )
        };

        people()
            .encrypt(Missing { age: None }, &keyset)
            .await
            .expect("the typed null of an i32 should be sealed");
        let before = generates.load(Ordering::SeqCst);

        let refused = people()
            .encrypt(MissingWide { age: None }, &keyset)
            .await
            .err();
        assert_eq!(
            refusal(refused),
            Some((Reason::FieldType, at_field("age"))),
            "the typed null of an i64 should be refused at a field of an Option<i32>"
        );
        assert_eq!(
            generates.load(Ordering::SeqCst),
            before,
            "a refused null should request no key"
        );
    }
}

mod given_an_element_of_a_stated_plaintext {
    use super::*;

    #[tokio::test]
    async fn refuses_an_element_of_another_kind_before_any_key_request() {
        let (cipher, generates, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let ages = sequence().each(ciphertext().of::<i32>().path(segment!("ages")));

        let refused = ages.encrypt(vec![7i64, 8], &keyset).await.err();
        assert_eq!(
            refusal(refused).map(|(reason, _)| reason),
            Some(Reason::FieldType),
            "an i64 element should be refused at a sequence of an i32"
        );
        assert_eq!(
            generates.load(Ordering::SeqCst),
            0,
            "a refused element should request no key"
        );
    }
}

/// The value is never empty. The compiler checks that for a value given to
/// `encrypt`. The sink checks it for a field and for an element.
mod given_a_plaintext_that_is_never_empty {
    use super::*;

    /// Any row with a name. Its type does not say that the name is not empty.
    #[derive(Debug, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Person {
        name: String,
    }

    fn person(name: &str) -> Person {
        Person {
            name: name.to_owned(),
        }
    }

    /// A row whose type says that the name is not empty.
    #[derive(Debug, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Named {
        // `NonEmpty` has no `Zeroize`. The name here is not a secret.
        #[zeroize(skip)]
        name: NonEmpty<String>,
    }

    fn named(name: &str) -> Named {
        Named {
            name: NonEmpty::new(name.to_owned()).expect("the name is not empty"),
        }
    }

    /// The record of a [`Person`], whose name states the plaintext `$name`.
    macro_rules! people {
        ($name:ty) => {
            record()
                .path(segment!("people"))
                .field("name", ciphertext().of::<$name>().path(segment!("name")))
        };
    }

    #[tokio::test]
    async fn encrypts_and_decrypts_on_the_typed_route() {
        let (cipher, _, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let people = || people!(NonEmpty<String>);
        let encrypted = || people().encrypt(named("ada"), &keyset).typed();

        let output = encrypted().await.expect("the name is not empty");
        let opened: Named = people()
            .decrypt_typed(output, &cipher)
            .await
            .expect("the record should open");
        let output = encrypted().await.expect("the name is not empty");
        let as_text: Person = people()
            .decrypt_typed(output, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(opened, named("ada"), "the name is not empty");
        assert_eq!(as_text, person("ada"), "the same name, as a `String`");
    }

    #[tokio::test]
    async fn has_the_equality_term_of_the_same_text() {
        let (cipher, _, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let name = named("ada").name;

        let not_empty = ciphertext()
            .of::<NonEmpty<String>>()
            .index(equality())
            .path(segment!("name"))
            .encrypt(&name, &keyset)
            .typed()
            .await
            .expect("the name should be sealed");
        let text = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("name"))
            .encrypt("ada", &keyset)
            .typed()
            .await
            .expect("the name should be sealed");

        let (_, _, HCons(not_empty, _), _) = not_empty.into_parts();
        let (_, _, HCons(text, _), _) = text.into_parts();
        assert_eq!(not_empty, text, "a search finds the one by the other");
    }

    #[tokio::test]
    async fn refuses_an_empty_field_before_any_key_request() {
        let (cipher, generates, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let map = || std::collections::BTreeMap::from([("name", "")]);

        let refusals = [
            people!(NonEmpty<String>)
                .encrypt(person(""), &keyset)
                .typed()
                .await
                .err(),
            people!(NonEmpty<String>)
                .encrypt(map(), &keyset)
                .typed()
                .await
                .err(),
            people!(Option<NonEmpty<String>>)
                .encrypt(map(), &keyset)
                .typed()
                .await
                .err(),
            people!(NonEmpty<Vec<u8>>)
                .encrypt(
                    std::collections::BTreeMap::from([("name", Vec::<u8>::new())]),
                    &keyset,
                )
                .typed()
                .await
                .err(),
            record()
                .path(segment!("people"))
                .field("name", passthrough().of::<NonEmpty<String>>())
                .encrypt(person(""), &keyset)
                .typed()
                .await
                .err(),
            people!(NonEmpty<String>)
                .encrypt(person(""), &keyset)
                .await
                .err(),
        ];

        for refused in refusals {
            assert_eq!(
                refusal(refused),
                Some((Reason::FieldType, at_field("name"))),
                "an empty name should be refused"
            );
        }
        assert_eq!(
            generates.load(Ordering::SeqCst),
            0,
            "a refused value should request no key"
        );
    }

    #[tokio::test]
    async fn refuses_an_empty_element_before_any_key_request() {
        let (cipher, generates, _) = counting_cipher().await;
        let names = sequence().each(
            ciphertext()
                .of::<NonEmpty<String>>()
                .path(segment!("names")),
        );

        let refused = names
            .encrypt(vec!["ada", ""], &cipher.default_keyset())
            .typed()
            .await
            .err();

        assert_eq!(
            refusal(refused).map(|(reason, _)| reason),
            Some(Reason::FieldType),
            "an empty name should be refused"
        );
        assert_eq!(
            generates.load(Ordering::SeqCst),
            0,
            "a refused element should request no key"
        );
    }

    #[tokio::test]
    async fn seals_a_null_when_it_can_be_null() {
        let (cipher, _, _) = counting_cipher().await;

        people!(Option<NonEmpty<String>>)
            .encrypt(
                std::collections::BTreeMap::from([("name", None::<String>)]),
                &cipher.default_keyset(),
            )
            .typed()
            .await
            .expect("a null is not an empty value");
    }

    /// `$output`, with the same sealed name as the output of a name that
    /// states the plaintext `$name`.
    macro_rules! restated {
        ($output:expr, $name:ty) => {{
            let (path, labels, map) = $output.into_parts();
            let HCons(name, rest) = map.into_entries();
            let (_, name) = name.into_parts();
            let (sealed, name_path, terms, name_labels) = name.into_parts();
            let sealed = Ciphertext::<$name, _>::try_from_leaf(sealed.into_leaf())
                .expect("the leaf is of the kind");
            let name = Encrypted::from_parts(sealed, name_path, terms, name_labels);
            let entries = Map::new(HCons(Entry::new("name", name), rest));
            UnderContext::new(path, labels, entries)
        }};
    }

    /// Encrypt `$row` with a name of the plaintext `$encrypted_as`, and
    /// decrypt it into an `$into` with a name of the plaintext `$opened_as`.
    macro_rules! opened_as {
        ($row:expr, $encrypted_as:ty => $opened_as:ty, $into:ty) => {{
            let (cipher, _, _) = counting_cipher().await;
            let output = people!($encrypted_as)
                .encrypt($row, &cipher.default_keyset())
                .typed()
                .await
                .expect("the declaration takes the name");
            let opened: Result<$into, Error> = people!($opened_as)
                .decrypt_typed(restated!(output, $opened_as), &cipher)
                .await;
            opened
        }};
    }

    #[tokio::test]
    async fn an_empty_encrypted_value_does_not_open_as_one() {
        let opened = opened_as!(person(""), String => NonEmpty<String>, Named);

        assert!(
            matches!(opened, Err(Error::OpenedType { .. })),
            "an empty name is not a `NonEmpty`, got: {opened:?}"
        );
    }

    /// A row with a name that can be null.
    #[derive(Debug, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Visitor {
        name: Option<String>,
    }

    fn visitor(name: Option<&str>) -> Visitor {
        Visitor {
            name: name.map(str::to_owned),
        }
    }

    /// A row whose name is bytes.
    #[derive(Debug, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Coded {
        name: Vec<u8>,
    }

    fn coded(name: &[u8]) -> Coded {
        Coded {
            name: name.to_vec(),
        }
    }

    /// What the refusal of an opened value says that it expected.
    fn expected<T>(opened: Result<T, Error>) -> Option<&'static str> {
        match opened {
            Err(Error::OpenedType { expected }) => Some(expected),
            _ => None,
        }
    }

    // The type of the field takes an empty value. So only the declaration
    // can refuse it.
    #[tokio::test]
    async fn an_empty_encrypted_value_does_not_open_into_a_field_that_can_be_empty() {
        assert_eq!(
            expected(opened_as!(person(""), String => NonEmpty<String>, Person)),
            Some("non-empty string"),
            "text"
        );
        assert_eq!(
            expected(opened_as!(coded(&[]), Vec<u8> => NonEmpty<Vec<u8>>, Coded)),
            Some("non-empty bytes"),
            "bytes"
        );
        assert_eq!(
            expected(opened_as!(
                visitor(Some("")),
                Option<String> => Option<NonEmpty<String>>,
                Visitor
            )),
            Some("non-empty string"),
            "text that can be null"
        );
    }

    #[tokio::test]
    async fn a_value_that_is_not_empty_opens_into_a_field_that_can_be_empty() {
        assert_eq!(
            opened_as!(person("ada"), String => NonEmpty<String>, Person).ok(),
            Some(person("ada")),
            "text"
        );
        assert_eq!(
            opened_as!(coded(&[0]), Vec<u8> => NonEmpty<Vec<u8>>, Coded).ok(),
            Some(coded(&[0])),
            "bytes"
        );
        for name in [Some("ada"), None] {
            assert_eq!(
                opened_as!(
                    visitor(name),
                    Option<String> => Option<NonEmpty<String>>,
                    Visitor
                )
                .ok(),
                Some(visitor(name)),
                "text that can be null"
            );
        }
    }
}

mod given_a_type_of_the_caller {
    use super::*;

    #[derive(Encrypt, Decrypt, Debug, PartialEq, Zeroize)]
    struct Email(String);

    #[derive(Encrypt, Decrypt, Debug, PartialEq, Clone, Copy)]
    enum Status {
        Active,
        Closed,
    }

    impl Zeroize for Status {
        fn zeroize(&mut self) {
            *self = Status::Active;
        }
    }

    #[tokio::test]
    async fn seals_a_newtype_as_the_type_inside_it() {
        let (cipher, _, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let email = || ciphertext().of::<String>().path(segment!("email"));

        let stored = email()
            .encrypt(Email(String::from("ada@example.com")), &keyset)
            .await
            .expect("an Email should be sealed as a String");
        let opened: Email = email()
            .decrypt(stored, &cipher)
            .await
            .expect("the Email should open");
        assert_eq!(
            opened,
            Email(String::from("ada@example.com")),
            "an Email should open as an Email"
        );

        let stored = email()
            .encrypt("ada@example.com", &keyset)
            .await
            .expect("a &str should be sealed");
        let opened: Email = email()
            .decrypt(stored, &cipher)
            .await
            .expect("the &str should open");
        assert_eq!(
            opened,
            Email(String::from("ada@example.com")),
            "a sealed String should open as an Email"
        );

        let maybe = || ciphertext().of::<Option<String>>().path(segment!("email"));
        let stored = maybe()
            .encrypt(None::<Email>, &keyset)
            .await
            .expect("a null Email should be sealed");
        let opened: Option<Email> = maybe()
            .decrypt(stored, &cipher)
            .await
            .expect("the null should open");
        assert_eq!(opened, None, "a null Email should open as None");
    }

    #[tokio::test]
    async fn seals_a_fieldless_enum_as_a_u32() {
        let (cipher, _, _) = counting_cipher().await;
        let keyset = cipher.default_keyset();
        let status = || ciphertext().of::<u32>().path(segment!("status"));

        let stored = status()
            .encrypt(Status::Closed, &keyset)
            .await
            .expect("a Status should be sealed as a u32");
        let opened: Status = status()
            .decrypt(stored, &cipher)
            .await
            .expect("the Status should open");
        assert_eq!(opened, Status::Closed, "a Status should open as a Status");

        let stored = status()
            .encrypt(Status::Active, &keyset)
            .await
            .expect("a Status should be sealed as a u32");
        let opened: u32 = status()
            .decrypt(stored, &cipher)
            .await
            .expect("the Status should open");
        assert_eq!(opened, 0, "a Status should open as its discriminant");
    }
}

#[cfg(feature = "dynamic")]
mod given_a_declaration_as_data {
    use super::*;
    use recipher_aead::plaintext::{AnySink, EncryptNull, Physical};
    use serde_json::json;
    use stack_encrypt::dynamic::DynamicDeclaration;
    use stack_encrypt::StackCipherText;

    /// A value as a host walks it, with its null as the scalar
    /// `(None, Physical::Null)`.
    #[derive(Clone, Copy)]
    enum HostValue {
        Null,
        Age(u32),
        Wide(i64),
        Name(&'static str),
    }

    impl recipher_aead::Encrypt for HostValue {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Null => sink.scalar(None, Physical::Null),
                Self::Age(age) => age.visit(sink),
                Self::Wide(wide) => wide.visit(sink),
                Self::Name(name) => name.visit(sink),
            }
        }
    }

    impl EncryptNull for HostValue {}

    /// The data of `declaration`, written as JSON and read back.
    fn through_json<D: stack_encrypt::encrypt::Declaration>(declaration: D) -> DynamicDeclaration {
        let data = DynamicDeclaration::from_declaration(declaration)
            .expect("the declaration should have a form as data");
        let json = serde_json::to_value(&data).expect("the data should be written as JSON");
        serde_json::from_value(json).expect("the JSON should be read back as data")
    }

    /// The reason of the refusal of each value in `$values`, as an element
    /// of a sequence of `$element`, or `None` for a value that is sealed.
    /// Each refusal is made before any key request.
    macro_rules! outcomes {
        ($element:expr, $values:expr) => {{
            let mut reasons = Vec::new();
            for value in $values {
                let (cipher, generates, _) = counting_cipher().await;
                let encrypted: Result<StackCipherText, Error> = sequence()
                    .each($element)
                    .encrypt(vec![value], &cipher.default_keyset())
                    .await;
                let reason = refusal(encrypted.err()).map(|(reason, _)| reason);
                if reason.is_some() {
                    assert_eq!(
                        generates.load(Ordering::SeqCst),
                        0,
                        "a refused value should request no key"
                    );
                }
                reasons.push(reason);
            }
            reasons
        }};
    }

    /// The length of the stored bytes of each sealed value, in order.
    fn sealed_lengths(encrypted: &StackCipherText) -> Vec<usize> {
        match encrypted {
            stack_encrypt::CipherText::Single(sealed) => vec![sealed.to_bytes().len()],
            stack_encrypt::CipherText::Sequence(nodes) => {
                nodes.iter().flat_map(sealed_lengths).collect()
            }
            stack_encrypt::CipherText::Map(entries) => entries
                .iter()
                .flat_map(|(_, node)| sealed_lengths(node))
                .collect(),
            _ => Vec::new(),
        }
    }

    const VALUES: [HostValue; 4] = [
        HostValue::Age(7),
        HostValue::Null,
        HostValue::Wide(7),
        HostValue::Name("ada"),
    ];

    #[test]
    fn writes_the_kind_and_whether_it_can_be_null() {
        let data = DynamicDeclaration::from_declaration(
            ciphertext().of::<Option<u32>>().path(segment!("age")),
        )
        .expect("a ciphertext that states its plaintext should have a form as data");

        assert_eq!(
            serde_json::to_value(&data).ok(),
            Some(json!({ "ciphertext": {
                "path": ["age"],
                "plaintext": { "kind": "uint32", "nullable": true },
            } })),
            "the data should state the plaintext of `Option<u32>`"
        );
    }

    #[test]
    fn writes_no_plaintext_for_a_ciphertext_that_states_none() {
        let data = DynamicDeclaration::from_declaration(ciphertext().path(segment!("age")))
            .expect("a ciphertext that states no plaintext should have a form as data");

        assert_eq!(
            serde_json::to_value(&data).ok(),
            Some(json!({ "ciphertext": { "path": ["age"] } })),
            "the data should have no plaintext"
        );
    }

    #[tokio::test]
    async fn read_back_takes_and_refuses_the_values_of_the_declaration() {
        let age = || ciphertext().of::<Option<u32>>().path(segment!("age"));

        let from_rust = outcomes!(age(), VALUES);
        let from_data = outcomes!(through_json(age()), VALUES);

        assert_eq!(
            from_rust,
            [None, None, Some(Reason::FieldType), Some(Reason::FieldType)],
            "`Option<u32>` should take a u32 and a null, and refuse an i64 and text"
        );
        assert_eq!(
            from_data, from_rust,
            "the data read back should take and refuse the values of the declaration"
        );
    }

    #[tokio::test]
    async fn read_back_refuses_a_null_where_the_plaintext_is_never_null() {
        let age = || ciphertext().of::<u32>().path(segment!("age"));

        let from_rust = outcomes!(age(), VALUES);
        let from_data = outcomes!(through_json(age()), VALUES);

        assert_eq!(
            from_rust,
            [
                None,
                Some(Reason::FieldType),
                Some(Reason::FieldType),
                Some(Reason::FieldType)
            ],
            "`u32` should take a u32 alone"
        );
        assert_eq!(
            from_data, from_rust,
            "the data read back should refuse what the declaration refuses"
        );
    }

    #[tokio::test]
    async fn seals_the_null_of_a_host_as_long_as_a_value() {
        let (cipher, _, _) = counting_cipher().await;
        let ages = || {
            sequence().each(through_json(
                ciphertext().of::<Option<u32>>().path(segment!("ages")),
            ))
        };

        let stored = ages()
            .encrypt(
                vec![HostValue::Age(7), HostValue::Null],
                &cipher.default_keyset(),
            )
            .await
            .expect("the data should seal a u32 and a null");
        let lengths = sealed_lengths(&stored);
        assert_eq!(
            lengths.len(),
            2,
            "the sequence should have two sealed values"
        );
        assert_eq!(
            lengths[0], lengths[1],
            "the null should be sealed as long as a u32"
        );
        let opened: Vec<Option<u32>> = ages()
            .decrypt(stored, &cipher)
            .await
            .expect("the sequence should open");
        assert_eq!(opened, [Some(7), None], "the null should open as None");
    }

    #[tokio::test]
    async fn refuses_to_open_a_value_of_another_kind_of_the_same_length() {
        let (cipher, _, _) = counting_cipher().await;
        // An `i32` and a `u32` seal into leaves of one length.
        let stored = ciphertext()
            .of::<i32>()
            .path(segment!("age"))
            .encrypt(-7i32, &cipher.default_keyset())
            .await
            .expect("the static declaration should seal an i32");
        let age = through_json(ciphertext().of::<u32>().path(segment!("age")));

        let refused: Result<i32, Error> = age.decrypt(stored, &cipher).await;

        assert!(
            matches!(refused, Err(Error::OpenedType { expected: "uint32" })),
            "the data of a u32 should not open an i32, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_to_open_a_null_where_the_plaintext_is_never_null() {
        let (cipher, _, _) = counting_cipher().await;
        let stored = ciphertext()
            .of::<Option<u32>>()
            .path(segment!("age"))
            .encrypt(None::<u32>, &cipher.default_keyset())
            .await
            .expect("the static declaration should seal a null");
        let age = through_json(ciphertext().of::<u32>().path(segment!("age")));

        let refused: Result<Option<u32>, Error> = age.decrypt(stored, &cipher).await;

        assert!(
            matches!(refused, Err(Error::OpenedType { expected: "uint32" })),
            "the data of a u32 that is never null should not open a null, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn opens_any_value_when_it_states_no_plaintext() {
        let (cipher, _, _) = counting_cipher().await;
        let stored = ciphertext()
            .of::<i32>()
            .path(segment!("age"))
            .encrypt(-7i32, &cipher.default_keyset())
            .await
            .expect("the static declaration should seal an i32");
        let age = through_json(ciphertext().path(segment!("age")));

        let opened: Result<i32, Error> = age.decrypt(stored, &cipher).await;

        assert_eq!(
            opened.ok(),
            Some(-7),
            "the data of a ciphertext that states no plaintext should open an i32"
        );
    }

    #[tokio::test]
    async fn refuses_one_value_of_another_kind_before_any_key_request() {
        let (cipher, generates, _) = counting_cipher().await;
        let data: DynamicDeclaration = serde_json::from_value(json!({ "ciphertext": {
            "path": ["age"],
            "plaintext": { "kind": "int32" },
        } }))
        .expect("the data should be read");

        let refused = data.encrypt(7i64, &cipher.default_keyset()).await.err();

        assert_eq!(
            refusal(refused).map(|(reason, _)| reason),
            Some(Reason::FieldType),
            "an i64 should be refused by the data of an int32"
        );
        assert_eq!(
            generates.load(Ordering::SeqCst),
            0,
            "a refused value should request no key"
        );
    }

    #[test]
    fn refuses_data_that_states_a_kind_with_no_rust_type() {
        let refused = serde_json::from_value::<DynamicDeclaration>(json!({ "ciphertext": {
            "path": ["age"],
            "plaintext": { "kind": "uint8" },
        } }))
        .err()
        .map(|refused| refused.to_string());

        assert!(
            refused
                .as_deref()
                .is_some_and(|message| message.contains("no Rust type has the kind `uint8`")),
            "a kind with no Rust type should be refused: {refused:?}"
        );
    }
}
