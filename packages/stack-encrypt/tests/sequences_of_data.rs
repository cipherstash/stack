//! A sequence in a dynamic declaration, beside the static sequence.
//!
//! | Static declaration | The data |
//! |---|---|
//! | `sequence().each(..)` | `{ "sequence": { "each": .. } }` |
//!
//! Each test gives the two the same values. The two give the same context,
//! the same output, and the same errors. Many of the values are frames. The
//! type of a frame does not say how deep it is, so the data must have one
//! sink type for a child at any depth. The compiler checks that here, in a
//! crate that calls `encrypt`.
#![cfg(feature = "dynamic")]

mod common;

use std::collections::BTreeMap;

use common::recording_cipher;
use recipher_aead::plaintext::AnySink;
use recipher_aead::EncryptNull;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::dynamic::frame::OwnedFrame;
use stack_encrypt::dynamic::{DynamicDeclaration, DynamicOutput};
use stack_encrypt::encrypt::{
    ciphertext, passthrough, sequence, Declaration, EncryptionDeclaration as _,
};
use stack_encrypt::error::refusal::{Reason, Step};
use stack_encrypt::{segment, CipherText, Encrypt, Error, StackCipherText};

/// The static ciphertext of one tag.
macro_rules! tag {
    () => {
        ciphertext().of::<String>().path(segment!("tags"))
    };
}

/// The data of `in_rust`, read from its JSON.
fn data<D>(in_rust: D) -> DynamicDeclaration
where
    D: Declaration,
{
    let data = DynamicDeclaration::from_declaration(in_rust).expect("it has a form as data");
    let json = serde_json::to_string(&data).expect("the data is written as JSON");
    serde_json::from_str(&json).expect("the JSON is read back")
}

fn frame(value: impl Encrypt) -> OwnedFrame {
    OwnedFrame::of(value).expect("the value has a frame")
}

fn rows() -> Vec<Vec<String>> {
    vec![
        vec!["ada".to_owned(), "grace".to_owned()],
        Vec::new(),
        vec!["joan".to_owned()],
    ]
}

/// What a call refused: the reason, the row, and the steps inside the row.
#[derive(Debug, PartialEq)]
struct Refused {
    reason: Option<Reason>,
    row: Option<usize>,
    steps: Option<Vec<Step>>,
}

/// The refusal of a call.
fn refused<T>(result: Result<T, Error>) -> Refused {
    match result.map(drop) {
        Err(Error::Input(refusal)) => Refused {
            reason: refusal.reason(),
            row: refusal.row(),
            steps: refusal.location().map(|location| location.steps().to_vec()),
        },
        other => panic!("the value should be refused, got: {other:?}"),
    }
}

mod given_the_same_rows {
    use super::*;

    #[tokio::test]
    async fn each_opens_what_the_other_sealed() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let in_rust = || sequence().each(sequence().each(tag!()));

        let from_rust = in_rust()
            .encrypt(rows(), &keyset)
            .await
            .expect("the static declaration should encrypt");
        let from_data = data(in_rust())
            .encrypt(rows(), &keyset)
            .await
            .expect("the data should encrypt");
        assert_eq!(
            sent.lock().expect("the lock").generate.len(),
            2,
            "each call should make one key request, for every element"
        );

        let by_data: Result<Vec<Vec<String>>, _> =
            data(in_rust()).decrypt(from_rust, &cipher).await;
        let by_rust: Result<Vec<Vec<String>>, _> = in_rust().decrypt(from_data, &cipher).await;

        assert_eq!(by_data.ok(), Some(rows()), "the data should open each row");
        assert_eq!(by_rust.ok(), Some(rows()), "Rust should open each row");
    }

    #[tokio::test]
    async fn the_data_opens_its_typed_output() {
        let (cipher, _) = recording_cipher().await;
        let tags = || data(sequence().each(sequence().each(tag!())));

        let stored: DynamicOutput = tags()
            .encrypt(rows(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the data should encrypt");
        assert!(
            matches!(&stored, DynamicOutput::Sequence(rows) if rows.len() == 3),
            "the output should be a sequence of the rows"
        );
        let opened: Result<Vec<Vec<String>>, _> = tags().decrypt_typed(stored, &cipher).await;

        assert_eq!(opened.ok(), Some(rows()), "the data should open each row");
    }

    #[tokio::test]
    async fn the_data_takes_the_rows_as_one_frame() {
        let (cipher, _) = recording_cipher().await;
        let in_rust = || sequence().each(sequence().each(tag!()));

        let encrypted = data(in_rust())
            .encrypt(frame(rows()), &cipher.default_keyset())
            .await
            .expect("the data should encrypt a frame");
        let opened: Result<Vec<Vec<String>>, _> = in_rust().decrypt(encrypted, &cipher).await;

        assert_eq!(opened.ok(), Some(rows()), "Rust should open each row");
    }

    #[tokio::test]
    async fn a_static_sequence_of_data_opens_what_the_data_sealed() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let frames: Vec<OwnedFrame> = rows().into_iter().map(frame).collect();

        let encrypted = sequence()
            .each(data(sequence().each(tag!())))
            .encrypt(frames, &keyset)
            .await
            .expect("a static sequence of data should encrypt");
        let opened: Result<Vec<Vec<String>>, _> = data(sequence().each(sequence().each(tag!())))
            .decrypt(encrypted, &cipher)
            .await;

        assert_eq!(opened.ok(), Some(rows()), "the data should open each row");
    }
}

mod given_values_in_the_clear {
    use super::*;

    #[tokio::test]
    async fn each_element_keeps_its_value_whatever_its_shape() {
        let (cipher, sent) = recording_cipher().await;
        let value = || vec![vec![BTreeMap::from([("tags".to_owned(), rows())])]];
        let clear = || data(sequence().each(sequence().each(passthrough())));

        let encrypted = clear()
            .encrypt(frame(value()), &cipher.default_keyset())
            .await
            .expect("the data should keep the value");
        let opened: OwnedFrame = clear()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the data should read the value");

        assert_eq!(
            opened.frame().as_bytes(),
            frame(value()).frame().as_bytes(),
            "the value should be read back as it was"
        );
        assert!(
            sent.lock().expect("the lock").generate.is_empty(),
            "a value in the clear should need no key"
        );
    }
}

mod given_a_value_that_an_element_does_not_take {
    use super::*;

    /// A text, or a list of texts.
    enum Mixed {
        Text(&'static str),
        List(Vec<&'static str>),
    }

    impl EncryptNull for Mixed {}

    impl Encrypt for Mixed {
        fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: AnySink,
        {
            match self {
                Self::Text(text) => text.visit(sink),
                Self::List(texts) => texts.visit(sink),
            }
        }
    }

    #[tokio::test]
    async fn the_data_names_the_row_and_the_place_that_the_static_sequence_names() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let in_rust = || sequence().each(sequence().each(tag!()));
        let rows = || {
            vec![
                vec![Mixed::Text("ada")],
                vec![
                    Mixed::Text("grace"),
                    Mixed::Text("joan"),
                    Mixed::List(vec!["a list"]),
                ],
            ]
        };

        let by_rust = refused(in_rust().encrypt(rows(), &keyset).await);
        let by_data = refused(data(in_rust()).encrypt(rows(), &keyset).await);
        let by_data_typed = refused(data(in_rust()).encrypt(rows(), &keyset).typed().await);

        assert_eq!(
            by_rust,
            Refused {
                reason: Some(Reason::NotAScalar),
                row: Some(1),
                steps: Some(vec![Step::Index(2)]),
            },
            "the static sequence should name element 2 of row 1"
        );
        assert_eq!(by_data, by_rust, "the data should name the same place");
        assert_eq!(by_data_typed, by_rust, "its typed call should too");
        assert!(
            sent.lock().expect("the lock").generate.is_empty(),
            "no key should be requested"
        );
    }

    /// Lists four levels deep, with `bad` at 1, 0, 2, 1. Each list is a
    /// frame.
    fn four_levels(bad: OwnedFrame) -> Vec<OwnedFrame> {
        let tags = || frame(vec!["ada"]);
        let level_4 = frame(vec![frame("ada"), bad]);
        let level_3 = frame(vec![tags(), tags(), level_4]);
        let level_2 = frame(vec![level_3]);
        vec![frame(vec![frame(vec![tags()])]), level_2]
    }

    #[tokio::test]
    async fn four_levels_down_the_data_names_each_step_as_the_static_sequence_does() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let three = || sequence().each(sequence().each(sequence().each(tag!())));
        let bad = || {
            [
                (Reason::NotAScalar, frame(vec!["a list"])),
                (Reason::NotAScalar, frame(BTreeMap::from([("k", "a map")]))),
                (Reason::FieldType, frame(7i64)),
                (Reason::FieldType, OwnedFrame::null()),
            ]
        };

        for (case, (reason, _)) in bad().into_iter().enumerate() {
            let rows = || {
                let [a, b, c, d] = bad().map(|(_, bad)| bad);
                four_levels(match case {
                    0 => a,
                    1 => b,
                    2 => c,
                    _ => d,
                })
            };
            let expected = Refused {
                reason: Some(reason),
                row: Some(1),
                steps: Some([0, 2, 1].map(Step::Index).to_vec()),
            };

            let by_rust = sequence().each(three()).encrypt(rows(), &keyset).await;
            let by_data = data(sequence().each(three()))
                .encrypt(frame(rows()), &keyset)
                .await;
            let by_both = sequence()
                .each(data(three()))
                .encrypt(rows(), &keyset)
                .await;

            assert_eq!(refused(by_rust), expected, "the static sequence");
            assert_eq!(refused(by_data), expected, "the data");
            assert_eq!(refused(by_both), expected, "data in a static sequence");
        }
    }

    #[tokio::test]
    async fn the_data_refuses_a_whole_value_that_is_not_a_sequence() {
        let (cipher, _) = recording_cipher().await;

        let by_data = data(sequence().each(tag!()))
            .encrypt("ada", &cipher.default_keyset())
            .await;

        // The static declaration does not compile with this value.
        assert_eq!(
            refused(by_data),
            Refused {
                reason: Some(Reason::NotAnArray),
                row: None,
                steps: Some(Vec::new()),
            },
            "text has no row to name"
        );
    }
}

mod given_a_null_of_a_fixed_width {
    use super::*;

    /// The length of the one sealed value in `encrypted`.
    fn sealed_length(encrypted: StackCipherText) -> usize {
        match encrypted {
            CipherText::Sequence(elements) => elements.into_iter().map(sealed_length).sum(),
            CipherText::Map(outputs) => outputs
                .into_iter()
                .map(|(_, output)| sealed_length(output))
                .sum(),
            CipherText::Single(leaf) => leaf.ciphertext().len(),
            other => panic!("expected one sealed value, got: {other:?}"),
        }
    }

    /// The lengths that a static sequence of a sequence of `$each` and its
    /// data give to a null of an `i64`, and to the value 7.
    macro_rules! lengths {
        ($each:expr) => {{
            let (cipher, _) = recording_cipher().await;
            let keyset = cipher.default_keyset();
            let in_rust = || sequence().each(sequence().each($each));
            let mut lengths = Vec::new();
            for value in [None, Some(7i64)] {
                let by_rust = in_rust().encrypt(vec![vec![value]], &keyset).await;
                let by_data = data(in_rust()).encrypt(vec![vec![value]], &keyset).await;
                lengths.push((
                    sealed_length(by_rust.expect("the static declaration should encrypt")),
                    sealed_length(by_data.expect("the data should encrypt")),
                ));
            }
            lengths
        }};
    }

    /// Checks that each side seals the null as long as the value.
    fn assert_one_length(lengths: &[(usize, usize)]) {
        let (first, _) = lengths[0];
        assert!(
            lengths.iter().all(|pair| *pair == (first, first)),
            "a null and a value should have one length on each side, got: {lengths:?}"
        );
    }

    #[tokio::test]
    async fn it_is_as_long_as_a_value_with_no_stated_plaintext() {
        assert_one_length(&lengths!(ciphertext().path(segment!("age"))));
    }

    #[tokio::test]
    async fn it_is_as_long_as_a_value_of_the_stated_plaintext() {
        assert_one_length(&lengths!(ciphertext()
            .of::<Option<i64>>()
            .path(segment!("age"))));
    }
}
