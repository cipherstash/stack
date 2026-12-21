//! The declaration of each built-in target, against the older target.
//!
//! Each built-in target has one declaration, with a path that the caller
//! gives. A target is built from what the declaration stores, and converts
//! back to it. For the same keyset, value, and context, these tests show
//! that the declaration gives the older target:
//!
//! - the same key descriptor;
//! - the same AAD, as each side opens what the other sealed;
//! - the same bytes for every term.
//!
//! A sealed value has a new nonce each time, so its bytes are not compared.
//! The older context `(users, email)` is the path `("users", "email")`.

mod common;

use std::cmp::Ordering;
use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use miette::Diagnostic as _;
use stack_encrypt::context::PathSegment;
use stack_encrypt::encrypt::{EncryptionDeclaration as _, Encrypts};
use stack_encrypt::error::refusal::Reason;
use stack_encrypt::index::json::{JsonDocument, JsonPlaintext};
use stack_encrypt::index::{
    DefaultMatch, EqualityTerm, MatchConfig, MatchOptions, MatchTerms, OpeTerm, OreBlockTerm,
    OreTerm, TermError, Tokenizer,
};
use stack_encrypt::target::{DeclaredSource, DeclaredTarget, Encrypted};
use stack_encrypt::{
    nonempty, CipherText, DecryptFrom as _, EncryptInto as _, Error, Label, NonEmpty, StackCipher,
    StackCipherText, Term,
};

/// The value that most tests seal.
const EMAIL: &str = "ada@example.com";

/// The path that most tests give.
const USERS_EMAIL: (&str, &str) = ("users", "email");

/// A path of two segments from the caller.
type Column = (PathSegment, (PathSegment, ()));

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

/// The terms that most tests store beside a ciphertext.
type ThreeTerms = (EqualityTerm, OreTerm<String>, MatchTerms);

/// The label of the paths `users`, `email`, as the older code takes it.
fn users_email() -> NonEmpty<Label> {
    NonEmpty::from(Label::parse("users/email").expect("a label"))
}

/// Each key descriptor of an encryption, since the last call of this
/// function.
fn generated_since(sent: &Arc<Mutex<SentDescriptors>>, before: &mut usize) -> Vec<String> {
    let generated = sent.lock().expect("the lock").generated();
    let new = generated[*before..].to_vec();
    *before = generated.len();
    new
}

/// The number of calls to the key source for the keys of an encryption.
fn generate_requests(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").generate.len()
}

/// The number of calls to the key source for the keys of a decryption.
fn retrieve_requests(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").retrieve.len()
}

/// Each node of `stored`, as text: its kind, each map key in order, and
/// the bytes of each term, label, and sealed value.
fn shape_and_bytes(stored: &StackCipherText) -> String {
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    match stored {
        CipherText::Single(leaf) => format!("single({})", hex(&leaf.to_bytes())),
        CipherText::Sequence(nodes) => {
            let nodes: Vec<String> = nodes.iter().map(shape_and_bytes).collect();
            format!("sequence[{}]", nodes.join(","))
        }
        CipherText::Map(entries) => {
            let entries: Vec<String> = entries
                .iter()
                .map(|(key, node)| format!("{key}={}", shape_and_bytes(node)))
                .collect();
            format!("map{{{}}}", entries.join(","))
        }
        CipherText::Term(term) => format!("term({})", hex(term.as_bytes())),
        CipherText::Label(frame) => format!("label({})", hex(&frame.0)),
        other => panic!("a built-in target does not store this node: {other:?}"),
    }
}

/// The reason of the refusal of a stored value that the declaration does
/// not store. The refusal is an input error of a stored record.
fn reason<T: std::fmt::Debug>(refused: Result<T, Error>) -> Reason {
    let error = match refused {
        Ok(target) => panic!("the stored value should be refused, got: {target:?}"),
        Err(error) => error,
    };
    let code = error.code().map(|code| code.to_string());
    match error {
        Error::Input(refusal) => {
            assert_eq!(
                code.as_deref(),
                Some("stack_encrypt::dynamic_record"),
                "the code of a stored value that does not match"
            );
            refusal
                .reason()
                .expect("a refused stored value should have a reason")
        }
        other => panic!("expected an input error, got: {other:?}"),
    }
}

/// The key of each output of `stored`, in order.
fn keys(stored: &StackCipherText) -> Vec<String> {
    match stored {
        CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.clone()).collect(),
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// [`EMAIL`], encrypted by the declaration of a ciphertext under
/// [`USERS_EMAIL`].
async fn declared_ciphertext(cipher: &Cipher) -> StackCipherText {
    StackCipherText::encrypt_declared(EMAIL.to_owned(), &cipher.default_keyset(), USERS_EMAIL)
        .await
        .expect("the declaration should seal the value")
}

/// [`EMAIL`], encrypted by the older target under `(users, email)`.
async fn older_ciphertext(cipher: &Cipher) -> StackCipherText {
    EMAIL
        .to_owned()
        .encrypt_into_with_context::<StackCipherText, _>(&cipher.default_keyset(), users_email())
        .await
        .expect("the older target should seal the value")
}

mod a_ciphertext {
    use super::*;

    #[tokio::test]
    async fn requests_the_key_under_the_descriptor_of_the_older_target() {
        let (cipher, sent) = recording_cipher().await;
        let mut before = 0;

        older_ciphertext(&cipher).await;
        let older = generated_since(&sent, &mut before);
        declared_ciphertext(&cipher).await;
        let declared = generated_since(&sent, &mut before);

        assert_eq!(older, ["users/email"], "the older target's descriptor");
        assert_eq!(
            declared, older,
            "the declaration should request the key under the same descriptor"
        );
    }

    #[tokio::test]
    async fn opens_with_the_older_target_what_the_declaration_sealed() {
        let (cipher, _) = recording_cipher().await;
        let declared = declared_ciphertext(&cipher).await;

        let opened = String::decrypt_from_with_context(declared, &cipher, users_email())
            .await
            .expect("the older target should open the value under the same AAD");

        assert_eq!(opened, EMAIL, "the value should be the sealed value");
    }

    #[tokio::test]
    async fn opens_with_the_declaration_what_the_older_target_sealed() {
        let (cipher, _) = recording_cipher().await;
        let older = older_ciphertext(&cipher).await;

        let opened: String = older
            .decrypt_declared(&cipher, USERS_EMAIL)
            .await
            .expect("the declaration should open the value under the same AAD");

        assert_eq!(opened, EMAIL, "the value should be the sealed value");
    }

    #[tokio::test]
    async fn takes_one_segment_as_the_older_target_takes_one_text() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let mut before = 0;

        let older = EMAIL
            .to_owned()
            .encrypt_into_with_context::<StackCipherText, _>(&keyset, nonempty!("users/email"))
            .await
            .expect("the older target should seal the value");
        let older_descriptors = generated_since(&sent, &mut before);
        let declared = StackCipherText::encrypt_declared(EMAIL.to_owned(), &keyset, "users/email")
            .await
            .expect("the declaration should seal the value");

        assert_eq!(
            generated_since(&sent, &mut before),
            older_descriptors,
            "one segment should be the descriptor of one text"
        );
        let opened = String::decrypt_from_with_context(declared, &cipher, nonempty!("users/email"))
            .await
            .expect("the older target should open the value");
        assert_eq!(opened, EMAIL);
        let opened: String = older
            .decrypt_declared(&cipher, "users/email")
            .await
            .expect("the declaration should open the value");
        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn takes_four_segments_as_the_older_target_takes_four_nested_from_the_left() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let nested = || nonempty!("app").with("users").with("contact").with("email");
        let path = ("app", "users", "contact", "email");
        let mut before = 0;

        let older = EMAIL
            .to_owned()
            .encrypt_into_with_context::<StackCipherText, _>(&keyset, nested())
            .await
            .expect("the older target should seal the value");
        let older_descriptors = generated_since(&sent, &mut before);
        let declared = StackCipherText::encrypt_declared(EMAIL.to_owned(), &keyset, path)
            .await
            .expect("the declaration should seal the value");

        assert_eq!(older_descriptors, ["((app/users)/contact)/email"]);
        assert_eq!(
            generated_since(&sent, &mut before),
            older_descriptors,
            "four segments should nest from the left"
        );
        let opened = String::decrypt_from_with_context(declared, &cipher, nested())
            .await
            .expect("the older target should open the value");
        assert_eq!(opened, EMAIL);
        let opened: String = older
            .decrypt_declared(&cipher, path)
            .await
            .expect("the declaration should open the value");
        assert_eq!(opened, EMAIL);
    }

    /// A `Label` of three or more segments is a flat list. A path from the
    /// caller nests from the left. So the older context of such a label is
    /// not a path from the caller. A label of two segments is.
    #[tokio::test]
    async fn is_not_sealed_under_a_label_of_four_segments() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let label = NonEmpty::from(Label::parse("app/users/contact/email").expect("a label"));
        let mut before = 0;

        let older = EMAIL
            .to_owned()
            .encrypt_into_with_context::<StackCipherText, _>(&keyset, label)
            .await
            .expect("the older target should seal the value");
        let older_descriptors = generated_since(&sent, &mut before);
        StackCipherText::encrypt_declared(
            EMAIL.to_owned(),
            &keyset,
            ("app", "users", "contact", "email"),
        )
        .await
        .expect("the declaration should seal the value");

        assert_eq!(older_descriptors, ["app/users/contact/email"]);
        assert_eq!(
            generated_since(&sent, &mut before),
            ["((app/users)/contact)/email"]
        );
        let refused: Result<String, _> = older
            .decrypt_declared(&cipher, ("app", "users", "contact", "email"))
            .await;
        assert!(
            matches!(refused, Err(Error::Aead)),
            "the AAD of the label should differ, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn is_the_sealed_value_that_the_declaration_stores_under_c() {
        let (cipher, _) = recording_cipher().await;
        let stored = <StackCipherText as DeclaredTarget<&str, Column>>::declaration()
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path(USERS_EMAIL)
            .await
            .expect("the declaration should seal the value");
        let expected = shape_and_bytes(&stored);
        assert_eq!(keys(&stored), ["c", "path"], "the declaration's outputs");

        let target = <StackCipherText as DeclaredTarget<&str, Column>>::from_stored(stored)
            .expect("the stored value should be a ciphertext");
        assert!(
            matches!(target, CipherText::Single(_)),
            "the target should be the sealed value alone"
        );

        let back =
            <StackCipherText as DeclaredSource<String, Column>>::into_stored(target, USERS_EMAIL)
                .expect("the target should convert back");
        assert_eq!(
            shape_and_bytes(&back),
            expected,
            "the target and the path should convert back to the stored bytes"
        );
    }

    #[tokio::test]
    async fn refuses_a_segment_that_breaks_the_rule_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;

        let refused = StackCipherText::encrypt_declared(
            EMAIL.to_owned(),
            &cipher.default_keyset(),
            ("users", " email"),
        )
        .await;

        assert!(
            matches!(refused, Err(Error::PathSegment { index: 1, .. })),
            "the segment with a leading space should be refused, got: {refused:?}"
        );
        assert_eq!(generate_requests(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_an_empty_segment_on_decrypt_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let stored = declared_ciphertext(&cipher).await;

        let refused: Result<String, _> = stored.decrypt_declared(&cipher, ("users", "")).await;

        assert!(
            matches!(refused, Err(Error::PathSegment { index: 1, .. })),
            "the empty segment should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_requests(&sent), 0, "no key should be requested");
    }

    /// Bytes are one value, as for the older target: a `Vec<u8>` is sealed
    /// into one ciphertext, not a sequence.
    #[tokio::test]
    async fn seals_bytes_into_one_ciphertext_that_the_older_target_opens() {
        let (cipher, _) = recording_cipher().await;
        let bytes = vec![0x00, 0x01, 0xfe, 0xff];

        let declared =
            StackCipherText::encrypt_declared(bytes.clone(), &cipher.default_keyset(), USERS_EMAIL)
                .await
                .expect("the declaration should seal the bytes");

        assert!(
            matches!(declared, CipherText::Single(_)),
            "the bytes should be one sealed value, got: {declared:?}"
        );
        let opened = Vec::<u8>::decrypt_from_with_context(declared, &cipher, users_email())
            .await
            .expect("the older target should open the bytes");
        assert_eq!(opened, bytes);
    }
}

mod a_term {
    use super::*;

    /// The bytes of the term `T` of [`EMAIL`] under [`USERS_EMAIL`]: the
    /// older target's, then the declaration's. With them, the descriptors
    /// of each call.
    async fn both<T>(to_bytes: fn(&T) -> Vec<u8>) -> (Vec<u8>, Vec<u8>, usize)
    where
        T: DeclaredTarget<String, Column, Stored = StackCipherText>
            + stack_encrypt::target::EncryptTarget<
                String,
                ContextInput = stack_encrypt::context::RequiredContext<
                    stack_encrypt::CallerContext,
                >,
            >,
    {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let older: T = EMAIL
            .to_owned()
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should derive the term");
        let declared = T::encrypt_declared(EMAIL.to_owned(), &keyset, USERS_EMAIL)
            .await
            .expect("the declaration should derive the term");
        (
            to_bytes(&older),
            to_bytes(&declared),
            generate_requests(&sent),
        )
    }

    #[tokio::test]
    async fn derives_the_equality_term_of_the_older_target() {
        let (older, declared, keys) = both::<EqualityTerm>(EqualityTerm::to_bytes).await;
        assert_eq!(declared, older, "the equality terms should be equal");
        assert_eq!(keys, 0, "a term should request no data key");
    }

    #[tokio::test]
    async fn derives_the_match_terms_of_the_older_target() {
        let (older, declared, _) = both::<MatchTerms>(MatchTerms::to_bytes).await;
        assert_eq!(declared, older, "the match terms should be equal");
    }

    #[tokio::test]
    async fn derives_the_ore_term_of_the_older_target() {
        let (older, declared, _) = both::<OreTerm<String>>(OreTerm::to_bytes).await;
        assert_eq!(declared, older, "the ORE terms should be equal");
    }

    #[tokio::test]
    async fn derives_the_ope_term_of_the_older_target() {
        let (older, declared, _) = both::<OpeTerm<String>>(OpeTerm::to_bytes).await;
        assert_eq!(declared, older, "the OPE terms should be equal");
    }

    /// A block ORE term has a random nonce, so its bytes differ each time.
    /// Two terms of one key compare as their values do.
    #[tokio::test]
    async fn derives_a_block_ore_term_that_orders_with_the_older_target() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let older = |value: &str| {
            value
                .to_owned()
                .encrypt_into_with_context::<OreBlockTerm<String>, _>(&keyset, users_email())
        };
        let lower = older("aaron@example.com")
            .await
            .expect("the older target should derive the term");
        let same = older(EMAIL)
            .await
            .expect("the older target should derive the term");
        let higher = older("zed@example.com")
            .await
            .expect("the older target should derive the term");

        let declared =
            OreBlockTerm::<String>::encrypt_declared(EMAIL.to_owned(), &keyset, USERS_EMAIL)
                .await
                .expect("the declaration should derive the term");

        assert_eq!(declared.compare(&lower), Some(Ordering::Greater));
        assert_eq!(declared.compare(&same), Some(Ordering::Equal));
        assert_eq!(declared.compare(&higher), Some(Ordering::Less));
    }

    #[tokio::test]
    async fn derives_the_ore_term_of_an_integer_of_the_older_target() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let older: OreTerm<u32> = 42u32
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should derive the term");
        let declared = OreTerm::<u32>::encrypt_declared(42u32, &keyset, USERS_EMAIL)
            .await
            .expect("the declaration should derive the term");

        assert_eq!(declared.to_bytes(), older.to_bytes());
    }

    #[tokio::test]
    async fn is_the_term_that_its_index_stores_and_converts_back() {
        let (cipher, _) = recording_cipher().await;
        let stored = <EqualityTerm as DeclaredTarget<&str, Column>>::declaration()
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path(USERS_EMAIL)
            .await
            .expect("the index should derive the term");
        let expected = shape_and_bytes(&stored);
        assert_eq!(
            keys(&stored),
            ["eq"],
            "an index alone stores its term alone"
        );

        let term = <EqualityTerm as DeclaredTarget<&str, Column>>::from_stored(stored)
            .expect("the stored value should be the term");

        assert_eq!(
            shape_and_bytes(&StackCipherText::from(term)),
            expected,
            "the term should convert back to what its index stored"
        );
    }

    #[tokio::test]
    async fn refuses_the_stored_value_of_another_term() {
        let (cipher, _) = recording_cipher().await;
        let stored = OreTerm::<String>::encrypt_declared(
            EMAIL.to_owned(),
            &cipher.default_keyset(),
            USERS_EMAIL,
        )
        .await
        .map(StackCipherText::from)
        .expect("the declaration should derive the term");

        let refused = <EqualityTerm as DeclaredTarget<&str, Column>>::from_stored(stored);

        assert_eq!(
            reason(refused),
            Reason::NoTermNode,
            "the stored value of an ORE term has no equality term"
        );
    }

    #[tokio::test]
    async fn refuses_bytes_that_are_not_a_term_of_its_type() {
        let stored = CipherText::Map(vec![(
            "eq".to_owned(),
            CipherText::Term(stack_encrypt::Term::new(vec![1, 2, 3])),
        )]);

        let refused = <EqualityTerm as DeclaredTarget<&str, Column>>::from_stored(stored);

        assert!(
            matches!(refused, Err(Error::Term(TermError::Bytes(_)))),
            "three bytes are not an equality term, and the cause is kept, got: {refused:?}"
        );
    }

    /// The stored value of the term `T` of `source`, converted to `T` and
    /// back: the shape and bytes of each side.
    async fn converted_back<T, S>(source: S) -> (String, String)
    where
        T: DeclaredTarget<S, Column, Stored = StackCipherText>,
        T::Declaration: Encrypts<S>,
        StackCipherText: From<T>,
    {
        let (cipher, _) = recording_cipher().await;
        let stored = T::declaration()
            .encrypt(source, &cipher.default_keyset())
            .with_path(USERS_EMAIL)
            .await
            .expect("the index should derive the term");
        let expected = shape_and_bytes(&stored);
        let term = T::from_stored(stored).expect("the stored value should be the term");
        (shape_and_bytes(&StackCipherText::from(term)), expected)
    }

    #[tokio::test]
    async fn converts_each_term_back_to_what_its_index_stored() {
        let pairs = [
            ("eq", converted_back::<EqualityTerm, _>(EMAIL).await),
            ("match", converted_back::<MatchTerms, _>(EMAIL).await),
            ("ore", converted_back::<OreTerm<String>, _>(EMAIL).await),
            ("ope", converted_back::<OpeTerm<String>, _>(EMAIL).await),
            (
                "ore_block",
                converted_back::<OreBlockTerm<String>, _>(EMAIL).await,
            ),
            (
                "ore of an integer",
                converted_back::<OreTerm<u32>, _>(42u32).await,
            ),
        ];

        for (term, (back, stored)) in pairs {
            assert_eq!(back, stored, "the {term} term should convert back");
        }
    }

    /// The options of the match types of EQL, `EqlMatch`: 3-grams, both
    /// token filters, and 6 positions for each token in a filter of 2048.
    struct EqlOptions;

    impl MatchConfig for EqlOptions {
        fn options() -> MatchOptions {
            MatchOptions {
                tokenizer: Tokenizer::Ngram { length: 3 },
                downcase: true,
                short_words: true,
                k: 6,
                m: 2048,
            }
        }
    }

    /// A declared match target takes the options of its type. The text has
    /// a short word and upper case, so each token filter changes the terms.
    #[tokio::test]
    async fn derives_the_match_terms_of_the_older_target_under_other_options() {
        const NAME: &str = "Ng, Ada LOVELACE";
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let older: MatchTerms<EqlOptions> = NAME
            .to_owned()
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should derive the terms");
        let declared =
            MatchTerms::<EqlOptions>::encrypt_declared(NAME.to_owned(), &keyset, USERS_EMAIL)
                .await
                .expect("the declaration should derive the terms");
        let default =
            MatchTerms::<DefaultMatch>::encrypt_declared(NAME.to_owned(), &keyset, USERS_EMAIL)
                .await
                .expect("the declaration should derive the terms");

        assert_eq!(
            declared.to_bytes(),
            older.to_bytes(),
            "the match terms should be equal under the options of EQL"
        );
        assert_ne!(
            declared.to_bytes(),
            default.to_bytes(),
            "the options should change the terms"
        );
    }
}

mod a_ciphertext_with_terms {
    use super::*;

    /// [`EMAIL`], encrypted by the declaration with three terms.
    async fn declared(cipher: &Cipher) -> Encrypted<ThreeTerms> {
        Encrypted::<ThreeTerms>::encrypt_declared(
            EMAIL.to_owned(),
            &cipher.default_keyset(),
            USERS_EMAIL,
        )
        .await
        .expect("the declaration should seal the value")
    }

    /// [`EMAIL`], encrypted by the older target with three terms.
    async fn older(cipher: &Cipher) -> Encrypted<ThreeTerms> {
        EMAIL
            .to_owned()
            .encrypt_into_with_context(&cipher.default_keyset(), users_email())
            .await
            .expect("the older target should seal the value")
    }

    #[tokio::test]
    async fn derives_each_term_of_the_older_target() {
        let (cipher, _) = recording_cipher().await;

        let older = older(&cipher).await;
        let declared = declared(&cipher).await;

        assert_eq!(declared.terms.0.to_bytes(), older.terms.0.to_bytes(), "eq");
        assert_eq!(declared.terms.1.to_bytes(), older.terms.1.to_bytes(), "ore");
        assert_eq!(
            declared.terms.2.to_bytes(),
            older.terms.2.to_bytes(),
            "match"
        );
    }

    #[tokio::test]
    async fn requests_one_key_under_the_descriptor_of_the_older_target() {
        let (cipher, sent) = recording_cipher().await;
        let mut before = 0;

        older(&cipher).await;
        let older = generated_since(&sent, &mut before);
        declared(&cipher).await;

        assert_eq!(older, ["users/email"], "the older target's descriptor");
        assert_eq!(generated_since(&sent, &mut before), older);
    }

    #[tokio::test]
    async fn opens_what_the_other_side_sealed() {
        let (cipher, _) = recording_cipher().await;

        let opened =
            String::decrypt_from_with_context(declared(&cipher).await, &cipher, users_email())
                .await
                .expect("the older target should open what the declaration sealed");
        assert_eq!(opened, EMAIL);

        let opened: String = older(&cipher)
            .await
            .decrypt_declared(&cipher, USERS_EMAIL)
            .await
            .expect("the declaration should open what the older target sealed");
        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn is_what_the_declaration_stores_and_converts_back() {
        let (cipher, _) = recording_cipher().await;
        let stored = <Encrypted<ThreeTerms> as DeclaredTarget<&str, Column>>::declaration()
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path(USERS_EMAIL)
            .await
            .expect("the declaration should seal the value");
        let expected = shape_and_bytes(&stored);
        assert_eq!(keys(&stored), ["c", "path", "eq", "ore", "match"]);

        let target = <Encrypted<ThreeTerms> as DeclaredTarget<&str, Column>>::from_stored(stored)
            .expect("the stored value should be a ciphertext with three terms");
        let back = <Encrypted<ThreeTerms> as DeclaredSource<String, Column>>::into_stored(
            target,
            USERS_EMAIL,
        )
        .expect("the target should convert back");

        assert_eq!(shape_and_bytes(&back), expected);
    }

    #[tokio::test]
    async fn refuses_a_stored_value_with_a_term_that_it_has_no_place_for() {
        let (cipher, _) = recording_cipher().await;
        let stored = <Encrypted<ThreeTerms> as DeclaredTarget<&str, Column>>::declaration()
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path(USERS_EMAIL)
            .await
            .expect("the declaration should seal the value");

        let refused =
            <Encrypted<EqualityTerm> as DeclaredTarget<&str, Column>>::from_stored(stored);

        assert_eq!(
            reason(refused),
            Reason::ExtraNode,
            "the ORE and match terms have no place"
        );
    }

    #[tokio::test]
    async fn refuses_a_stored_value_that_lacks_a_term() {
        let (cipher, _) = recording_cipher().await;
        let stored = declared_ciphertext(&cipher).await;
        let stored =
            <StackCipherText as DeclaredSource<String, Column>>::into_stored(stored, USERS_EMAIL)
                .expect("the ciphertext should convert back");

        let refused =
            <Encrypted<EqualityTerm> as DeclaredTarget<&str, Column>>::from_stored(stored);

        assert_eq!(
            reason(refused),
            Reason::NoTermNode,
            "the equality term is missing"
        );
    }
}

mod an_option {
    use super::*;

    #[tokio::test]
    async fn stores_nothing_for_none_and_requests_no_key() {
        let (cipher, sent) = recording_cipher().await;

        let stored = Option::<StackCipherText>::encrypt_declared(
            None::<String>,
            &cipher.default_keyset(),
            USERS_EMAIL,
        )
        .await
        .expect("a None should encrypt");

        assert!(stored.is_none(), "a None should store nothing");
        assert_eq!(generate_requests(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn opens_none_to_none_and_requests_no_key() {
        let (cipher, sent) = recording_cipher().await;

        let opened: Option<String> = None::<StackCipherText>
            .decrypt_declared(&cipher, USERS_EMAIL)
            .await
            .expect("a None should decrypt");

        assert_eq!(opened, None);
        assert_eq!(retrieve_requests(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_segment_that_breaks_the_rule_for_none_too() {
        let (cipher, _) = recording_cipher().await;

        let refused = Option::<StackCipherText>::encrypt_declared(
            None::<String>,
            &cipher.default_keyset(),
            ("users", ""),
        )
        .await;

        assert!(
            matches!(refused, Err(Error::PathSegment { index: 1, .. })),
            "the empty segment should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_an_empty_segment_on_decrypt_of_none_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;

        let refused: Result<Option<String>, _> = None::<StackCipherText>
            .decrypt_declared(&cipher, ("users", ""))
            .await;

        assert!(
            matches!(refused, Err(Error::PathSegment { index: 1, .. })),
            "the empty segment should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_requests(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn seals_some_as_the_target_inside_it_seals_the_value() {
        let (cipher, sent) = recording_cipher().await;
        let mut before = 0;

        let stored = Option::<StackCipherText>::encrypt_declared(
            Some(EMAIL.to_owned()),
            &cipher.default_keyset(),
            USERS_EMAIL,
        )
        .await
        .expect("a Some should encrypt");

        assert_eq!(generated_since(&sent, &mut before), ["users/email"]);
        let opened = String::decrypt_from_with_context(
            stored.expect("a Some should store a ciphertext"),
            &cipher,
            users_email(),
        )
        .await
        .expect("the older target should open the value");
        assert_eq!(opened, EMAIL);
    }

    #[tokio::test]
    async fn opens_some_with_the_declaration_of_the_target_inside_it() {
        let (cipher, _) = recording_cipher().await;
        let older: Option<StackCipherText> = Some(EMAIL.to_owned())
            .encrypt_into_with_context(&cipher.default_keyset(), users_email())
            .await
            .expect("the older target should seal the value");

        let opened: Option<String> = older
            .decrypt_declared(&cipher, USERS_EMAIL)
            .await
            .expect("the declaration should open the value");

        assert_eq!(opened.as_deref(), Some(EMAIL));
    }
}

mod a_vec {
    use super::*;

    /// Three values to seal in one batch.
    fn emails() -> Vec<String> {
        ["ada@example.com", "grace@example.com", "alan@example.com"]
            .map(String::from)
            .to_vec()
    }

    #[tokio::test]
    async fn seals_each_element_in_one_key_request() {
        let (cipher, sent) = recording_cipher().await;

        let stored = Vec::<StackCipherText>::encrypt_declared(
            emails(),
            &cipher.default_keyset(),
            USERS_EMAIL,
        )
        .await
        .expect("the batch should seal");

        assert_eq!(stored.len(), 3, "one ciphertext for each element");
        assert_eq!(generate_requests(&sent), 1, "one key request for the batch");
        assert_eq!(
            sent.lock().expect("the lock").generated(),
            ["users/email", "users/email", "users/email"],
            "one key for each element, under the path"
        );
    }

    #[tokio::test]
    async fn derives_the_terms_of_each_element_of_the_older_target() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let older: Vec<Encrypted<ThreeTerms>> = emails()
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should seal the batch");
        let declared =
            Vec::<Encrypted<ThreeTerms>>::encrypt_declared(emails(), &keyset, USERS_EMAIL)
                .await
                .expect("the declaration should seal the batch");

        assert_eq!(declared.len(), older.len(), "one target for each element");
        for (older, declared) in older.iter().zip(&declared) {
            assert_eq!(declared.terms.0.to_bytes(), older.terms.0.to_bytes());
            assert_eq!(declared.terms.1.to_bytes(), older.terms.1.to_bytes());
            assert_eq!(declared.terms.2.to_bytes(), older.terms.2.to_bytes());
        }
    }

    #[tokio::test]
    async fn opens_what_the_other_side_sealed_in_one_key_request_each() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let declared = Vec::<StackCipherText>::encrypt_declared(emails(), &keyset, USERS_EMAIL)
            .await
            .expect("the declaration should seal the batch");
        let older: Vec<StackCipherText> = emails()
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should seal the batch");

        let opened = Vec::<String>::decrypt_from_with_context(declared, &cipher, users_email())
            .await
            .expect("the older target should open the batch");
        assert_eq!(opened, emails());
        let before = retrieve_requests(&sent);
        let opened: Vec<String> = older
            .decrypt_declared(&cipher, USERS_EMAIL)
            .await
            .expect("the declaration should open the batch");
        assert_eq!(opened, emails());
        assert_eq!(
            retrieve_requests(&sent) - before,
            1,
            "one key request for the batch"
        );
    }

    #[tokio::test]
    async fn seals_and_opens_an_empty_batch_with_no_key_request() {
        let (cipher, sent) = recording_cipher().await;

        let stored = Vec::<StackCipherText>::encrypt_declared(
            Vec::<String>::new(),
            &cipher.default_keyset(),
            USERS_EMAIL,
        )
        .await
        .expect("an empty batch should seal");
        let opened: Vec<String> = stored
            .decrypt_declared(&cipher, USERS_EMAIL)
            .await
            .expect("an empty batch should open");

        assert!(opened.is_empty());
        assert_eq!(generate_requests(&sent) + retrieve_requests(&sent), 0);
    }

    #[tokio::test]
    async fn refuses_a_stored_value_that_is_not_a_sequence() {
        let (cipher, _) = recording_cipher().await;
        let stored = declared_ciphertext(&cipher).await;
        let stored =
            <StackCipherText as DeclaredSource<String, Column>>::into_stored(stored, USERS_EMAIL)
                .expect("the ciphertext should convert back");

        let refused =
            <Vec<StackCipherText> as DeclaredTarget<Vec<&str>, Column>>::from_stored(stored);

        assert_eq!(
            reason(refused),
            Reason::NotAnArray,
            "one ciphertext is not a sequence"
        );
    }

    #[tokio::test]
    async fn refuses_an_empty_segment_on_decrypt_of_an_empty_batch_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;

        let refused: Result<Vec<String>, _> = Vec::<StackCipherText>::new()
            .decrypt_declared(&cipher, ("users", ""))
            .await;

        assert!(
            matches!(refused, Err(Error::PathSegment { index: 1, .. })),
            "the empty segment should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_requests(&sent), 0, "no key should be requested");
    }
}

/// A stored value that the declaration of a target does not store. Each is
/// refused with its own reason, before any key is requested.
mod a_stored_value_that_the_declaration_does_not_store {
    use super::*;

    /// The nodes that the declaration of a ciphertext with two terms stores:
    /// the sealed value, the label of the path, and the two terms.
    struct Nodes {
        sealed: StackCipherText,
        label: StackCipherText,
        eq: StackCipherText,
        ore: StackCipherText,
    }

    /// A stored value to refuse, built from the nodes, with what it is and
    /// the reason of its refusal.
    type Case = (&'static str, fn(Nodes) -> StackCipherText, Reason);

    /// New nodes of [`EMAIL`] under [`USERS_EMAIL`].
    async fn nodes(cipher: &Cipher) -> Nodes {
        let stored = <Encrypted<(EqualityTerm, OreTerm<String>)> as DeclaredTarget<
            &str,
            Column,
        >>::declaration()
        .encrypt(EMAIL, &cipher.default_keyset())
        .with_path(USERS_EMAIL)
        .await
        .expect("the declaration should seal the value");
        assert_eq!(keys(&stored), ["c", "path", "eq", "ore"]);
        let CipherText::Map(outputs) = stored else {
            unreachable!("the keys are of a map");
        };
        let mut nodes = outputs.into_iter().map(|(_, node)| node);
        let mut next = || nodes.next().expect("a node for each key");
        Nodes {
            sealed: next(),
            label: next(),
            eq: next(),
            ore: next(),
        }
    }

    /// The map of `entries`, in order.
    fn map<const N: usize>(entries: [(&str, StackCipherText); N]) -> StackCipherText {
        CipherText::Map(
            entries
                .into_iter()
                .map(|(key, node)| (key.to_owned(), node))
                .collect(),
        )
    }

    /// A node of a kind that no built-in target stores.
    fn passthrough() -> StackCipherText {
        CipherText::Passthrough(common::passthrough(EMAIL.to_owned()))
    }

    /// The reason of the refusal of each case by `from_stored`, beside the
    /// reason that the case names. No key is requested.
    async fn refusals<T>(cases: &[Case], from_stored: fn(StackCipherText) -> Result<T, Error>)
    where
        T: std::fmt::Debug,
    {
        let (cipher, sent) = recording_cipher().await;
        for (case, build, expected) in cases {
            let stored = build(nodes(&cipher).await);
            let before = retrieve_requests(&sent);

            assert_eq!(reason(from_stored(stored)), *expected, "{case}");
            assert_eq!(retrieve_requests(&sent), before, "{case}: no key");
        }
    }

    #[tokio::test]
    async fn refuses_each_as_a_ciphertext() {
        let cases: &[Case] = &[
            ("a sealed value alone", |n| n.sealed, Reason::OutputsNotMap),
            (
                "a repeated c",
                |n| map([("c", n.sealed), ("path", n.label), ("c", n.eq)]),
                Reason::RepeatedKey,
            ),
            (
                "a repeated path",
                |n| map([("c", n.sealed), ("path", n.label), ("path", n.eq)]),
                Reason::RepeatedKey,
            ),
            (
                "a passthrough under c",
                |n| map([("c", passthrough()), ("path", n.label)]),
                Reason::ExtraNode,
            ),
            (
                "a term under path",
                |n| map([("c", n.sealed), ("path", n.eq)]),
                Reason::NotLabel,
            ),
            (
                "a sequence under a key that no target writes",
                |n| {
                    map([
                        ("c", n.sealed),
                        ("path", n.label),
                        ("x", CipherText::Sequence(Vec::new())),
                    ])
                },
                Reason::ExtraNode,
            ),
            (
                "c without path",
                |n| map([("c", n.sealed)]),
                Reason::NoLabelNode,
            ),
            (
                "path without c",
                |n| map([("path", n.label)]),
                Reason::NoCiphertextNode,
            ),
            (
                "a term beside the ciphertext",
                |n| map([("c", n.sealed), ("path", n.label), ("eq", n.eq)]),
                Reason::ExtraNode,
            ),
        ];
        refusals(
            cases,
            <StackCipherText as DeclaredTarget<&str, Column>>::from_stored,
        )
        .await;
    }

    #[tokio::test]
    async fn refuses_each_as_a_term() {
        let cases: &[Case] = &[
            ("no output", |_| map([]), Reason::NoTermNode),
            (
                "a repeated eq",
                |n| map([("eq", n.eq), ("eq", n.ore)]),
                Reason::RepeatedKey,
            ),
            (
                "a term with a ciphertext beside it",
                |n| map([("eq", n.eq), ("c", n.sealed)]),
                Reason::ExtraNode,
            ),
            (
                "a term with a path beside it",
                |n| map([("eq", n.eq), ("path", n.label)]),
                Reason::ExtraNode,
            ),
            (
                "a sequence under eq",
                |_| map([("eq", CipherText::Sequence(Vec::new()))]),
                Reason::ExtraNode,
            ),
        ];
        refusals(
            cases,
            <EqualityTerm as DeclaredTarget<&str, Column>>::from_stored,
        )
        .await;
    }

    #[tokio::test]
    async fn refuses_each_as_a_ciphertext_with_a_term() {
        let cases: &[Case] = &[
            (
                "a term and a path without c",
                |n| map([("path", n.label), ("eq", n.eq)]),
                Reason::NoCiphertextNode,
            ),
            (
                "a term that the target does not store",
                |n| {
                    map([
                        ("c", n.sealed),
                        ("path", n.label),
                        ("eq", n.eq),
                        ("ore", n.ore),
                    ])
                },
                Reason::ExtraNode,
            ),
            (
                "no term",
                |n| map([("c", n.sealed), ("path", n.label)]),
                Reason::NoTermNode,
            ),
        ];
        refusals(
            cases,
            <Encrypted<EqualityTerm> as DeclaredTarget<&str, Column>>::from_stored,
        )
        .await;
    }

    #[tokio::test]
    async fn refuses_each_as_a_vec() {
        let cases: &[Case] = &[
            (
                "a map",
                |n| map([("c", n.sealed), ("path", n.label)]),
                Reason::NotAnArray,
            ),
            (
                "an element that is not stored",
                |n| CipherText::Sequence(vec![map([("c", n.sealed)])]),
                Reason::NoLabelNode,
            ),
        ];
        refusals(
            cases,
            <Vec<StackCipherText> as DeclaredTarget<Vec<&str>, Column>>::from_stored,
        )
        .await;
    }

    #[tokio::test]
    async fn refuses_each_as_a_json_document() {
        let cases: &[Case] = &[
            ("no output", |_| map([]), Reason::NoTermNode),
            (
                "a path without a document",
                |n| map([("path", n.label)]),
                Reason::NoTermNode,
            ),
            (
                "a ciphertext beside the document",
                |n| {
                    map([
                        ("json", CipherText::Term(Term::new(b"{}".to_vec()))),
                        ("path", n.label),
                        ("c", n.sealed),
                    ])
                },
                Reason::ExtraNode,
            ),
            (
                "text that is not a stored document",
                |n| {
                    map([
                        ("json", CipherText::Term(Term::new(b"{}".to_vec()))),
                        ("path", n.label),
                    ])
                },
                Reason::NotJsonDocument,
            ),
        ];
        refusals(
            cases,
            <JsonDocument as DeclaredTarget<JsonPlaintext, Column>>::from_stored,
        )
        .await;
    }

    /// How many keys that no target writes the stored maps of
    /// [`refuses_many_extra_terms_quickly`] have.
    const EXTRA_TERMS: usize = 200_000;

    /// A stored ciphertext and the label of its path. Then a term under
    /// each of [`EXTRA_TERMS`] keys that no target writes, and one under
    /// `last`.
    fn with_many_terms(n: Nodes, last: &str) -> StackCipherText {
        let term = || CipherText::Term(Term::new(vec![1]));
        let terms = (0..EXTRA_TERMS)
            .map(|at| format!("x{at}"))
            .chain(std::iter::once(last.to_owned()))
            .map(|key| (key, term()));
        CipherText::Map(
            [("c".to_owned(), n.sealed), ("path".to_owned(), n.label)]
                .into_iter()
                .chain(terms)
                .collect(),
        )
    }

    /// A stored map with many keys that no target writes is refused with
    /// `extra_node`. A repeated key after them is refused with
    /// `repeated_key`. Each key is found without a scan of the keys before
    /// it. So each refusal takes well under the time limit. A scan of the
    /// keys before each key makes about 20 billion comparisons here. That
    /// takes minutes.
    #[tokio::test]
    async fn refuses_many_extra_terms_quickly() {
        let (cipher, _) = recording_cipher().await;
        let limit = std::time::Duration::from_secs(10);
        for (last, expected) in [("y", Reason::ExtraNode), ("x0", Reason::RepeatedKey)] {
            let stored = with_many_terms(nodes(&cipher).await, last);
            let started = std::time::Instant::now();

            let refused =
                reason(<StackCipherText as DeclaredTarget<&str, Column>>::from_stored(stored));

            let took = started.elapsed();
            assert_eq!(refused, expected, "the map that ends in {last}");
            assert!(took < limit, "the map that ends in {last} took {took:?}");
        }
    }
}

mod a_json_document {
    use super::*;
    use serde_json::{json, Value};

    /// The document that most tests seal.
    fn profile() -> Value {
        json!({
            "name": "Ada",
            "age": 35,
            "tags": ["admin", "staff"],
            "address": {"city": "London"},
        })
    }

    /// The path that the JSON tests give.
    const USERS_PROFILE: (&str, &str) = ("users", "profile");

    /// The label of the paths `users`, `profile`, as the older code takes
    /// it.
    fn users_profile() -> NonEmpty<Label> {
        NonEmpty::from(Label::parse("users/profile").expect("a label"))
    }

    /// [`profile`], encrypted by the declaration of a JSON document under
    /// [`USERS_PROFILE`].
    async fn declared(cipher: &Cipher) -> JsonDocument {
        JsonDocument::encrypt_declared(
            JsonPlaintext::from(profile()),
            &cipher.default_keyset(),
            USERS_PROFILE,
        )
        .await
        .expect("the declaration should seal the document")
    }

    /// [`profile`], encrypted by the older target under `(users, profile)`.
    async fn older(cipher: &Cipher) -> JsonDocument {
        JsonPlaintext::from(profile())
            .encrypt_into_with_context(&cipher.default_keyset(), users_profile())
            .await
            .expect("the older target should seal the document")
    }

    #[tokio::test]
    async fn requests_one_key_under_the_descriptor_of_the_older_target() {
        let (cipher, sent) = recording_cipher().await;
        let mut before = 0;

        older(&cipher).await;
        let older = generated_since(&sent, &mut before);
        declared(&cipher).await;

        assert_eq!(older.len(), 1, "one key for the document");
        assert_eq!(
            generated_since(&sent, &mut before),
            older,
            "the declaration should request the key under the same descriptor"
        );
    }

    #[tokio::test]
    async fn requests_one_key_for_each_document_of_a_batch() {
        let (cipher, sent) = recording_cipher().await;
        let documents = vec![
            JsonPlaintext::from(profile()),
            JsonPlaintext::from(json!({"name": "Grace"})),
        ];

        let stored = Vec::<JsonDocument>::encrypt_declared(
            documents,
            &cipher.default_keyset(),
            USERS_PROFILE,
        )
        .await
        .expect("the batch should seal");

        assert_eq!(stored.len(), 2, "one document for each element");
        assert_eq!(generate_requests(&sent), 1, "one key request for the batch");
        assert_eq!(
            sent.lock().expect("the lock").generated().len(),
            2,
            "one key for each document"
        );
    }

    #[tokio::test]
    async fn opens_what_the_other_side_sealed() {
        let (cipher, _) = recording_cipher().await;

        let opened = JsonPlaintext::decrypt_from_with_context(
            declared(&cipher).await,
            &cipher,
            users_profile(),
        )
        .await
        .expect("the older target should open what the declaration sealed");
        assert_eq!(opened.value(), &profile());

        let opened: JsonPlaintext = older(&cipher)
            .await
            .decrypt_declared(&cipher, USERS_PROFILE)
            .await
            .expect("the declaration should open what the older target sealed");
        assert_eq!(opened.value(), &profile());
    }

    #[tokio::test]
    async fn is_the_stored_document_that_the_declaration_stores_and_converts_back() {
        let (cipher, _) = recording_cipher().await;
        let stored = <JsonDocument as DeclaredTarget<JsonPlaintext, Column>>::declaration()
            .encrypt(JsonPlaintext::from(profile()), &cipher.default_keyset())
            .with_path(USERS_PROFILE)
            .await
            .expect("the declaration should seal the document");
        let expected = shape_and_bytes(&stored);
        assert_eq!(keys(&stored), ["json", "path"], "the declaration's outputs");

        let document = <JsonDocument as DeclaredTarget<JsonPlaintext, Column>>::from_stored(stored)
            .expect("the stored value should be a document");
        let back = <JsonDocument as DeclaredSource<JsonPlaintext, Column>>::into_stored(
            document,
            USERS_PROFILE,
        )
        .expect("the document should convert back");

        assert_eq!(
            shape_and_bytes(&back),
            expected,
            "the document and the path should convert back to the stored bytes"
        );
    }

    #[tokio::test]
    async fn stores_nothing_for_none_and_requests_no_key() {
        let (cipher, sent) = recording_cipher().await;

        let stored = Option::<JsonDocument>::encrypt_declared(
            None::<JsonPlaintext>,
            &cipher.default_keyset(),
            USERS_PROFILE,
        )
        .await
        .expect("a None should encrypt");
        let opened: Option<JsonPlaintext> = None::<JsonDocument>
            .decrypt_declared(&cipher, USERS_PROFILE)
            .await
            .expect("a None should decrypt");

        assert!(stored.is_none(), "a None should store nothing");
        assert!(opened.is_none(), "a None should open to None");
        assert_eq!(generate_requests(&sent) + retrieve_requests(&sent), 0);
    }

    /// The stored document under a cipher with a fixed seed is the
    /// document of the older target.
    #[cfg(feature = "test-support")]
    mod given_a_fixed_seed {
        use super::*;
        use common::deterministic_cipher;
        use stack_encrypt::context::CallerContext;
        use stack_encrypt::index::json::JsonOptions;
        use stack_encrypt::target::{
            json_document as older_json_document, DeclaredJsonTarget, Owned,
        };

        const SEED: [u8; 32] = [0x4a; 32];

        /// The stored document as a value, with no entry's ciphertext: each
        /// ciphertext has a random nonce.
        fn without_ciphertexts(document: &JsonDocument) -> Value {
            let mut value = serde_json::to_value(document).expect("a stored document is written");
            if let Some(entries) = value.get_mut("sv").and_then(Value::as_array_mut) {
                for entry in entries {
                    if let Some(entry) = entry.as_object_mut() {
                        let _ = entry.remove("c");
                    }
                }
            }
            value
        }

        /// The options that order `$.age`.
        fn age_ordered() -> JsonOptions {
            JsonOptions::new()
                .ordering(["$.age"])
                .expect("`$.age` is a path that can be ordered")
        }

        #[tokio::test]
        async fn stores_the_document_of_the_older_target() {
            let cipher = deterministic_cipher(SEED).await;
            let older: JsonDocument = JsonPlaintext::from(profile())
                .encrypt_into_with_context(&cipher.default_keyset(), users_profile())
                .await
                .expect("the older target should seal the document");

            let cipher = deterministic_cipher(SEED).await;
            let declared = JsonDocument::encrypt_declared(
                JsonPlaintext::from(profile()),
                &cipher.default_keyset(),
                USERS_PROFILE,
            )
            .await
            .expect("the declaration should seal the document");

            assert_eq!(
                without_ciphertexts(&declared),
                without_ciphertexts(&older),
                "the header, the selectors, the tags, and the order of the entries should be the older ones"
            );
        }

        #[tokio::test]
        async fn seals_under_the_options_of_the_caller() {
            let cipher = deterministic_cipher(SEED).await;
            let older = cipher
                .default_keyset()
                .run(
                    older_json_document::<_, Owned>(age_ordered()),
                    profile(),
                    CallerContext::from(users_profile()),
                )
                .await
                .expect("the older code should seal the document");

            let cipher = deterministic_cipher(SEED).await;
            let declared = JsonDocument::encrypt_json_declared(
                JsonPlaintext::from(profile()),
                &cipher.default_keyset(),
                USERS_PROFILE,
                age_ordered(),
            )
            .await
            .expect("the declaration should seal the document");

            assert_eq!(
                without_ciphertexts(&declared),
                without_ciphertexts(&older),
                "the document under the options should be the older one"
            );
        }
    }
}
