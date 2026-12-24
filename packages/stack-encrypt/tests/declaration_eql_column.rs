//! A declaration whose path is a label of two segments, against the older
//! target.
//!
//! The EQL types name a column by a path of two segments: the table, then
//! the column. The path is a label, so the declaration stores it under
//! `path`. For the same keyset, value, and column, these tests show that
//! the declaration gives the older target:
//!
//! - the same key descriptor;
//! - the same AAD, as each side opens what the other sealed;
//! - the same bytes for every term.
//!
//! The older context is a [`Label`] of two segments, such as
//! `users/email`. A context of two texts is the same context. A sealed
//! value has a new nonce each time, so its bytes are not compared.
//!
//! The older target stores no label. So to open an older value with the
//! declaration, a test puts the label of the declaration beside the older
//! ciphertext, under `path`.
//!
//! A `None` is not compared. The declaration seals the null of the value,
//! with the label of its path. The older `Option` stores nothing.

mod common;

use std::cmp::Ordering;
use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::label;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, downcase, equality, matching, ope, ore, ore_block, sequence, short_words,
    Declaration as _, EncryptionDeclaration as _, MatchIndex,
};
use stack_encrypt::index::{
    DefaultMatch, EqualityTerm, MatchConfig, MatchOptions, MatchTerms, OpeTerm, OreBlockTerm,
    OreTerm, Tokenizer,
};
use stack_encrypt::{
    nonempty, segment, CipherText, DecryptFrom as _, EncryptInto as _, Encrypted, Label, NonEmpty,
    StackCipher, StackCipherText,
};

/// The value that most tests seal.
const EMAIL: &str = "ada@example.com";

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

/// The terms that the older target stores beside a ciphertext.
type ThreeTerms = (EqualityTerm, OreTerm<String>, MatchTerms);

/// The column `users`, `email`, as the older code takes it.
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

/// The key of each output of `stored`, in order.
fn keys(stored: &StackCipherText) -> Vec<String> {
    match stored {
        CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.clone()).collect(),
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// The output of `stored` under `key`, taken out of it.
fn into_output(stored: StackCipherText, key: &str) -> StackCipherText {
    match stored {
        CipherText::Map(outputs) => outputs
            .into_iter()
            .find(|(name, _)| name == key)
            .map(|(_, node)| node)
            .unwrap_or_else(|| panic!("expected an output `{key}`")),
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// The bytes of the term of `stored` under `key`.
fn term(stored: &StackCipherText, key: &str) -> Vec<u8> {
    let node = match stored {
        CipherText::Map(outputs) => outputs.iter().find(|(name, _)| name == key),
        other => panic!("expected a map of outputs, got: {other:?}"),
    };
    match node {
        Some((_, CipherText::Term(term))) => term.as_bytes().to_vec(),
        other => panic!("expected a term under `{key}`, got: {other:?}"),
    }
}

/// The older `ciphertext` under `c`, with the label of `declared` under
/// `path`: the outputs that the declaration reads.
fn with_the_label_of(declared: StackCipherText, ciphertext: StackCipherText) -> StackCipherText {
    CipherText::Map(vec![
        ("c".to_owned(), ciphertext),
        ("path".to_owned(), into_output(declared, "path")),
    ])
}

/// The match index with the options of the older default, `DefaultMatch`:
/// 3-grams and the `downcase` filter.
fn default_matching() -> MatchIndex {
    matching().with_filter(downcase())
}

mod a_ciphertext {
    use super::*;

    /// [`EMAIL`], sealed by a ciphertext under the column `users`, `email`.
    async fn declared(cipher: &Cipher) -> StackCipherText {
        ciphertext()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value")
    }

    /// [`EMAIL`], sealed by the older target under `users/email`.
    async fn older(cipher: &Cipher) -> StackCipherText {
        EMAIL
            .to_owned()
            .encrypt_into_with_context::<StackCipherText, _>(
                &cipher.default_keyset(),
                users_email(),
            )
            .await
            .expect("the older target should seal the value")
    }

    #[tokio::test]
    async fn stores_the_ciphertext_then_the_label_of_the_path() {
        let (cipher, _) = recording_cipher().await;

        let stored = declared(&cipher).await;

        assert_eq!(keys(&stored), ["c", "path"], "the declaration's outputs");
    }

    #[tokio::test]
    async fn requests_the_key_under_the_descriptor_of_the_older_target() {
        let (cipher, sent) = recording_cipher().await;
        let mut before = 0;

        older(&cipher).await;
        let older = generated_since(&sent, &mut before);
        declared(&cipher).await;
        let declared = generated_since(&sent, &mut before);

        assert_eq!(older, ["users/email"], "the older target's descriptor");
        assert_eq!(
            declared, older,
            "the declaration should request the key under the same descriptor"
        );
    }

    /// The older context of two texts is the context of the label of two
    /// segments.
    #[tokio::test]
    async fn requests_the_key_under_the_descriptor_of_an_older_context_of_two_texts() {
        let (cipher, sent) = recording_cipher().await;
        let mut before = 0;

        EMAIL
            .to_owned()
            .encrypt_into_with_context::<StackCipherText, _>(
                &cipher.default_keyset(),
                nonempty!("users").with("email"),
            )
            .await
            .expect("the older target should seal the value");
        let older = generated_since(&sent, &mut before);
        declared(&cipher).await;

        assert_eq!(older, ["users/email"], "the older target's descriptor");
        assert_eq!(generated_since(&sent, &mut before), older);
    }

    #[tokio::test]
    async fn opens_with_the_older_target_what_the_declaration_sealed() {
        let (cipher, _) = recording_cipher().await;
        let declared = declared(&cipher).await;

        let opened =
            String::decrypt_from_with_context(into_output(declared, "c"), &cipher, users_email())
                .await
                .expect("the older target should open the value under the same AAD");

        assert_eq!(opened, EMAIL, "the value should be the sealed value");
    }

    #[tokio::test]
    async fn opens_with_the_declaration_what_the_older_target_sealed() {
        let (cipher, _) = recording_cipher().await;
        let stored = with_the_label_of(declared(&cipher).await, older(&cipher).await);

        let opened: String = ciphertext()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .decrypt(stored, &cipher)
            .await
            .expect("the declaration should open the value under the same AAD");

        assert_eq!(opened, EMAIL, "the value should be the sealed value");
    }

    /// Bytes are one value, as for the older target: a `Vec<u8>` is sealed
    /// into one ciphertext, not a sequence.
    #[tokio::test]
    async fn seals_bytes_into_one_ciphertext_that_the_older_target_opens() {
        let (cipher, _) = recording_cipher().await;
        let bytes = vec![0x00, 0x01, 0xfe, 0xff];

        let stored = ciphertext()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(bytes.clone(), &cipher.default_keyset())
            .await
            .expect("the declaration should seal the bytes");
        let sealed = into_output(stored, "c");

        assert!(
            matches!(sealed, CipherText::Single(_)),
            "the bytes should be one sealed value, got: {sealed:?}"
        );
        let opened = Vec::<u8>::decrypt_from_with_context(sealed, &cipher, users_email())
            .await
            .expect("the older target should open the bytes");
        assert_eq!(opened, bytes);
    }
}

mod a_ciphertext_with_terms {
    use super::*;

    /// [`EMAIL`], sealed by a ciphertext with the equality, ORE, and match
    /// indexes, under the column `users`, `email`.
    async fn declared(cipher: &Cipher) -> StackCipherText {
        ciphertext()
            .index(equality())
            .index(ore::<String>())
            .index(default_matching())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the declaration should seal the value")
    }

    /// [`EMAIL`], sealed by the older target with three terms.
    async fn older(cipher: &Cipher) -> Encrypted<ThreeTerms> {
        EMAIL
            .to_owned()
            .encrypt_into_with_context(&cipher.default_keyset(), users_email())
            .await
            .expect("the older target should seal the value")
    }

    #[tokio::test]
    async fn stores_the_ciphertext_the_label_and_each_term() {
        let (cipher, _) = recording_cipher().await;

        let stored = declared(&cipher).await;

        assert_eq!(keys(&stored), ["c", "path", "eq", "ore", "match"]);
    }

    #[tokio::test]
    async fn derives_each_term_of_the_older_target() {
        let (cipher, _) = recording_cipher().await;

        let older = older(&cipher).await;
        let declared = declared(&cipher).await;

        assert_eq!(term(&declared, "eq"), older.terms.0.to_bytes(), "eq");
        assert_eq!(term(&declared, "ore"), older.terms.1.to_bytes(), "ore");
        assert_eq!(term(&declared, "match"), older.terms.2.to_bytes(), "match");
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

        let opened = String::decrypt_from_with_context(
            into_output(declared(&cipher).await, "c"),
            &cipher,
            users_email(),
        )
        .await
        .expect("the older target should open what the declaration sealed");
        assert_eq!(opened, EMAIL);

        let stored = with_the_label_of(declared(&cipher).await, older(&cipher).await.ciphertext);
        let opened: String = ciphertext()
            .index(equality())
            .index(ore::<String>())
            .index(default_matching())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .decrypt(stored, &cipher)
            .await
            .expect("the declaration should open what the older target sealed");
        assert_eq!(opened, EMAIL);
    }
}

mod an_order_term {
    use super::*;

    #[tokio::test]
    async fn derives_the_ore_term_of_text_of_the_older_target() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let older: OreTerm<String> = EMAIL
            .to_owned()
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should derive the term");
        let declared = ciphertext()
            .index(ore::<String>())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the declaration should derive the term");

        assert_eq!(term(&declared, "ore"), older.to_bytes());
    }

    #[tokio::test]
    async fn derives_the_ore_term_of_an_integer_of_the_older_target() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let older: OreTerm<u32> = 42u32
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should derive the term");
        let declared = ciphertext()
            .index(ore::<u32>())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(42u32, &keyset)
            .await
            .expect("the declaration should derive the term");

        assert_eq!(term(&declared, "ore"), older.to_bytes());
    }

    #[tokio::test]
    async fn derives_the_ope_term_of_the_older_target() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let older: OpeTerm<String> = EMAIL
            .to_owned()
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should derive the term");
        let declared = ciphertext()
            .index(ope::<String>())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the declaration should derive the term");

        assert_eq!(term(&declared, "ope"), older.to_bytes());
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

        let declared = ciphertext()
            .index(ore_block::<String>())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the declaration should derive the term");
        let declared = OreBlockTerm::<String>::from_bytes(term(&declared, "ore_block"))
            .expect("a block ORE term");

        assert_eq!(declared.compare(&lower), Some(Ordering::Greater));
        assert_eq!(declared.compare(&same), Some(Ordering::Equal));
        assert_eq!(declared.compare(&higher), Some(Ordering::Less));
    }
}

mod match_terms {
    use super::*;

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

    /// The match terms of `text` under the column `users`, `email`: the
    /// older target's, then those of a declaration with `index`.
    async fn both<O: MatchConfig>(index: MatchIndex, text: &'static str) -> (Vec<u8>, Vec<u8>) {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let older: MatchTerms<O> = text
            .to_owned()
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older target should derive the terms");
        let declared = ciphertext()
            .index(index)
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(text, &keyset)
            .await
            .expect("the declaration should derive the terms");
        (older.to_bytes(), term(&declared, "match"))
    }

    #[tokio::test]
    async fn derives_the_terms_of_the_older_target_under_the_default_options() {
        let (older, declared) = both::<DefaultMatch>(default_matching(), "Ng, Ada LOVELACE").await;

        assert_eq!(declared, older, "the match terms should be equal");
    }

    /// The text has a short word and upper case, so each token filter
    /// changes the terms.
    #[tokio::test]
    async fn derives_the_terms_of_the_older_target_under_the_options_of_eql() {
        let eql = matching()
            .with_tokenizer(Tokenizer::Ngram { length: 3 })
            .with_filter(downcase())
            .with_filter(short_words())
            .with_bloom_filter(6, 2048);

        let (older, declared) = both::<EqlOptions>(eql, "Ng, Ada LOVELACE").await;
        let (default, _) = both::<DefaultMatch>(default_matching(), "Ng, Ada LOVELACE").await;

        assert_eq!(
            declared, older,
            "the match terms should be equal under the options of EQL"
        );
        assert_ne!(declared, default, "the options should change the terms");
    }
}

mod a_batch {
    use super::*;

    /// Three values to seal in one batch.
    fn emails() -> Vec<String> {
        ["ada@example.com", "grace@example.com", "alan@example.com"]
            .map(String::from)
            .to_vec()
    }

    /// [`emails`], sealed by a sequence of ciphertexts with three indexes,
    /// under the column `users`, `email`.
    async fn declared(cipher: &Cipher) -> Vec<StackCipherText> {
        let stored = sequence()
            .each(
                ciphertext()
                    .index(equality())
                    .index(ore::<String>())
                    .index(default_matching())
                    .path(label(segment!("users")))
                    .path(label(segment!("email"))),
            )
            .encrypt(emails(), &cipher.default_keyset())
            .await
            .expect("the declaration should seal the batch");
        match stored {
            CipherText::Sequence(elements) => elements,
            other => panic!("expected a sequence, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn requests_the_keys_in_one_call_under_the_descriptor_of_the_older_target() {
        let (cipher, sent) = recording_cipher().await;

        let stored = declared(&cipher).await;

        assert_eq!(stored.len(), 3, "one element for each value");
        assert_eq!(generate_requests(&sent), 1, "one key request for the batch");
        assert_eq!(
            sent.lock().expect("the lock").generated(),
            ["users/email", "users/email", "users/email"],
            "one key for each element, under the descriptor of the older target"
        );
    }

    #[tokio::test]
    async fn derives_the_terms_of_each_element_of_the_older_target() {
        let (cipher, _) = recording_cipher().await;

        let older: Vec<Encrypted<ThreeTerms>> = emails()
            .encrypt_into_with_context(&cipher.default_keyset(), users_email())
            .await
            .expect("the older target should seal the batch");
        let declared = declared(&cipher).await;

        assert_eq!(declared.len(), older.len(), "one element for each value");
        for (older, declared) in older.iter().zip(&declared) {
            assert_eq!(term(declared, "eq"), older.terms.0.to_bytes(), "eq");
            assert_eq!(term(declared, "ore"), older.terms.1.to_bytes(), "ore");
            assert_eq!(term(declared, "match"), older.terms.2.to_bytes(), "match");
        }
    }
}

mod a_json_document {
    use super::*;
    use serde_json::{json, Value};
    use stack_encrypt::encrypt::json_tree;
    use stack_encrypt::index::json::{JsonDocument, JsonPlaintext};
    use stack_encrypt::Term;

    /// The document that each test seals.
    fn profile() -> Value {
        json!({
            "name": "Ada",
            "age": 35,
            "tags": ["admin", "staff"],
            "address": {"city": "London"},
        })
    }

    /// The column `users`, `profile`, as the older code takes it.
    fn users_profile() -> NonEmpty<Label> {
        NonEmpty::from(Label::parse("users/profile").expect("a label"))
    }

    /// [`profile`], sealed by a JSON tree under the default options and
    /// the column `users`, `profile`.
    async fn declared<K>(cipher: &StackCipher<K>) -> StackCipherText
    where
        K: 'static + stack_kms::DataKeySource + stack_kms::IndexKeySource + Send + Sync,
    {
        json_tree()
            .path(label(segment!("users")))
            .path(label(segment!("profile")))
            .encrypt(JsonPlaintext::from(profile()), &cipher.default_keyset())
            .await
            .expect("the declaration should seal the document")
    }

    /// [`profile`], sealed by the older target under `users/profile`.
    async fn older<K>(cipher: &StackCipher<K>) -> JsonDocument
    where
        K: 'static + stack_kms::DataKeySource + stack_kms::IndexKeySource + Send + Sync,
    {
        JsonPlaintext::from(profile())
            .encrypt_into_with_context(&cipher.default_keyset(), users_profile())
            .await
            .expect("the older target should seal the document")
    }

    /// The stored document under `json`.
    fn stored_document(stored: &StackCipherText) -> JsonDocument {
        serde_json::from_slice(&term(stored, "json")).expect("the term should be a stored document")
    }

    #[tokio::test]
    async fn stores_the_document_then_the_label_of_the_path() {
        let (cipher, _) = recording_cipher().await;

        let stored = declared(&cipher).await;

        assert_eq!(keys(&stored), ["json", "path"], "the declaration's outputs");
    }

    #[tokio::test]
    async fn requests_one_key_under_the_descriptor_of_the_older_target() {
        let (cipher, sent) = recording_cipher().await;
        let mut before = 0;

        older(&cipher).await;
        let older = generated_since(&sent, &mut before);
        declared(&cipher).await;

        assert_eq!(older, ["users/profile"], "one key for the document");
        assert_eq!(
            generated_since(&sent, &mut before),
            older,
            "the declaration should request the key under the same descriptor"
        );
    }

    #[tokio::test]
    async fn opens_what_the_other_side_sealed() {
        let (cipher, _) = recording_cipher().await;
        let declared = declared(&cipher).await;

        let opened = JsonPlaintext::decrypt_from_with_context(
            stored_document(&declared),
            &cipher,
            users_profile(),
        )
        .await
        .expect("the older target should open what the declaration sealed");
        assert_eq!(opened.value(), &profile());

        let older =
            serde_json::to_vec(&older(&cipher).await).expect("a stored document is written");
        let stored = CipherText::Map(vec![
            ("json".to_owned(), CipherText::Term(Term::new(older))),
            ("path".to_owned(), into_output(declared, "path")),
        ]);
        let opened: JsonPlaintext = json_tree()
            .path(label(segment!("users")))
            .path(label(segment!("profile")))
            .decrypt(stored, &cipher)
            .await
            .expect("the declaration should open what the older target sealed");
        assert_eq!(opened.value(), &profile());
    }

    /// The stored document under a cipher with a fixed seed is the
    /// document of the older target.
    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn stores_the_document_of_the_older_target_under_a_fixed_seed() {
        use common::deterministic_cipher;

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

        let older = older(&deterministic_cipher(SEED).await).await;
        let declared = stored_document(&declared(&deterministic_cipher(SEED).await).await);

        assert_eq!(
            without_ciphertexts(&declared),
            without_ciphertexts(&older),
            "the header, the selectors, the tags, and the order of the entries should be the older ones"
        );
    }
}
