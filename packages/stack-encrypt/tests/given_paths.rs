//! A path that the caller gives at each call.
//!
//! A declaration takes a path segment from the caller with
//! `label(given::<PathSegment>())`. The caller gives the text of each
//! segment with `with_path`, in the order of the declaration. The path is a
//! label, so the encrypted value has it under `path`, and decryption reads
//! it back. `expect_path` says what the path must be:
//!
//! | Declaration | Call | Context | Stored |
//! |---|---|---|---|
//! | `.path(label(given())).path(label(given()))` | `.with_path(("users", "email"))` | `(users, email)` | `c`, then `path` |
//! | The same, to decrypt | Nothing, or `.expect_path(("users", "email"))` | The label of the path | |
//!
//! For the same segments, a path from the caller stores what the same path
//! in the declaration stores, as a label. The AAD, the key descriptor, the
//! label, and every term are those of the older code under that context.
//!
//! A segment from the caller follows the rule of `segment!`. A segment
//! that breaks it is refused with `Error::PathSegment`, before any key is
//! requested.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{given, label, PathSegment, SegmentError, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, json_tree, matching, ore, sequence, Declaration as _,
    EncryptionDeclaration as _,
};
use stack_encrypt::index::json::JsonPlaintext;
use stack_encrypt::index::{DefaultMatch, EqualityTerm, MatchTerms, OreTerm};
use stack_encrypt::{
    op, segment, CipherText, EncryptInto as _, Error, Label, NonEmpty, StackCipher, StackCipherText,
};

/// The value that most tests seal.
const EMAIL: &str = "ada@example.com";

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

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
        .unwrap_or_else(|| panic!("expected a term under `{key}`, got: {encrypted:?}"))
}

/// The ciphertext of `encrypted`: its node under `c`.
fn sealed(encrypted: StackCipherText) -> StackCipherText {
    let CipherText::Map(outputs) = encrypted else {
        panic!("expected a map of outputs, got: {encrypted:?}");
    };
    outputs
        .into_iter()
        .find_map(|(key, node)| (key == "c").then_some(node))
        .expect("expected a ciphertext under `c`")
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

/// The number of requests for the keys of an encryption.
fn generate_calls(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").generated().len()
}

/// The number of requests for the keys of a decryption.
fn retrieve_calls(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").retrieved().len()
}

/// The label of the paths `users`, `email`, as the older code takes it.
fn users_email() -> NonEmpty<Label> {
    NonEmpty::from(Label::parse("users/email").expect("a label"))
}

/// A column whose table and name the caller gives at each call.
macro_rules! column {
    () => {
        ciphertext()
            .path(label(given::<PathSegment>()))
            .path(label(given::<PathSegment>()))
    };
}

/// The same column, with its two segments in the declaration.
macro_rules! users_email {
    () => {
        ciphertext()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
    };
}

/// [`EMAIL`], encrypted as the column `(users, email)`.
async fn stored(cipher: &Cipher) -> StackCipherText {
    column!()
        .encrypt(EMAIL, &cipher.default_keyset())
        .with_path(("users", "email"))
        .await
        .expect("the call should seal the value")
}

mod given_a_path_from_the_caller {
    use super::*;

    #[tokio::test]
    async fn requests_the_key_under_the_segments_in_the_order_of_the_call() {
        let (cipher, sent) = recording_cipher().await;

        stored(&cipher).await;

        assert_eq!(
            sent.lock().expect("the lock").generated(),
            ["users/email"],
            "the key should be requested under `users/email`"
        );
    }

    #[tokio::test]
    async fn stores_the_path_as_a_label_after_c() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = stored(&cipher).await;

        assert_eq!(
            keys(&encrypted),
            ["c", "path"],
            "the path should be a label beside the ciphertext"
        );
    }

    #[tokio::test]
    async fn decrypts_with_no_path_from_the_caller() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = stored(&cipher).await;

        let opened: String = column!()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the label of the path should open the value");

        assert_eq!(opened, EMAIL, "the value should be the sealed value");
    }

    #[tokio::test]
    async fn retrieves_the_key_under_the_path_that_the_label_has() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = stored(&cipher).await;

        let _: String = column!()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the value should open");

        assert_eq!(
            sent.lock().expect("the lock").retrieved(),
            ["users/email"],
            "the key should be retrieved under the path of the label"
        );
    }

    #[tokio::test]
    async fn takes_the_text_that_the_program_reads_when_it_runs() {
        let (cipher, _) = recording_cipher().await;
        let (table, name) = (String::from("users"), String::from("email"));

        let encrypted = column!()
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path((&table, &name))
            .await
            .expect("the call should seal the value");

        let opened: String = users_email!()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the path in the declaration should open it");
        assert_eq!(opened, EMAIL, "the value should be the sealed value");
    }

    #[tokio::test]
    async fn keeps_the_segments_apart_when_the_caller_gives_them_in_the_other_order() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = column!()
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path(("email", "users"))
            .await
            .expect("the call should seal the value");

        let opened: Result<String, _> = users_email!().decrypt(encrypted, &cipher).await;
        assert!(
            matches!(opened, Err(Error::ContextMismatch { .. })),
            "the path `(email, users)` should not be `(users, email)`, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn takes_one_segment() {
        let (cipher, sent) = recording_cipher().await;

        let encrypted = ciphertext()
            .path(label(given::<PathSegment>()))
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path("users")
            .await
            .expect("the call should seal the value");

        assert_eq!(
            sent.lock().expect("the lock").generated(),
            ["users"],
            "one segment should be the whole context"
        );
        let opened: String = ciphertext()
            .path(label(segment!("users")))
            .decrypt(encrypted, &cipher)
            .await
            .expect("the path in the declaration should open it");
        assert_eq!(opened, EMAIL, "the value should be the sealed value");
    }

    #[tokio::test]
    async fn takes_four_segments() {
        let (cipher, sent) = recording_cipher().await;

        column!()
            .path(label(given::<PathSegment>()))
            .path(label(given::<PathSegment>()))
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path(("a", "b", "c", "d"))
            .await
            .expect("the call should seal the value");

        assert_eq!(
            sent.lock().expect("the lock").generated(),
            ["((a/b)/c)/d"],
            "the four segments should be nested in the order of the call"
        );
    }
}

mod given_a_path_that_the_caller_expects {
    use super::*;

    #[tokio::test]
    async fn opens_a_value_of_that_path() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = stored(&cipher).await;

        let opened: String = column!()
            .decrypt(encrypted, &cipher)
            .expect_path(("users", "email"))
            .await
            .expect("the stored path should be the expected one");

        assert_eq!(opened, EMAIL, "the value should be the sealed value");
    }

    #[tokio::test]
    async fn refuses_a_value_of_another_path_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let phone = column!()
            .encrypt("+61 400 000 000", &cipher.default_keyset())
            .with_path(("users", "phone"))
            .await
            .expect("the call should seal the value");

        let moved: Result<String, _> = column!()
            .decrypt(phone, &cipher)
            .expect_path(("users", "email"))
            .await;

        assert!(
            matches!(moved, Err(Error::ContextMismatch { .. })),
            "a value of `users.phone` should be refused as `users.email`, got: {moved:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_an_expected_segment_that_breaks_the_rule_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = stored(&cipher).await;

        let refused: Result<String, _> = column!()
            .decrypt(encrypted, &cipher)
            .expect_path(("users", "email "))
            .await;

        assert!(
            matches!(
                refused,
                Err(Error::PathSegment {
                    index: 1,
                    why: SegmentError::LeadingOrTrailingWhitespace
                })
            ),
            "the second segment should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_stored_path_with_more_segments_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let three = column!()
            .path(label(given::<PathSegment>()))
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path(("users", "email", "old"))
            .await
            .expect("the call should seal the value");

        let refused: Result<String, _> = column!().decrypt(three, &cipher).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a stored path of three segments should not be a path of two, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_stored_value_with_no_path_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let unlabelled = ciphertext()
            .path(segment!("users"))
            .path(segment!("email"))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the call should seal the value");

        let refused: Result<String, _> = column!().decrypt(unlabelled, &cipher).await;

        assert!(
            matches!(&refused, Err(Error::Input(refusal)) if refusal.reason().map(|r| r.as_str()) == Some("no_label_node")),
            "a value with no label of the path should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

/// A segment from the caller follows the rule of `segment!`. The text that
/// `segment!` refuses, and the text that it takes, are in
/// `tests/fixtures/path_segments.json`.
mod given_a_segment_that_breaks_the_rule {
    use super::*;

    /// The text that the rule refuses, and the text that it takes.
    fn fixture() -> (Vec<String>, Vec<String>) {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/path_segments.json"
        );
        let text = std::fs::read_to_string(path).expect("the fixture should be readable");
        let fixture: serde_json::Value = serde_json::from_str(&text).expect("the fixture is JSON");
        let list = |key: &str| -> Vec<String> {
            serde_json::from_value(fixture[key].clone()).expect("a list of text")
        };
        (list("not_segments"), list("segments"))
    }

    #[tokio::test]
    async fn refuses_each_text_that_segment_refuses_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let (not_segments, _) = fixture();

        for text in not_segments {
            let refused = column!()
                .encrypt(EMAIL, &cipher.default_keyset())
                .with_path(("users", text.as_str()))
                .await;

            assert!(
                matches!(refused, Err(Error::PathSegment { index: 1, .. })),
                "{text:?} should be refused as the second segment, got: {refused:?}"
            );
        }
        assert_eq!(generate_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn takes_each_text_that_segment_takes() {
        let (cipher, _) = recording_cipher().await;
        let (_, segments) = fixture();

        for text in segments {
            let encrypted = column!()
                .encrypt(EMAIL, &cipher.default_keyset())
                .with_path(("users", text.as_str()))
                .await
                .unwrap_or_else(|error| panic!("{text:?} should be a segment, got: {error:?}"));

            let opened: String = column!()
                .decrypt(encrypted, &cipher)
                .expect_path(("users", text.as_str()))
                .await
                .unwrap_or_else(|error| panic!("{text:?} should open, got: {error:?}"));
            assert_eq!(opened, EMAIL, "the value should be the sealed value");
        }
    }

    #[tokio::test]
    async fn names_the_rule_that_the_segment_breaks() {
        let (cipher, _) = recording_cipher().await;
        let cases = [
            ("", SegmentError::Empty),
            ("users\0", SegmentError::ControlCharacter),
            (" users", SegmentError::LeadingOrTrailingWhitespace),
        ];

        for (text, rule) in cases {
            let refused = column!()
                .encrypt(EMAIL, &cipher.default_keyset())
                .with_path((text, "email"))
                .await;

            assert!(
                matches!(refused, Err(Error::PathSegment { index: 0, why }) if why == rule),
                "{text:?} should break the rule {rule:?}, got: {refused:?}"
            );
        }
    }

    #[tokio::test]
    async fn names_the_first_segment_that_breaks_the_rule() {
        let (cipher, _) = recording_cipher().await;

        let refused = column!()
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path(("", ""))
            .await;

        assert!(
            matches!(refused, Err(Error::PathSegment { index: 0, .. })),
            "the first of two refused segments should be named, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_query_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;

        let refused = ciphertext()
            .index(equality())
            .path(label(given::<PathSegment>()))
            .path(label(given::<PathSegment>()))
            .query::<op::Eq>()
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_path(("users", "email\n"))
            .await;

        assert!(
            matches!(
                refused,
                Err(Error::PathSegment {
                    index: 1,
                    why: SegmentError::ControlCharacter
                })
            ),
            "the query should refuse the segment, got: {refused:?}"
        );
        assert_eq!(generate_calls(&sent), 0, "no key should be requested");
    }
}

/// For two segments, a path from the caller stores the bytes of the same
/// path in the declaration, as a label. Its AAD and every term are those
/// of the older code under the same context.
mod given_the_same_two_segments_in_the_declaration {
    use super::*;

    /// A column with every index that a text value takes. The caller
    /// gives its table and its name.
    macro_rules! indexed_column {
        () => {
            ciphertext()
                .index(equality())
                .index(ore::<String>())
                .index(matching())
                .path(label(given::<PathSegment>()))
                .path(label(given::<PathSegment>()))
        };
    }

    /// The same column, with its two segments in the declaration.
    macro_rules! indexed_users_email {
        () => {
            ciphertext()
                .index(equality())
                .index(ore::<String>())
                .index(matching())
                .path(label(segment!("users")))
                .path(label(segment!("email")))
        };
    }

    /// [`EMAIL`] stored by the column with the path from the caller, and by
    /// the column with the path in the declaration.
    async fn both(cipher: &Cipher) -> (StackCipherText, StackCipherText) {
        let keyset = cipher.default_keyset();
        let given = indexed_column!()
            .encrypt(EMAIL, &keyset)
            .with_path(("users", "email"))
            .await
            .expect("the call should seal the value");
        let declared = indexed_users_email!()
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the call should seal the value");
        (given, declared)
    }

    #[tokio::test]
    async fn stores_the_same_outputs_in_the_same_order() {
        let (cipher, _) = recording_cipher().await;

        let (given, declared) = both(&cipher).await;

        assert_eq!(
            keys(&given),
            keys(&declared),
            "the outputs should be the same"
        );
        assert_eq!(
            keys(&given),
            ["c", "path", "eq", "ore", "match"],
            "the label should follow `c`, and the terms should follow the label"
        );
    }

    #[tokio::test]
    async fn stores_the_bytes_of_the_same_label() {
        let (cipher, _) = recording_cipher().await;

        let (given, declared) = both(&cipher).await;

        assert_eq!(
            label_nodes(&given),
            label_nodes(&declared),
            "the label of the path should have the same bytes"
        );
    }

    #[tokio::test]
    async fn requests_the_key_under_the_same_descriptor() {
        let (cipher, sent) = recording_cipher().await;

        both(&cipher).await;

        assert_eq!(
            sent.lock().expect("the lock").generated(),
            ["users/email", "users/email"],
            "both keys should be requested under `users/email`"
        );
    }

    #[tokio::test]
    async fn seals_under_the_aad_of_the_older_code() {
        let (cipher, _) = recording_cipher().await;
        let (given, _) = both(&cipher).await;

        // The AEAD opens the ciphertext only under the AAD that it was
        // sealed under.
        let opened: String = cipher
            .decrypt(sealed(given), users_email())
            .await
            .expect("the context of the older code should open the ciphertext");

        assert_eq!(opened, EMAIL, "the value should be the sealed value");
    }

    #[tokio::test]
    async fn opens_what_the_other_declaration_sealed() {
        let (cipher, _) = recording_cipher().await;
        let (given, declared) = both(&cipher).await;

        let from_declared: String = indexed_column!()
            .decrypt(declared, &cipher)
            .expect_path(("users", "email"))
            .await
            .expect("the path from the caller should open the other value");
        let from_given: String = indexed_users_email!()
            .decrypt(given, &cipher)
            .await
            .expect("the path in the declaration should open the other value");

        assert_eq!(
            (from_declared.as_str(), from_given.as_str()),
            (EMAIL, EMAIL),
            "each declaration should open the value of the other"
        );
    }

    #[tokio::test]
    async fn derives_the_terms_of_the_older_code() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let (given, declared) = both(&cipher).await;

        let older_eq: EqualityTerm = EMAIL
            .to_owned()
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older code should derive the equality term");
        let older_ore: OreTerm<String> = EMAIL
            .to_owned()
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older code should derive the ORE term");
        let older_match: MatchTerms<DefaultMatch> = EMAIL
            .to_owned()
            .encrypt_into_with_context(&keyset, users_email())
            .await
            .expect("the older code should derive the match terms");

        for (key, older) in [
            ("eq", older_eq.as_bytes().to_vec()),
            ("ore", older_ore.to_bytes()),
            ("match", older_match.to_bytes()),
        ] {
            assert_eq!(
                term(&given, key),
                older,
                "the `{key}` term should be the older one"
            );
            assert_eq!(
                term(&given, key),
                term(&declared, key),
                "the `{key}` term should be the term of the declared path"
            );
        }
    }

    #[tokio::test]
    async fn sends_the_query_of_the_declared_path() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let given = indexed_column!()
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_path(("users", "email"))
            .await
            .expect("the query should be derived");
        let declared = indexed_users_email!()
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&given),
            ["path", "eq"],
            "the label should precede the term"
        );
        assert_eq!(
            label_nodes(&given),
            label_nodes(&declared),
            "the query should send the label of the declared path"
        );
        assert_eq!(
            term(&given, "eq"),
            term(&declared, "eq"),
            "the query should send the term of the declared path"
        );
    }
}

/// A path from the caller works with the other parts of a declaration.
mod given_other_components {
    use super::*;

    #[tokio::test]
    async fn takes_a_partition_and_a_bind_from_the_caller_too() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = || {
            column!()
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u64>>())
        };

        let encrypted = declaration()
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_bind(UniqueId(7))
            .with_path(("users", "email"))
            .with_partition(TenantId(42))
            .await
            .expect("the call should seal the value");

        let opened: String = declaration()
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(42))
            .with_bind(UniqueId(7))
            .expect_path(("users", "email"))
            .await
            .expect("the same values should open the value");
        assert_eq!(opened, EMAIL, "the value should be the sealed value");
        assert_eq!(
            sent.lock().expect("the lock").generated().len(),
            1,
            "one key should be requested"
        );
    }

    #[tokio::test]
    async fn stores_the_label_of_the_path_before_the_label_of_the_partition() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = column!()
            .partition(label(given::<TenantId<u64>>()))
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_partition(TenantId(42))
            .with_path(("users", "email"))
            .await
            .expect("the call should seal the value");

        assert_eq!(
            keys(&encrypted),
            ["c", "path", "tenant_id"],
            "the labels should be in the order of a context"
        );
    }

    #[tokio::test]
    async fn gives_the_path_of_each_element_of_a_sequence() {
        let (cipher, sent) = recording_cipher().await;
        let tags = || sequence().each(column!());

        let encrypted = tags()
            .encrypt(vec!["admin", "staff"], &cipher.default_keyset())
            .with_path(("users", "tags"))
            .await
            .expect("the call should seal each element");

        let opened: Vec<String> = tags()
            .decrypt(encrypted, &cipher)
            .expect_path(("users", "tags"))
            .await
            .expect("each element should open");
        assert_eq!(opened, ["admin", "staff"], "each element should open");
        assert_eq!(
            sent.lock().expect("the lock").generated(),
            ["users/tags", "users/tags"],
            "each element should be sealed under the path"
        );
    }

    #[tokio::test]
    async fn gives_the_path_of_a_json_tree() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let profile = serde_json::json!({"name": "Ada", "tags": ["admin"]});
        let given = || {
            json_tree()
                .path(label(given::<PathSegment>()))
                .path(label(given::<PathSegment>()))
        };
        let declared = || {
            json_tree()
                .path(label(segment!("customers")))
                .path(label(segment!("profile")))
        };

        let seal = || async {
            given()
                .encrypt(JsonPlaintext::from(profile.clone()), &keyset)
                .with_path(("customers", "profile"))
                .await
                .expect("the call should seal the document")
        };
        let encrypted = seal().await;
        let query = given()
            .query::<op::Contains>()
            .encrypt(serde_json::json!({"tags": ["admin"]}), &keyset)
            .with_path(("customers", "profile"))
            .await
            .expect("the query should be derived");
        let declared_query = declared()
            .query::<op::Contains>()
            .encrypt(serde_json::json!({"tags": ["admin"]}), &keyset)
            .await
            .expect("the query should be derived");

        let opened: JsonPlaintext = given()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the stored path should open the document");
        assert_eq!(
            opened.value(),
            &profile,
            "the document should be the sealed one"
        );
        let by_the_declared_path: JsonPlaintext = declared()
            .decrypt(seal().await, &cipher)
            .await
            .expect("the declared path should open the document");
        assert_eq!(
            by_the_declared_path.value(),
            &profile,
            "the declared path should open the same document"
        );
        assert_eq!(
            label_nodes(&query),
            label_nodes(&declared_query),
            "the query should send the label of the declared path"
        );
    }

    #[tokio::test]
    async fn refuses_a_json_tree_of_another_path_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let given = || {
            json_tree()
                .path(label(given::<PathSegment>()))
                .path(label(given::<PathSegment>()))
        };
        let encrypted = given()
            .encrypt(
                JsonPlaintext::from(serde_json::json!({"name": "Ada"})),
                &cipher.default_keyset(),
            )
            .with_path(("customers", "profile"))
            .await
            .expect("the call should seal the document");

        let moved: Result<JsonPlaintext, _> = given()
            .decrypt(encrypted, &cipher)
            .expect_path(("customers", "notes"))
            .await;

        assert!(
            matches!(moved, Err(Error::ContextMismatch { .. })),
            "a document of `customers.profile` should be refused as `customers.notes`, got: {moved:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

/// A path from the caller is checked when no element of a sequence is
/// there to check it.
mod given_an_empty_sequence {
    use super::*;

    #[tokio::test]
    async fn refuses_a_segment_that_breaks_the_rule_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;

        let refused = sequence()
            .each(column!())
            .encrypt(Vec::<&str>::new(), &cipher.default_keyset())
            .with_path(("users", "tags "))
            .await;

        assert!(
            matches!(
                refused,
                Err(Error::PathSegment {
                    index: 1,
                    why: SegmentError::LeadingOrTrailingWhitespace
                })
            ),
            "an empty sequence should refuse the second segment, got: {refused:?}"
        );
        assert_eq!(generate_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_an_expected_segment_that_breaks_the_rule_before_any_key_is_requested() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = sequence()
            .each(column!())
            .encrypt(Vec::<&str>::new(), &cipher.default_keyset())
            .with_path(("users", "tags"))
            .await
            .expect("an empty sequence should be sealed");

        let refused: Result<Vec<String>, _> = sequence()
            .each(column!())
            .decrypt(encrypted, &cipher)
            .expect_path(("", "tags"))
            .await;

        assert!(
            matches!(
                refused,
                Err(Error::PathSegment {
                    index: 0,
                    why: SegmentError::Empty
                })
            ),
            "an empty sequence should refuse the first segment, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn seals_and_opens_an_empty_sequence_under_a_path_that_follows_the_rule() {
        let (cipher, sent) = recording_cipher().await;

        let encrypted = sequence()
            .each(column!())
            .encrypt(Vec::<&str>::new(), &cipher.default_keyset())
            .with_path(("users", "tags"))
            .await
            .expect("an empty sequence should be sealed");
        let opened: Vec<String> = sequence()
            .each(column!())
            .decrypt(encrypted, &cipher)
            .expect_path(("users", "tags"))
            .await
            .expect("an empty sequence should open");

        assert!(opened.is_empty(), "the sequence should be empty");
        assert_eq!(generate_calls(&sent), 0, "no key should be requested");
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}
