//! An index of a declaration: `ciphertext().index(equality())`.
//!
//! | Declaration | Its outputs | The context of the term |
//! |---|---|---|
//! | `ciphertext().index(equality()).path(users).path(email)` | `c`, then `eq` | `(users, email)` |
//! | The same, with `.partition(TenantId(t)).bind(UniqueId(u))` | `c`, then `eq` | `((users, email), (tenant_id, t))` |
//! | `equality().path(users).path(email)`, a term alone | `eq` | `(users, email)` |
//! | `.query::<op::Eq>()` of a declaration with the equality index | `eq` | The context of the term of the declaration |
//! | The same, when the path is a label | `path`, then `eq` | The context of the term of the declaration |
//! | The same, when the path and a partition are labels | `path`, then `tenant_id`, then `eq` | The context of the term of the declaration |
//!
//! The term is derived as every other equality term is. So the term of a
//! declaration is the term that the older code derives for a field with
//! the same label.

mod common;

use std::collections::HashMap;

use common::stack_cipher;
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, record, sequence, Declaration as _, EncryptionDeclaration, Encrypts,
    Queries, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::{self, Step};
use stack_encrypt::index::{EqualityTerm, TermError};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{
    op, segment, CipherText, Decrypt, Encrypt, Error, StackCipher, StackCipherText,
};
use zeroize::Zeroize;

const EMAIL: &str = "ada@example.com";

/// The place, the row, and the cause of `refused`, when an index refused
/// a value in the walk. `None` for every other error.
fn index_refused(refused: Option<Error>) -> Option<(Vec<Step>, Option<usize>, TermError)> {
    match refused {
        Some(Error::Input(refusal)) => match *refusal {
            refusal::Error::IndexRefused {
                place, row, cause, ..
            } => Some((place.steps().to_vec(), row, cause)),
            _ => None,
        },
        _ => None,
    }
}

/// The key of each output of `encrypted`, in order.
fn keys(encrypted: &StackCipherText) -> Vec<String> {
    match encrypted {
        CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.clone()).collect(),
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// The bytes of the term under `eq`.
fn term(encrypted: &StackCipherText) -> Vec<u8> {
    let CipherText::Map(outputs) = encrypted else {
        panic!("expected a map of outputs, got: {encrypted:?}");
    };
    outputs
        .iter()
        .find_map(|(key, node)| match (key.as_str(), node) {
            ("eq", CipherText::Term(term)) => Some(term.as_bytes().to_vec()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected a term node under `eq`, got: {encrypted:?}"))
}

/// The bytes of the label node under `key`.
fn label_node(encrypted: &StackCipherText, key: &str) -> Vec<u8> {
    let CipherText::Map(outputs) = encrypted else {
        panic!("expected a map of outputs, got: {encrypted:?}");
    };
    outputs
        .iter()
        .find_map(|(found, node)| match node {
            CipherText::Label(frame) if found == key => Some(frame.0.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected a label node under `{key}`, got: {encrypted:?}"))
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

/// The outputs of the field `name` of an encrypted record.
fn field_of(encrypted: StackCipherText, name: &str) -> StackCipherText {
    match encrypted {
        CipherText::Map(fields) => fields
            .into_iter()
            .find(|(key, _)| key == name)
            .map(|(_, outputs)| outputs)
            .unwrap_or_else(|| panic!("expected the field `{name}` in the encrypted record")),
        other => panic!("expected a map of fields, got: {other:?}"),
    }
}

/// `email`, with an equality term, under `((users, email), (tenant_id,
/// tenant))`, and bound to `(unique_id, id)`.
async fn sealed(cipher: &StackCipher<FakeDataKeySource>, tenant: u64, id: u128) -> StackCipherText {
    ciphertext()
        .index(equality())
        .path(segment!("users"))
        .path(segment!("email"))
        .partition(TenantId(tenant))
        .bind(UniqueId(id))
        .encrypt(EMAIL, &cipher.default_keyset())
        .await
        .expect("the value should be sealed and its term derived")
}

mod given_a_ciphertext_with_the_equality_index {
    use super::*;

    #[tokio::test]
    async fn writes_the_term_under_eq_after_c() {
        let cipher = stack_cipher().await;

        let encrypted = sealed(&cipher, 7, 1).await;

        assert_eq!(
            keys(&encrypted),
            ["c", "eq"],
            "the term should be beside the ciphertext, under the key of the equality index"
        );
        assert_eq!(term(&encrypted).len(), 32, "an equality term has 32 bytes");
    }

    #[tokio::test]
    async fn derives_one_term_under_two_binds() {
        let cipher = stack_cipher().await;

        let first = sealed(&cipher, 7, 1).await;
        let second = sealed(&cipher, 7, 2).await;

        assert_eq!(
            term(&first),
            term(&second),
            "a bind should not be in the context of a term"
        );
    }

    #[tokio::test]
    async fn derives_two_terms_under_two_partitions() {
        let cipher = stack_cipher().await;

        let first = sealed(&cipher, 7, 1).await;
        let second = sealed(&cipher, 8, 1).await;

        assert_ne!(
            term(&first),
            term(&second),
            "a partition should be in the context of a term"
        );
    }

    #[tokio::test]
    async fn derives_the_same_term_under_a_label() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let labelled = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the value should be sealed");
        let plain = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the value should be sealed");

        assert_eq!(
            keys(&labelled),
            ["c", "path", "eq"],
            "the label should be written by the ciphertext, before the term"
        );
        assert_eq!(
            term(&labelled),
            term(&plain),
            "a label should not change the term"
        );
    }

    #[tokio::test]
    async fn gives_each_element_of_a_sequence_its_term() {
        let cipher = stack_cipher().await;

        let encrypted = sequence()
            .each(ciphertext().index(equality()).path(segment!("tags")))
            .encrypt(vec!["admin", "staff"], &cipher.default_keyset())
            .await
            .expect("each element should be sealed");

        let CipherText::Sequence(elements) = encrypted else {
            panic!("expected a sequence, got: {encrypted:?}");
        };
        let each: Vec<Vec<String>> = elements.iter().map(keys).collect();
        assert_eq!(
            each,
            [["c", "eq"], ["c", "eq"]],
            "each element should have its ciphertext and its term"
        );
        assert_ne!(
            term(&elements[0]),
            term(&elements[1]),
            "two values should have two terms"
        );
    }

    #[tokio::test]
    async fn shows_the_context_of_the_term_beside_the_context_of_the_ciphertext() {
        let cipher = stack_cipher().await;

        let call = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .bind(UniqueId(9u128))
            .encrypt(EMAIL, &cipher.default_keyset())
            .pending()
            .context();

        let shown = call.to_string();
        let contexts = call.contexts();
        assert_eq!(
            contexts.len(),
            1,
            "the term and the ciphertext should be one leaf, got: {shown}"
        );
        assert!(
            contexts[0].has_binding(),
            "the term should be under the paths, and the ciphertext under the bind too, got: {shown}"
        );
    }
}

mod given_a_value_that_the_index_refuses {
    use super::*;

    #[tokio::test]
    async fn refuses_a_boolean_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .encrypt(true, &keyset)
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::NoEqualityTerm)) if place.is_empty()
            ),
            "a boolean has no equality term, and the place should be the root"
        );
    }

    #[tokio::test]
    async fn refuses_text_with_no_normal_form_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .encrypt("a\u{0378}b", &keyset)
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

    /// The walk stops at the refused field. The refusal names the field,
    /// and has the term error.
    #[tokio::test]
    async fn refuses_text_with_no_normal_form_in_a_field_of_a_record() {
        #[derive(Encrypt)]
        struct Contact {
            name: String,
        }
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = record()
            .path(segment!("contacts"))
            .field(
                "name",
                ciphertext().index(equality()).path(segment!("name")),
            )
            .encrypt(
                Contact {
                    name: "a\u{0378}b".to_owned(),
                },
                &keyset,
            )
            .pending();

        let failed = call.context().has_failed();
        let refused = call.await.err();

        assert!(failed, "the call should fail before any key is requested");
        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::Normalize(_)))
                    if place == [Step::Key(String::from("name"))]
            ),
            "the field's text should be refused at the field, with its term error"
        );
    }

    /// In a batch, the refusal names the row, then the field.
    #[tokio::test]
    async fn names_the_row_of_a_batch_and_the_field() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let contacts = sequence().each(record().path(segment!("contacts")).field(
            "name",
            ciphertext().index(equality()).path(segment!("name")),
        ));
        let rows = vec![
            HashMap::from([(String::from("name"), String::from("Ada"))]),
            HashMap::from([(String::from("name"), String::from("a\u{0378}b"))]),
        ];

        let refused = contacts.encrypt(rows, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((place, Some(1), TermError::Normalize(_)))
                    if place == [Step::Key(String::from("name"))]
            ),
            "the refusal should name the second row, then the field"
        );
    }

    /// In a sequence in a field, the refusal names the field, then the
    /// element.
    #[tokio::test]
    async fn names_the_field_and_the_element_of_a_sequence() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let tags = record().path(segment!("contacts")).field(
            "tags",
            sequence().each(ciphertext().index(equality()).path(segment!("tags"))),
        );
        let value = HashMap::from([(
            String::from("tags"),
            vec![String::from("admin"), String::from("a\u{0378}b")],
        )]);

        let refused = tags.encrypt(value, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((place, None, TermError::Normalize(_)))
                    if place == [Step::Key(String::from("tags")), Step::Index(1)]
            ),
            "the refusal should name the field, then the second element"
        );
    }
}

mod given_an_encrypted_value {
    use super::*;

    #[tokio::test]
    async fn decrypts_it_without_reading_the_term() {
        let cipher = stack_cipher().await;
        let mut encrypted = sealed(&cipher, 7, 1).await;
        // A term that the declaration would refuse, if it read it.
        if let CipherText::Map(outputs) = &mut encrypted {
            for (key, node) in outputs.iter_mut() {
                if key == "eq" {
                    *node = CipherText::Term(stack_encrypt::Term::new(vec![0]));
                }
            }
        }

        let opened: String = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(TenantId(7u64))
            .bind(UniqueId(1u128))
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open the value");

        assert_eq!(opened, EMAIL, "the opened value should be the sealed value");
    }

    #[tokio::test]
    async fn decrypts_a_value_that_has_no_term() {
        let cipher = stack_cipher().await;
        let no_term = ciphertext()
            .path(segment!("users"))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the value should be sealed");

        let opened: String = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .decrypt(no_term, &cipher)
            .await
            .expect("a value with no term should decrypt");

        assert_eq!(opened, EMAIL, "the opened value should be the sealed value");
    }
}

mod given_a_term_alone {
    use super::*;

    #[tokio::test]
    async fn writes_the_term_that_is_stored_under_the_same_context() {
        let cipher = stack_cipher().await;

        let alone = equality()
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(TenantId(7u64))
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the term should be derived");
        let stored = sealed(&cipher, 7, 1).await;

        assert_eq!(
            keys(&alone),
            ["eq"],
            "a term alone should write the term only"
        );
        assert_eq!(
            term(&alone),
            term(&stored),
            "a term alone should be the term stored beside the ciphertext"
        );
    }
}

mod given_the_older_derivation {
    use super::*;
    use stack_encrypt::target::EncryptTarget;
    use stack_encrypt::{EncryptInto, Encrypted, Label};

    #[derive(Zeroize)]
    struct Person {
        email: String,
    }

    #[derive(EncryptTarget)]
    #[stash(struct = Person, scope = "users")]
    struct EncryptedPerson {
        email: Encrypted<EqualityTerm>,
    }

    /// The term that a declaration with the paths `users` and `email`
    /// stores.
    async fn declared(cipher: &StackCipher<FakeDataKeySource>, value: &'static str) -> Vec<u8> {
        let encrypted = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .encrypt(value, &cipher.default_keyset())
            .await
            .expect("the value should be sealed");
        term(&encrypted)
    }

    #[tokio::test]
    async fn derives_the_bytes_of_an_equality_term_under_the_same_label() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        for value in [EMAIL, "café", "Grace Hopper"] {
            let label = Label::parse("users/email").expect("a label");
            let older: EqualityTerm = value
                .to_owned()
                .encrypt_into_with_context(&keyset, stack_encrypt::NonEmpty::from(label))
                .await
                .expect("the older code should derive the term");

            assert_eq!(
                declared(&cipher, value).await,
                older.as_bytes(),
                "the term of a declaration should be the term of the older code"
            );
        }
    }

    #[tokio::test]
    async fn derives_the_term_that_a_derived_record_stores_and_queries() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let person = Person {
            email: EMAIL.to_owned(),
        };

        let stored: EncryptedPerson = person
            .encrypt_into(&keyset)
            .await
            .expect("the record should be sealed");
        let queried = EncryptedPerson::EMAIL
            .eq(EMAIL)
            .encrypt(&keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            declared(&cipher, EMAIL).await,
            stored.email.terms.as_bytes(),
            "the term of a declaration should be the term that a derived record stores"
        );
        assert_eq!(
            queried, stored.email.terms,
            "the query of the derived field should be the term that it stores"
        );
    }

    #[tokio::test]
    async fn sends_the_query_term_of_a_derived_record() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"));

        for value in [EMAIL, "café", "Grace Hopper"] {
            let older = EncryptedPerson::EMAIL
                .eq(value)
                .encrypt(&keyset)
                .await
                .expect("the older code should derive the query");
            let query = email
                .query::<op::Eq>()
                .encrypt(value, &keyset)
                .await
                .expect("the query should be derived");

            assert_eq!(
                term(&query),
                older.as_bytes(),
                "the query of a declaration should be the query of the older code"
            );
        }
    }
}

mod given_a_query_of_eq {
    use super::*;

    #[tokio::test]
    async fn derives_the_term_that_is_stored() {
        let cipher = stack_cipher().await;
        let email = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(TenantId(7u64))
            .bind(UniqueId(1u128));

        let query = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["eq"],
            "a query with no label in its context should write the term only"
        );
        assert_eq!(
            term(&query),
            term(&sealed(&cipher, 7, 1).await),
            "the query should send the term that is stored"
        );
    }

    #[tokio::test]
    async fn takes_a_given_partition_on_the_call() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(given::<TenantId<u64>>())
            .bind(given::<UniqueId<u128>>());

        let stored = email
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .with_bind(UniqueId(1))
            .await
            .expect("the value should be sealed");
        let query = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the query should be derived");
        let other_tenant = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(8))
            .await
            .expect("the query should be derived");

        assert_eq!(
            term(&query),
            term(&stored),
            "the query should be derived under the partition that the call gives"
        );
        assert_ne!(
            term(&other_tenant),
            term(&stored),
            "the query of another tenant should not find the value"
        );
    }

    #[tokio::test]
    async fn refuses_text_with_no_normal_form_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .query::<op::Eq>()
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
}

/// A path segment can be any text that `segment!` takes. The rule of a
/// `Label` refuses each segment here. The first starts with a digit. The
/// second has a `/`. The third has a `(`. A query is derived under the
/// paths of the declaration, and builds no `Label`.
mod given_a_query_under_a_segment_that_a_label_refuses {
    use super::*;

    #[tokio::test]
    async fn derives_the_term_that_is_stored() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let fields = [
            ciphertext()
                .index(equality())
                .path(segment!("users"))
                .path(segment!("2fa_secret")),
            ciphertext()
                .index(equality())
                .path(segment!("users"))
                .path(segment!("a/b")),
            ciphertext()
                .index(equality())
                .path(segment!("users (old)"))
                .path(segment!("email")),
        ];

        for field in fields {
            let stored = field
                .encrypt(EMAIL, &keyset)
                .await
                .expect("the value should be sealed");
            let query = field
                .query::<op::Eq>()
                .encrypt(EMAIL, &keyset)
                .await
                .expect("the query should be derived");

            assert_eq!(
                keys(&query),
                ["eq"],
                "a query with no label in its context should write the term only"
            );
            assert_eq!(
                term(&query),
                term(&stored),
                "the query should send the term that is stored"
            );
        }
    }

    #[tokio::test]
    async fn takes_a_given_partition_on_the_call() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let secret = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("2fa_secret"))
            .partition(given::<TenantId<u64>>());

        let stored = secret
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the value should be sealed");
        let query = secret
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the query should be derived");
        let other_tenant = secret
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(8))
            .await
            .expect("the query should be derived");

        assert_eq!(
            term(&query),
            term(&stored),
            "the query should be derived under the partition that the call gives"
        );
        assert_ne!(
            term(&other_tenant),
            term(&stored),
            "the query of another tenant should not find the value"
        );
    }

    #[tokio::test]
    async fn takes_a_partition_whose_value_is_in_the_declaration() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let secret = |tenant: u64| {
            ciphertext()
                .index(equality())
                .path(segment!("users"))
                .path(segment!("2fa_secret"))
                .partition(TenantId(tenant))
        };

        let stored = secret(7)
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the value should be sealed");
        let query = secret(7)
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the query should be derived");
        let other_tenant = secret(8)
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            term(&query),
            term(&stored),
            "the query should be derived under the partition of the declaration"
        );
        assert_ne!(
            term(&other_tenant),
            term(&stored),
            "the query of another tenant should not find the value"
        );
    }

    #[tokio::test]
    async fn refuses_text_with_no_normal_form_before_any_key_is_requested() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let call = ciphertext()
            .index(equality())
            .path(segment!("2fa_secret"))
            .query::<op::Eq>()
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
}

/// A path that is a label: the query writes the `path` node, as the stored
/// value does, and then the term. A visitor that builds a query value reads
/// the table and the column there.
mod given_a_query_of_a_labelled_path {
    use super::*;

    #[tokio::test]
    async fn writes_the_path_node_then_the_term() {
        let cipher = stack_cipher().await;
        let email = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")));

        let query = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["path", "eq"],
            "a query should write the label of its path, then the term"
        );
    }

    #[tokio::test]
    async fn writes_the_path_node_and_the_term_of_the_stored_value() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let fields = [
            ciphertext()
                .index(equality())
                .path(label(segment!("users")))
                .path(label(segment!("email"))),
            ciphertext()
                .index(equality())
                .path(label(segment!("users")))
                .path(label(segment!("2fa_secret"))),
        ];

        for field in fields {
            let stored = field
                .encrypt(EMAIL, &keyset)
                .await
                .expect("the value should be sealed");
            let query = field
                .query::<op::Eq>()
                .encrypt(EMAIL, &keyset)
                .await
                .expect("the query should be derived");

            assert_eq!(
                keys(&query),
                ["path", "eq"],
                "a query should write the label of its path, then the term"
            );
            assert_eq!(
                label_node(&query, "path"),
                label_node(&stored, "path"),
                "the `path` node of the query should have the bytes of the stored one"
            );
            assert_eq!(
                term(&query),
                term(&stored),
                "the query should send the term that is stored"
            );
        }
    }

    #[tokio::test]
    async fn takes_a_given_partition_that_is_not_a_label_on_the_call() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(given::<TenantId<u64>>());

        let stored = email
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the value should be sealed");
        let query = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["path", "eq"],
            "a partition that is not a label should write no node"
        );
        assert_eq!(
            term(&query),
            term(&stored),
            "the query should be derived under the partition that the call gives"
        );
    }

    #[tokio::test]
    async fn writes_no_node_for_a_path_that_is_not_a_label() {
        let cipher = stack_cipher().await;
        let email = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"));

        let query = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &cipher.default_keyset())
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["eq"],
            "a path that is not a label should write no node"
        );
    }
}

/// A partition that is a label: the query writes the node of the partition,
/// as the stored value does, before the term. So the query has every label
/// of its context. A query has no bind.
mod given_a_query_under_a_labelled_partition {
    use super::*;

    #[tokio::test]
    async fn writes_the_partition_node_of_the_stored_value_then_the_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(label(given::<TenantId<u64>>()));

        let stored = email
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the value should be sealed");
        let query = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["tenant_id", "eq"],
            "a query should write the label of its partition, then the term"
        );
        assert_eq!(
            label_node(&query, "tenant_id"),
            label_node(&stored, "tenant_id"),
            "the `tenant_id` node of the query should have the bytes of the stored one"
        );
        assert_eq!(
            term(&query),
            term(&stored),
            "the query should send the term that is stored"
        );
    }

    #[tokio::test]
    async fn writes_the_partition_node_of_a_value_in_the_declaration() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(label(TenantId(7u64)));

        let stored = email
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the value should be sealed");
        let query = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            label_nodes(&query),
            label_nodes(&stored),
            "the query should write the `tenant_id` node of the stored value"
        );
        assert_eq!(
            keys(&query),
            ["tenant_id", "eq"],
            "the label node should come before the term"
        );
    }

    #[tokio::test]
    async fn writes_a_partition_node_with_the_value_of_the_call() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(label(given::<TenantId<u64>>()));

        let seven = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the query should be derived");
        let eight = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(8))
            .await
            .expect("the query should be derived");

        assert_ne!(
            label_node(&seven, "tenant_id"),
            label_node(&eight, "tenant_id"),
            "the `tenant_id` node should have the value of the partition of each call"
        );
    }

    #[tokio::test]
    async fn writes_the_path_node_then_the_partition_node_then_the_term() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(given::<TenantId<u64>>()));

        let stored = email
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the value should be sealed");
        let query = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&query),
            ["path", "tenant_id", "eq"],
            "a query should write the label of its path, then the label of its partition, \
             then the term"
        );
        assert_eq!(
            label_nodes(&query),
            label_nodes(&stored),
            "the query should write the label nodes of the stored value, with the same bytes \
             and in the same order"
        );
        assert_eq!(
            term(&query),
            term(&stored),
            "the query should send the term that is stored"
        );
    }

    #[tokio::test]
    async fn writes_no_node_for_a_labelled_bind_of_the_stored_value() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let email = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(label(TenantId(7u64)))
            .bind(label(UniqueId(9u64)));

        let stored = email
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the value should be sealed");
        let query = email
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the query should be derived");

        assert_eq!(
            keys(&stored),
            ["c", "tenant_id", "unique_id", "eq"],
            "the stored value should write the label of its partition and of its bind"
        );
        assert_eq!(
            keys(&query),
            ["tenant_id", "eq"],
            "a query has no bind, so it should write no `unique_id` node"
        );
        assert_eq!(
            label_node(&query, "tenant_id"),
            label_node(&stored, "tenant_id"),
            "the `tenant_id` node of the query should have the bytes of the stored one"
        );
    }
}

mod given_a_function_that_returns_a_declaration {
    use super::*;

    /// A field with the equality index. The return type names the query
    /// of `op::Eq`, and what the query encrypts.
    fn email() -> impl EncryptionDeclaration<
        GivenPartitions = (TenantId<u64>, ()),
        GivenBinds = (),
        GivenPaths = (),
    > + Encrypts<&'static str>
           + Queries<
        op::Eq,
        Query: EncryptionDeclaration<
            GivenPartitions = (TenantId<u64>, ()),
            GivenBinds = (),
            GivenPaths = (),
        > + Encrypts<&'static str>,
    > + Clone {
        ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(given::<TenantId<u64>>())
    }

    #[tokio::test]
    async fn gives_the_query_through_its_return_type() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let stored = email()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the value should be sealed");
        let query = email()
            .query::<op::Eq>()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(7))
            .await
            .expect("the query should be derived");

        assert_eq!(
            term(&query),
            term(&stored),
            "the query should send the term that is stored"
        );
    }
}

mod given_a_record_with_an_indexed_field {
    use super::*;

    #[derive(Encrypt, Decrypt, Zeroize, Debug, PartialEq)]
    struct User {
        email: String,
        id: u64,
    }

    fn ada() -> User {
        User {
            email: EMAIL.to_owned(),
            id: 7,
        }
    }

    #[tokio::test]
    async fn encrypts_and_decrypts_the_field() {
        let cipher = stack_cipher().await;
        let users = record()
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .field(
                "email",
                ciphertext().index(equality()).path(segment!("email")),
            )
            .passthrough("id");

        let encrypted = users
            .encrypt(ada(), &cipher.default_keyset())
            .with_partition(TenantId(7))
            .await
            .expect("the record should be sealed");
        let CipherText::Map(fields) = &encrypted else {
            panic!("expected a map of fields, got: {encrypted:?}");
        };
        let email = fields
            .iter()
            .find(|(name, _)| name == "email")
            .map(|(_, outputs)| keys(outputs));
        let opened: User = users
            .decrypt(encrypted, &cipher)
            .with_partition(TenantId(7))
            .await
            .expect("the record should open");

        assert_eq!(opened, ada(), "the record should open to the sealed value");
        assert_eq!(
            email.as_deref(),
            Some(&["c".to_owned(), "eq".to_owned()][..]),
            "the field should have its ciphertext and its term"
        );
    }

    /// The term of a field is derived under the paths and the partition
    /// of its record too.
    #[tokio::test]
    async fn derives_the_term_under_the_context_of_the_record() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let encrypted = record()
            .path(segment!("users"))
            .partition(TenantId(7u64))
            .field(
                "email",
                ciphertext().index(equality()).path(segment!("email")),
            )
            .passthrough("id")
            .encrypt(ada(), &keyset)
            .await
            .expect("the record should be sealed");
        let alone = equality()
            .path(segment!("users"))
            .path(segment!("email"))
            .partition(TenantId(7u64))
            .encrypt(EMAIL, &keyset)
            .await
            .expect("the term should be derived");

        assert_eq!(
            term(&field_of(encrypted, "email")),
            term(&alone),
            "the term of the field should be derived under `((users, email), (tenant_id, 7))`"
        );
    }
}

mod given_a_null {
    use super::*;

    /// `phone`, with an equality term, under a labelled path.
    fn phone() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
           + Encrypts<Option<&'static str>>
           + Queries<
        op::Eq,
        Query: EncryptionDeclaration<GivenPartitions = (), GivenBinds = (), GivenPaths = ()>
                   + Encrypts<Option<&'static str>>,
    > + Clone {
        ciphertext()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("phone")))
    }

    #[tokio::test]
    async fn writes_a_ciphertext_a_label_and_a_term_for_a_null_of_text() {
        let cipher = stack_cipher().await;

        let encrypted = phone()
            .encrypt(None, &cipher.default_keyset())
            .await
            .expect("the null should encrypt");

        assert_eq!(
            keys(&encrypted),
            ["c", "path", "eq"],
            "a null of text should be sealed, with the label of its path and its term, as a value is"
        );
    }

    #[tokio::test]
    async fn writes_the_term_of_a_typed_null_beside_its_ciphertext() {
        let cipher = stack_cipher().await;

        let encrypted = ciphertext()
            .index(equality())
            .path(segment!("users"))
            .path(segment!("age"))
            .encrypt(None::<u32>, &cipher.default_keyset())
            .await
            .expect("the typed null should encrypt");

        assert_eq!(
            keys(&encrypted),
            ["c", "eq"],
            "a typed null should be sealed, and its term written"
        );
    }

    #[tokio::test]
    async fn gives_a_query_that_matches_the_term_of_a_stored_null() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();

        let stored = phone()
            .encrypt(None, &keyset)
            .await
            .expect("the null should encrypt");
        let query = phone()
            .query::<op::Eq>()
            .encrypt(None::<&str>, &keyset)
            .await
            .expect("the query of a null should encrypt");

        assert_eq!(
            term(&query),
            term(&stored),
            "the query of a null should find a stored null of text"
        );
    }

    #[tokio::test]
    async fn keeps_the_place_of_a_null_of_text_in_a_sequence() {
        let cipher = stack_cipher().await;
        let tags = || sequence().each(ciphertext().index(equality()).path(segment!("tags")));

        let encrypted = tags()
            .encrypt(vec![Some("admin"), None], &cipher.default_keyset())
            .await
            .expect("each element should be sealed");
        let CipherText::Sequence(elements) = &encrypted else {
            panic!("expected a sequence, got: {encrypted:?}");
        };
        let each: Vec<Vec<String>> = elements.iter().map(keys).collect();
        let opened: Vec<Option<String>> = tags()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequence should decrypt");

        assert_eq!(
            each,
            [
                vec!["c".to_owned(), "eq".to_owned()],
                vec!["c".to_owned(), "eq".to_owned()]
            ],
            "a null of text should be sealed in its place, with its term"
        );
        assert_eq!(
            opened,
            [Some("admin".to_owned()), None],
            "the null should decrypt into `None`"
        );
    }

    #[tokio::test]
    async fn writes_an_entry_for_a_null_of_text_in_a_record() {
        #[derive(Encrypt, Decrypt, Zeroize, Debug, PartialEq)]
        struct User {
            email: String,
            phone: Option<String>,
        }
        let cipher = stack_cipher().await;
        let users = || {
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
                .field(
                    "phone",
                    ciphertext().index(equality()).path(segment!("phone")),
                )
        };
        let user = User {
            email: EMAIL.to_owned(),
            phone: None,
        };

        let encrypted = users()
            .encrypt(&user, &cipher.default_keyset())
            .await
            .expect("the record should be sealed");
        let names: Vec<String> = match &encrypted {
            CipherText::Map(fields) => fields.iter().map(|(name, _)| name.clone()).collect(),
            other => panic!("expected a map of fields, got: {other:?}"),
        };
        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open");

        assert_eq!(
            names,
            ["email", "phone"],
            "an indexed field whose value is a null of text should have an entry"
        );
        assert_eq!(opened, user, "the null should open as `None`");
    }
}
