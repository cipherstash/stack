//! The typed output of a JSON document: `json_tree().of::<T>()`, and its
//! queries.
//!
//! | Declaration | The output |
//! |---|---|
//! | `json_tree().of::<Value>().path(label(profile))` | `EncryptedTerms<HList![JsonDocument]>` |
//! | The same with `.partition(label(given::<TenantId<u64>>()))` | `EncryptedTerms<HList![JsonDocument], HList![TenantId<u64>]>` |
//! | The same with `of::<Option<Value>>()` | `EncryptedTerms<HList![Option<JsonDocument>], HList![TenantId<u64>]>` |
//! | A query of containment, or of equality at a path | `EncryptedQuery<HList![JsonQuery]>` |
//! | A query of an ordering at a path | `EncryptedQuery<HList![JsonLeafQuery]>` |
//! | A query of a range at a path | `EncryptedQuery<HList![RangeQuery<JsonLeafQuery>]>` |
//!
//! A document has no ciphertext of its own, so its output is an
//! `EncryptedTerms`, not an `Encrypted`: an `Encrypted` has a sealed value.
//! The stored tree is the one term of the output.
//!
//! The typed route seals and opens a document under the contexts of the
//! tree route. So a document sealed by one route opens by the other. A cipher
//! with a fixed seed stores the same tree by both routes, but for the
//! ciphertext of each entry. Each ciphertext has a random nonce.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use serde_json::{json, Value};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, json_tree, record, sequence, Declaration as _,
    EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::Reason;
use stack_encrypt::index::json::{JsonDocument, JsonPlaintext};
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::{
    self, list, EncryptedTerms, Entry, EntryVisitor, HCons, HList, HNil, Label, Map, MapReader,
    OutputVisitor, OutputsReader, Path, Reader, Term, UnderContext, UnsupportedShape, Visitor,
};
use stack_encrypt::{segment, Decrypt, Encrypt, Error, SealedValue, StackCipher};
use zeroize::Zeroize;

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

/// The output of a document that is never absent, with the labels `LABELS`.
type Document<LABELS = HNil> = EncryptedTerms<HList![JsonDocument], LABELS>;

/// The output of a document that can be absent, with the labels `LABELS`.
type MaybeDocument<LABELS = HNil> = EncryptedTerms<HList![Option<JsonDocument>], LABELS>;

/// The document that most tests seal.
fn profile() -> Value {
    json!({
        "name": "Ada",
        "age": 35,
        "tags": ["admin", "staff"],
        "address": {"city": "London", "zip": null},
    })
}

/// The number of requests for a new key.
fn generate_calls(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").generated().len()
}

/// The number of requests for the keys of a decryption.
fn retrieve_calls(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").retrieve.len()
}

/// A stored path of the segments `texts`, outermost first.
fn stored_path<const N: usize>(texts: [&'static str; N]) -> Path {
    Path::from_texts(texts).expect("each text should be a path segment")
}

/// Each segment of `path`, as text.
fn texts(path: &Path) -> Vec<&str> {
    path.segments()
        .iter()
        .map(|segment| segment.as_str())
        .collect()
}

/// The reason of a refusal of the input, if `result` is one.
fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
    match result {
        Err(Error::Input(refusal)) => refusal.reason(),
        _ => None,
    }
}

/// The profile declaration: a labelled path, and a labelled tenant that the
/// caller gives.
macro_rules! profile {
    () => {
        json_tree()
            .of::<Value>()
            .path(label(segment!("profile")))
            .partition(label(given::<TenantId<u64>>()))
    };
}

/// The profile declaration of a document that can be absent.
macro_rules! maybe_profile {
    () => {
        json_tree()
            .of::<Option<Value>>()
            .path(label(segment!("profile")))
            .partition(label(given::<TenantId<u64>>()))
    };
}

/// The profile of Ada, for the tenant 42.
async fn ada(cipher: &Cipher) -> Document<HList![TenantId<u64>]> {
    profile!()
        .encrypt(profile(), &cipher.default_keyset())
        .typed()
        .with_partition(TenantId(42))
        .await
        .expect("the typed call should seal the document")
}

mod given_a_stated_document {
    use super::*;

    #[tokio::test]
    async fn stores_the_tree_as_the_one_term_with_the_path_and_the_tenant() {
        let (cipher, _) = recording_cipher().await;

        let stored = ada(&cipher).await;

        let tenant: &TenantId<u64> = stored.label();
        let document: &JsonDocument = stored.term();
        assert_eq!(
            texts(stored.path()),
            ["profile"],
            "the output should store the labelled path"
        );
        assert_eq!(tenant, &TenantId(42), "the output should store the tenant");
        assert_eq!(
            document.entries().len(),
            9,
            "the tree should have an entry for each node of the document"
        );
    }

    #[tokio::test]
    async fn with_no_label_has_no_label_and_no_path() {
        let (cipher, _) = recording_cipher().await;

        let stored: Document = json_tree()
            .of::<Value>()
            .path(segment!("users"))
            .path(segment!("profile"))
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the document");

        assert!(
            stored.path().is_empty(),
            "a path that is not a label should not be stored"
        );
    }

    #[tokio::test]
    async fn with_a_path_label_alone_has_the_path_and_no_label() {
        let (cipher, _) = recording_cipher().await;

        let stored: Document = json_tree()
            .of::<Value>()
            .path(label(segment!("profile")))
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the document");

        assert_eq!(
            texts(stored.path()),
            ["profile"],
            "the output should store the labelled path"
        );
    }

    #[tokio::test]
    async fn opens_to_the_sealed_document_in_each_type() {
        let (cipher, _) = recording_cipher().await;

        let value: Value = profile!()
            .decrypt_typed(ada(&cipher).await, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the output should open to a value");
        let parsed: JsonPlaintext = profile!()
            .decrypt_typed(ada(&cipher).await, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the output should open to a parsed document");
        let text: String = profile!()
            .decrypt_typed(ada(&cipher).await, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the output should open to the JSON text");
        let maybe: Option<Value> = profile!()
            .decrypt_typed(ada(&cipher).await, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the output should open to `Some` of a value");

        assert_eq!(value, profile(), "the value should be the sealed document");
        assert_eq!(
            parsed.value(),
            &profile(),
            "the parsed document should be the sealed document"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&text).expect("the text should be JSON"),
            profile(),
            "the text should be the JSON text of the sealed document"
        );
        assert_eq!(
            maybe,
            Some(profile()),
            "an `Option` should open to `Some` of the sealed document"
        );
    }

    #[tokio::test]
    async fn stores_and_opens_the_json_null() {
        let (cipher, _) = recording_cipher().await;
        let declaration = || json_tree().of::<Value>().path(label(segment!("profile")));

        let stored: Document = declaration()
            .encrypt(Value::Null, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the JSON null");
        let document: &JsonDocument = stored.term();
        assert_eq!(
            document.entries().len(),
            1,
            "the JSON null should be a document of one node"
        );
        let opened: Value = declaration()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the JSON null should open");

        assert_eq!(opened, Value::Null, "the JSON null should open as itself");
    }

    #[tokio::test]
    async fn requests_as_many_keys_as_the_tree_route() {
        let (cipher, sent) = recording_cipher().await;
        let tree = profile!()
            .encrypt(profile(), &cipher.default_keyset())
            .with_partition(TenantId(42))
            .await
            .expect("the tree route should seal the document");
        let _: Value = profile!()
            .decrypt(tree, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the tree route should open the document");
        let by_the_tree = (generate_calls(&sent), retrieve_calls(&sent));

        let typed = ada(&cipher).await;
        let _: Value = profile!()
            .decrypt_typed(typed, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the typed route should open the document");
        let both = (generate_calls(&sent), retrieve_calls(&sent));

        assert_eq!(
            by_the_tree,
            (1, 1),
            "the tree route should send one request each way"
        );
        assert_eq!(
            (both.0 - by_the_tree.0, both.1 - by_the_tree.1),
            by_the_tree,
            "the typed route should send as many requests as the tree route"
        );
    }

    #[tokio::test]
    async fn requests_the_key_under_the_descriptor_of_the_tree_route() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = || {
            json_tree()
                .of::<Value>()
                .path(segment!("customers"))
                .partition(TenantId(7u64))
                .bind(label(given::<UniqueId<u64>>()))
        };
        let _ = declaration()
            .encrypt(profile(), &cipher.default_keyset())
            .with_bind(UniqueId(42))
            .await
            .expect("the tree route should seal the document");
        let _ = declaration()
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .with_bind(UniqueId(42))
            .await
            .expect("the typed route should seal the document");

        let descriptors = sent.lock().expect("the lock").generated();
        assert_eq!(descriptors.len(), 2, "each route should request one key");
        assert_eq!(
            descriptors.first(),
            descriptors.get(1),
            "the two routes should request the key under one descriptor"
        );
    }
}

mod given_an_output_to_refuse {
    use super::*;

    #[tokio::test]
    async fn refuses_another_expected_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = ada(&cipher).await;

        let refused: Result<Value, _> = profile!()
            .decrypt_typed(stored, &cipher)
            .expect(TenantId(7u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "another tenant than expected should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_another_declared_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = |tenant: u64| {
            json_tree()
                .of::<Value>()
                .path(label(segment!("profile")))
                .partition(label(TenantId(tenant)))
        };
        let stored = declaration(42)
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the document");

        let refused: Result<Value, _> = declaration(7).decrypt_typed(stored, &cipher).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the output of another tenant should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_another_labelled_path_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let (none, _, terms, labels) = ada(&cipher).await.into_parts();
        let moved = EncryptedTerms::from_parts(none, stored_path(["address"]), terms, labels);

        let refused: Result<Value, _> = profile!()
            .decrypt_typed(moved, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "an output with another path should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_an_output_with_no_path_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let (none, _, terms, labels) = ada(&cipher).await.into_parts();
        let pathless = EncryptedTerms::from_parts(none, Path::empty(), terms, labels);

        let refused: Result<Value, _> = profile!()
            .decrypt_typed(pathless, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert_eq!(
            reason(&refused),
            Some(Reason::NoLabelNode),
            "an output with no path should be refused as the tree route refuses one, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_stored_path_that_the_declaration_does_not_label_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = || json_tree().of::<Value>().path(segment!("profile"));
        let (none, _, terms, labels) = declaration()
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the document")
            .into_parts();
        let with_a_path = EncryptedTerms::from_parts(none, stored_path(["profile"]), terms, labels);

        let refused: Result<Value, _> = declaration().decrypt_typed(with_a_path, &cipher).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a stored path where the declaration labels none should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

mod given_another_context {
    use super::*;

    /// The document under the path `customers`, of the tenant 7 and the
    /// user 42. None of them is a label.
    async fn sealed(cipher: &Cipher) -> Document {
        json_tree()
            .of::<Value>()
            .path(segment!("customers"))
            .partition(TenantId(7u64))
            .bind(UniqueId(42u64))
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the document")
    }

    #[tokio::test]
    async fn does_not_open_under_another_path() {
        let (cipher, _) = recording_cipher().await;

        let opened: Result<Value, _> = json_tree()
            .of::<Value>()
            .path(segment!("suppliers"))
            .partition(TenantId(7u64))
            .bind(UniqueId(42u64))
            .decrypt_typed(sealed(&cipher).await, &cipher)
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a document should not open under another path, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_open_under_another_partition() {
        let (cipher, _) = recording_cipher().await;

        let opened: Result<Value, _> = json_tree()
            .of::<Value>()
            .path(segment!("customers"))
            .partition(TenantId(8u64))
            .bind(UniqueId(42u64))
            .decrypt_typed(sealed(&cipher).await, &cipher)
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a document should not open under another partition, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_open_under_another_bind() {
        let (cipher, _) = recording_cipher().await;

        let opened: Result<Value, _> = json_tree()
            .of::<Value>()
            .path(segment!("customers"))
            .partition(TenantId(7u64))
            .bind(UniqueId(43u64))
            .decrypt_typed(sealed(&cipher).await, &cipher)
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a document should not open under another bind, got: {opened:?}"
        );
    }
}

mod given_a_document_that_can_be_absent {
    use super::*;

    #[tokio::test]
    async fn stores_no_tree_for_none_and_keeps_the_path_and_the_tenant() {
        let (cipher, sent) = recording_cipher().await;

        let stored: MaybeDocument<HList![TenantId<u64>]> = maybe_profile!()
            .encrypt(None::<Value>, &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal an absent document");

        let tenant: &TenantId<u64> = stored.label();
        let document: &Option<JsonDocument> = stored.term();
        assert!(document.is_none(), "an absent document should have no tree");
        assert_eq!(
            texts(stored.path()),
            ["profile"],
            "an absent document should keep its path"
        );
        assert_eq!(
            tenant,
            &TenantId(42),
            "an absent document should keep its tenant"
        );
        assert_eq!(
            generate_calls(&sent),
            0,
            "an absent document should request no key"
        );
    }

    #[tokio::test]
    async fn opens_none_with_no_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = maybe_profile!()
            .encrypt(None::<Value>, &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal an absent document");

        let opened: Option<Value> = maybe_profile!()
            .decrypt_typed(stored, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("an absent document should open");

        assert_eq!(opened, None, "an absent document should open as `None`");
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn still_checks_the_tenant_of_an_absent_document() {
        let (cipher, _) = recording_cipher().await;
        let stored = maybe_profile!()
            .encrypt(None::<Value>, &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal an absent document");

        let refused: Result<Option<Value>, _> = maybe_profile!()
            .decrypt_typed(stored, &cipher)
            .expect(TenantId(7u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "an absent document of another tenant should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn takes_a_document_and_an_option_of_one() {
        let (cipher, _) = recording_cipher().await;

        let some: MaybeDocument<HList![TenantId<u64>]> = maybe_profile!()
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the declaration should take a document");
        let wrapped = maybe_profile!()
            .encrypt(Some(profile()), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the declaration should take `Some` of a document");

        let opened: Option<Value> = maybe_profile!()
            .decrypt_typed(some, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the document should open");
        let opened_wrapped: Option<Value> = maybe_profile!()
            .decrypt_typed(wrapped, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the document should open");

        assert_eq!(
            (opened, opened_wrapped),
            (Some(profile()), Some(profile())),
            "a document and `Some` of it should open to the same document"
        );
    }

    #[tokio::test]
    async fn stores_the_json_null_as_a_document() {
        let (cipher, _) = recording_cipher().await;

        let stored = maybe_profile!()
            .encrypt(Some(Value::Null), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the JSON null");
        let document: &Option<JsonDocument> = stored.term();
        assert!(
            document.is_some(),
            "the JSON null should be a document, not an absent value"
        );
        let opened: Option<Value> = maybe_profile!()
            .decrypt_typed(stored, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the JSON null should open");

        assert_eq!(
            opened,
            Some(Value::Null),
            "the JSON null should open as `Some` of itself"
        );
    }
}

/// A user: an email with the equality index, and a profile.
#[derive(Debug, Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
    profile: JsonPlaintext,
}

/// A user whose profile can be absent.
#[derive(Debug, Encrypt, Decrypt, Zeroize)]
struct MaybeUser {
    email: String,
    profile: Option<JsonPlaintext>,
}

fn ada_the_user() -> User {
    User {
        email: "ada@example.com".to_owned(),
        profile: JsonPlaintext::from(profile()),
    }
}

/// The users record. The record has a labelled path, and a labelled tenant
/// that the caller gives. Its fields are an email with the equality index,
/// and a profile.
macro_rules! users {
    ($profile:ty) => {
        record()
            .path(label(segment!("users")))
            .partition(label(given::<TenantId<u64>>()))
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(label(segment!("email"))),
            )
            .field(
                "profile",
                json_tree()
                    .of::<$profile>()
                    .path(label(segment!("profile"))),
            )
    };
}

/// The output of one user: the path `users` and the tenant once, around the
/// email and the profile.
type UserOutput = UnderContext<
    HList![TenantId<u64>],
    Map<
        HList![
            Entry<output::Encrypted<String, HList![EqualityTerm]>>,
            Entry<Document>
        ],
    >,
>;

/// The output of one user whose profile can be absent.
type MaybeUserOutput = UnderContext<
    HList![TenantId<u64>],
    Map<
        HList![
            Entry<output::Encrypted<String, HList![EqualityTerm]>>,
            Entry<MaybeDocument>
        ],
    >,
>;

/// Ada, of the tenant 42, by the typed route.
async fn ada_the_typed_user(cipher: &Cipher) -> UserOutput {
    users!(Value)
        .encrypt(ada_the_user(), &cipher.default_keyset())
        .typed()
        .with_partition(TenantId(42))
        .await
        .expect("the typed call should seal the record")
}

/// A document stated as each type that `of` takes, other than a
/// `serde_json::Value`. Each seals by the typed route, and opens by
/// `decrypt_typed`.
mod given_each_type_of_document {
    use super::*;
    use stack_encrypt::AsJson;

    /// A person, as a struct inside `AsJson`.
    #[derive(Encrypt)]
    struct Person {
        name: String,
        age: u32,
    }

    /// Ada, as a `Person`.
    fn ada_the_person() -> Person {
        Person {
            name: "Ada".to_owned(),
            age: 35,
        }
    }

    /// Ada, as the document that a `Person` is walked into.
    fn ada_the_document() -> Value {
        json!({"name": "Ada", "age": 35})
    }

    #[tokio::test]
    async fn a_json_plaintext_opens_to_its_document() {
        let (cipher, _) = recording_cipher().await;
        let declaration = || json_tree().of::<JsonPlaintext>().path(segment!("profile"));

        let stored: EncryptedTerms<HList![JsonDocument]> = declaration()
            .encrypt(JsonPlaintext::from(profile()), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal a JsonPlaintext");
        let opened: JsonPlaintext = declaration()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the output should open into a JsonPlaintext");

        assert_eq!(
            opened.value(),
            &profile(),
            "the output should open to the sealed document"
        );
    }

    #[tokio::test]
    async fn a_json_plaintext_that_can_be_absent_opens_to_some_or_none() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let declaration = || {
            json_tree()
                .of::<Option<JsonPlaintext>>()
                .path(segment!("profile"))
        };

        let some: EncryptedTerms<HList![Option<JsonDocument>]> = declaration()
            .encrypt(Some(JsonPlaintext::from(profile())), &keyset)
            .typed()
            .await
            .expect("the typed call should seal a JsonPlaintext");
        let none: EncryptedTerms<HList![Option<JsonDocument>]> = declaration()
            .encrypt(None::<JsonPlaintext>, &keyset)
            .typed()
            .await
            .expect("the typed call should take an absent JsonPlaintext");
        let some_term: &Option<JsonDocument> = some.term();
        let none_term: &Option<JsonDocument> = none.term();
        assert!(some_term.is_some(), "a JsonPlaintext should have a tree");
        assert!(none_term.is_none(), "an absent value should have no tree");

        let opened_some: Option<JsonPlaintext> = declaration()
            .decrypt_typed(some, &cipher)
            .await
            .expect("the output should open into an Option");
        let opened_none: Option<JsonPlaintext> = declaration()
            .decrypt_typed(none, &cipher)
            .await
            .expect("an absent value should open into an Option");

        assert_eq!(
            opened_some.map(|document| document.value().clone()),
            Some(profile()),
            "the output should open to the sealed document"
        );
        assert!(opened_none.is_none(), "an absent value should open to None");
    }

    #[tokio::test]
    async fn a_struct_inside_as_json_opens_to_its_document() {
        let (cipher, _) = recording_cipher().await;
        let declaration = || json_tree().of::<AsJson<Person>>().path(segment!("person"));

        let stored: EncryptedTerms<HList![JsonDocument]> = declaration()
            .encrypt(AsJson(ada_the_person()), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal a struct inside AsJson");
        let opened: Value = declaration()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the output should open into a serde_json::Value");

        assert_eq!(
            opened,
            ada_the_document(),
            "the output should open to the document of the struct"
        );
    }

    #[tokio::test]
    async fn a_struct_inside_as_json_that_can_be_absent_opens_to_some_or_none() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let declaration = || {
            json_tree()
                .of::<Option<AsJson<Person>>>()
                .path(segment!("person"))
        };

        let some: EncryptedTerms<HList![Option<JsonDocument>]> = declaration()
            .encrypt(Some(AsJson(ada_the_person())), &keyset)
            .typed()
            .await
            .expect("the typed call should seal a struct inside AsJson");
        let none: EncryptedTerms<HList![Option<JsonDocument>]> = declaration()
            .encrypt(None::<AsJson<Person>>, &keyset)
            .typed()
            .await
            .expect("the typed call should take an absent struct");
        let some_term: &Option<JsonDocument> = some.term();
        let none_term: &Option<JsonDocument> = none.term();
        assert!(some_term.is_some(), "a struct should have a tree");
        assert!(none_term.is_none(), "an absent value should have no tree");

        let opened_some: Option<Value> = declaration()
            .decrypt_typed(some, &cipher)
            .await
            .expect("the output should open into an Option");
        let opened_none: Option<Value> = declaration()
            .decrypt_typed(none, &cipher)
            .await
            .expect("an absent value should open into an Option");

        assert_eq!(
            opened_some,
            Some(ada_the_document()),
            "the output should open to the document of the struct"
        );
        assert!(opened_none.is_none(), "an absent value should open to None");
    }
}

mod given_a_field_of_a_record {
    use super::*;

    #[tokio::test]
    async fn has_an_entry_for_the_email_and_one_for_the_profile() {
        let (cipher, _) = recording_cipher().await;

        let (path, labels, map) = ada_the_typed_user(&cipher).await.into_parts();

        let HCons(email, HCons(profile_entry, HNil)) = map.into_entries();
        let document: &JsonDocument = profile_entry.value().term();
        assert_eq!(texts(&path), ["users"], "the record should store its path");
        assert_eq!(
            labels,
            list![TenantId(42u64)],
            "the record should store the tenant"
        );
        assert_eq!(
            (email.key(), profile_entry.key()),
            ("email", "profile"),
            "the entries should be in the order of the declaration"
        );
        assert_eq!(
            texts(profile_entry.value().path()),
            ["profile"],
            "the profile should store its own labelled segment"
        );
        assert_eq!(
            document.entries().len(),
            9,
            "the profile should store the tree of the document"
        );
    }

    #[tokio::test]
    async fn opens_to_the_sealed_record() {
        let (cipher, _) = recording_cipher().await;

        let opened: User = users!(Value)
            .decrypt_typed(ada_the_typed_user(&cipher).await, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open");

        assert_eq!(
            (opened.email.as_str(), opened.profile.value()),
            ("ada@example.com", &profile()),
            "each field should open to its sealed value"
        );
    }

    #[tokio::test]
    async fn refuses_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = ada_the_typed_user(&cipher).await;

        let refused: Result<User, _> = users!(Value)
            .decrypt_typed(stored, &cipher)
            .expect(TenantId(7u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "another tenant than expected should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_an_absent_profile_of_a_document_that_cannot_be_absent_before_any_key_request()
    {
        let (cipher, sent) = recording_cipher().await;
        let user = MaybeUser {
            email: "ada@example.com".to_owned(),
            profile: None,
        };

        let refused = users!(Value)
            .encrypt(user, &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await;

        assert_eq!(
            reason(&refused),
            Some(Reason::FieldType),
            "an absent profile should be refused when the document cannot be absent, got: {:?}",
            refused.err()
        );
        assert_eq!(generate_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn stores_no_tree_for_an_absent_profile_that_can_be_absent() {
        let (cipher, _) = recording_cipher().await;
        let user = MaybeUser {
            email: "ada@example.com".to_owned(),
            profile: None,
        };

        let stored: MaybeUserOutput = users!(Option<Value>)
            .encrypt(user, &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the record");
        let (_, _, map) = stored.into_parts();
        let HCons(email, HCons(profile_entry, HNil)) = map.into_entries();
        let document: &Option<JsonDocument> = profile_entry.value().term();
        assert!(document.is_none(), "an absent profile should have no tree");
        let stored = UnderContext::new(
            stored_path(["users"]),
            list![TenantId(42u64)],
            Map::new(list![email, profile_entry]),
        );

        let opened: MaybeUser = users!(Option<Value>)
            .decrypt_typed(stored, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open");

        assert!(
            opened.profile.is_none(),
            "an absent profile should open as `None`"
        );
    }
}

mod given_a_sequence {
    use super::*;

    /// The declaration of many profiles. Each profile can be absent.
    macro_rules! profiles {
        () => {
            sequence().each(
                json_tree()
                    .of::<Option<Value>>()
                    .path(label(segment!("profiles"))),
            )
        };
    }

    #[tokio::test]
    async fn gives_one_output_for_each_element_and_opens_each() {
        let (cipher, sent) = recording_cipher().await;
        let elements = vec![
            Some(JsonPlaintext::from(profile())),
            None,
            Some(JsonPlaintext::from(json!([1, 2]))),
        ];

        let stored: Vec<MaybeDocument> = profiles!()
            .encrypt(elements, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal each element");
        let absent: Vec<bool> = stored
            .iter()
            .map(|element| element.term::<Option<JsonDocument>, _>().is_none())
            .collect();
        let opened: Vec<Option<JsonPlaintext>> = profiles!()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("each element should open");
        let opened: Vec<Option<Value>> = opened
            .into_iter()
            .map(|element| element.map(|document| document.value().clone()))
            .collect();

        assert_eq!(
            absent,
            [false, true, false],
            "only the absent element should have no tree"
        );
        assert_eq!(
            generate_calls(&sent),
            2,
            "each document should request a key, and the absent one none"
        );
        assert_eq!(
            opened,
            [Some(profile()), None, Some(json!([1, 2]))],
            "each element should open to its sealed document"
        );
    }

    #[tokio::test]
    async fn refuses_an_absent_element_of_a_document_that_cannot_be_absent() {
        let (cipher, sent) = recording_cipher().await;

        let refused = sequence()
            .each(json_tree().of::<Value>().path(segment!("profiles")))
            .encrypt(
                vec![Some(JsonPlaintext::from(profile())), None],
                &cipher.default_keyset(),
            )
            .typed()
            .await;

        assert_eq!(
            reason(&refused),
            Some(Reason::FieldType),
            "an absent element should be refused when the document cannot be absent, got: {:?}",
            refused.err()
        );
        assert_eq!(generate_calls(&sent), 0, "no key should be requested");
    }
}

mod given_the_only_field_of_a_record {
    use super::*;

    #[tokio::test]
    async fn seals_and_opens_the_profile_alone() {
        let (cipher, _) = recording_cipher().await;
        let alone = || {
            record()
                .path(label(segment!("users")))
                .partition(label(given::<TenantId<u64>>()))
                .only(json_tree().of::<Value>().path(label(segment!("profile"))))
        };

        let stored: Document<HList![TenantId<u64>]> = alone()
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the profile alone");
        let path = texts(stored.path()).join(".");
        let opened: Value = alone()
            .decrypt_typed(stored, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the profile alone should open");

        assert_eq!(
            path, "users.profile",
            "the profile alone should store the path of the record and its own"
        );
        assert_eq!(opened, profile(), "the profile alone should open");
    }
}

/// Writes down each call of a reader of a user: the ciphertext of the email
/// and the tree of the profile, with every path and label.
struct Calls(Vec<String>);

impl Visitor<SealedValue> for Calls {
    type Value = Vec<String>;
    type Error = UnsupportedShape;

    fn encrypted<READER: OutputsReader<SealedValue>>(
        self,
        outputs: READER,
    ) -> Result<Vec<String>, UnsupportedShape> {
        Ok(outputs.read_outputs(self)?.0)
    }

    fn map<READER: MapReader<SealedValue>>(
        self,
        entries: READER,
    ) -> Result<Vec<String>, UnsupportedShape> {
        Ok(entries.read_entries(self)?.0)
    }
}

impl EntryVisitor<SealedValue> for Calls {
    type Error = UnsupportedShape;

    fn entry<READER: Reader<SealedValue>>(
        mut self,
        key: &str,
        node: READER,
    ) -> Result<Self, UnsupportedShape> {
        self.0.push(format!("entry {key}"));
        self.0.extend(node.read(Calls(Vec::new()))?);
        Ok(self)
    }
}

impl OutputVisitor<SealedValue> for Calls {
    type Error = UnsupportedShape;

    fn ciphertext(mut self, _: SealedValue) -> Result<Self, UnsupportedShape> {
        self.0.push("ciphertext".to_owned());
        Ok(self)
    }

    fn path(mut self, path: Path) -> Result<Self, UnsupportedShape> {
        self.0.push(format!("path {}", texts(&path).join(".")));
        Ok(self)
    }

    fn label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, UnsupportedShape> {
        let value = serde_json::to_string(label.value()).expect("a label value writes as JSON");
        self.0.push(format!("label {}={value}", LABEL::KEY));
        Ok(self)
    }

    fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, UnsupportedShape> {
        let name = match term.downcast::<EqualityTerm>() {
            Ok(_) => "equality".to_owned(),
            Err(term) => match term.downcast::<JsonDocument>() {
                Ok(document) => format!("document of {} nodes", document.entries().len()),
                Err(_) => "another term".to_owned(),
            },
        };
        self.0.push(format!("term {name}"));
        Ok(self)
    }
}

mod given_a_visitor {
    use super::*;

    #[tokio::test]
    async fn reads_the_email_and_the_profile_of_one_user() {
        let (cipher, _) = recording_cipher().await;

        let calls = ada_the_typed_user(&cipher)
            .await
            .read(Calls(Vec::new()))
            .expect("the visitor should read the user");

        assert_eq!(
            calls,
            [
                "entry email",
                "ciphertext",
                "path users.email",
                "label tenant_id=42",
                "term equality",
                "entry profile",
                "path users.profile",
                "label tenant_id=42",
                "term document of 9 nodes",
            ],
            "the email should have a ciphertext, the profile none, and both the full path and the tenant"
        );
    }
}

/// The typed route and the tree route store the same tree, under a cipher
/// with a fixed seed. Each opens what the other stores.
#[cfg(feature = "test-support")]
mod given_the_two_routes {
    use super::*;
    use common::{deterministic_cipher, DeterministicSource};
    use stack_encrypt::{CipherText, StackCipherText};

    const SEED: [u8; 32] = [0x4a; 32];

    /// The profile declaration of these tests, with the root sealed or
    /// open.
    macro_rules! customers {
        ($sealed_root:expr) => {{
            let declaration = json_tree()
                .ordered([stack_encrypt::index::json::JsonPath::parse("$.age")
                    .expect("`$.age` is a path")]);
            let declaration = if $sealed_root {
                declaration
            } else {
                declaration.unsealed_root()
            };
            declaration
                .of::<Value>()
                .path(label(segment!("customers")))
                .path(label(segment!("profile")))
                .partition(TenantId(7u64))
        }};
    }

    /// The stored document under `json` of the outputs of the tree route.
    fn stored_document(encrypted: &StackCipherText) -> JsonDocument {
        let CipherText::Map(outputs) = encrypted else {
            panic!("expected a map of outputs, got: {encrypted:?}");
        };
        let bytes = outputs
            .iter()
            .find_map(|(key, node)| match node {
                CipherText::Term(term) if key == "json" => Some(term.as_bytes()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected a term under `json`, got: {encrypted:?}"));
        serde_json::from_slice(bytes).expect("the term should be a stored document")
    }

    /// The outputs `tree` of the tree route, with `document` under `json`
    /// in place of its own.
    fn with_document(tree: StackCipherText, document: &JsonDocument) -> StackCipherText {
        let CipherText::Map(outputs) = tree else {
            panic!("expected a map of outputs, got: {tree:?}");
        };
        let bytes = serde_json::to_vec(document).expect("a stored document is written");
        CipherText::Map(
            outputs
                .into_iter()
                .map(|(key, node)| match key.as_str() {
                    "json" => (
                        key,
                        CipherText::Term(stack_encrypt::Term::new(bytes.clone())),
                    ),
                    _ => (key, node),
                })
                .collect(),
        )
    }

    /// The stored document as a value, with no entry's ciphertext. Each
    /// ciphertext has a random nonce. Everything else is deterministic.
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

    /// The document of each route, each sealed by a new cipher of the seed.
    async fn both(
        sealed_root: bool,
    ) -> (StackCipher<DeterministicSource>, StackCipherText, Document) {
        let cipher = deterministic_cipher(SEED).await;
        let tree = customers!(sealed_root)
            .encrypt(profile(), &cipher.default_keyset())
            .await
            .expect("the tree route should seal the document");
        let cipher = deterministic_cipher(SEED).await;
        let typed = customers!(sealed_root)
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed route should seal the document");
        (cipher, tree, typed)
    }

    async fn assert_the_same_tree(sealed_root: bool) {
        let (_, tree, typed) = both(sealed_root).await;
        let document: &JsonDocument = typed.term();

        assert_eq!(
            without_ciphertexts(document),
            without_ciphertexts(&stored_document(&tree)),
            "the two routes should store the same tree, but for each ciphertext"
        );
    }

    async fn assert_each_opens_the_other(sealed_root: bool) {
        let (cipher, tree, typed) = both(sealed_root).await;
        let (none, path, HCons(document, HNil), labels) = typed.into_parts();
        let tree_document = stored_document(&tree);

        let typed_by_the_tree: Value = customers!(sealed_root)
            .decrypt(with_document(tree, &document), &cipher)
            .await
            .expect("the tree route should open the typed document");
        let tree_by_the_typed: Value = customers!(sealed_root)
            .decrypt_typed(
                EncryptedTerms::from_parts(none, path, list![tree_document], labels),
                &cipher,
            )
            .await
            .expect("the typed route should open the tree's document");

        assert_eq!(
            (typed_by_the_tree, tree_by_the_typed),
            (profile(), profile()),
            "each route should open the document of the other"
        );
    }

    #[tokio::test]
    async fn store_the_same_tree_with_the_root_sealed() {
        assert_the_same_tree(true).await;
    }

    #[tokio::test]
    async fn store_the_same_tree_with_the_root_open() {
        assert_the_same_tree(false).await;
    }

    #[tokio::test]
    async fn each_opens_the_other_with_the_root_sealed() {
        assert_each_opens_the_other(true).await;
    }

    #[tokio::test]
    async fn each_opens_the_other_with_the_root_open() {
        assert_each_opens_the_other(false).await;
    }
}

/// Each query gives the term that the tree route sends for it, under a
/// cipher with a fixed seed. A query of containment lists its selectors in
/// an order drawn from the seed, so the two routes list them in one order.
#[cfg(feature = "test-support")]
mod given_a_query {
    use super::*;
    use common::deterministic_cipher;
    use stack_encrypt::index::json::{JsonLeafQuery, JsonPath, JsonQuery};
    use stack_encrypt::index::RangeQuery;
    use stack_encrypt::output::EncryptedQuery;
    use stack_encrypt::{op, CipherText, StackCipherText};

    const SEED: [u8; 32] = [0x5b; 32];

    /// The profiles of the customers: a labelled path, and `$.age` ordered.
    macro_rules! profiles {
        () => {
            json_tree()
                .ordered([JsonPath::parse("$.age").expect("`$.age` is a path")])
                .of::<Value>()
                .path(label(segment!("customers")))
                .path(label(segment!("profile")))
        };
    }

    /// The node under `json` of the tree of a query.
    fn json_node(tree: &StackCipherText) -> &StackCipherText {
        let CipherText::Map(outputs) = tree else {
            panic!("expected a map of outputs, got: {tree:?}");
        };
        outputs
            .iter()
            .find_map(|(key, node)| (key == "json").then_some(node))
            .unwrap_or_else(|| panic!("expected a node under `json`, got: {tree:?}"))
    }

    /// The bytes of the term under `json` of the tree of a query.
    fn tree_term(tree: &StackCipherText) -> Vec<u8> {
        match json_node(tree) {
            CipherText::Term(term) => term.as_bytes().to_vec(),
            other => panic!("expected a term under `json`, got: {other:?}"),
        }
    }

    /// The JSON text of a term of the typed route.
    fn typed_term(term: &impl serde::Serialize) -> Vec<u8> {
        serde_json::to_vec(term).expect("a query term is written")
    }

    /// The tree and the typed output of the query `Op` of `value`, each by
    /// a new cipher of the seed.
    macro_rules! both {
        ($op:ty, $value:expr) => {{
            let cipher = deterministic_cipher(SEED).await;
            let tree = profiles!()
                .query::<$op>()
                .encrypt($value, &cipher.default_keyset())
                .await
                .expect("the tree route should derive the query");
            let cipher = deterministic_cipher(SEED).await;
            let typed = profiles!()
                .query::<$op>()
                .encrypt($value, &cipher.default_keyset())
                .typed()
                .await
                .expect("the typed route should derive the query");
            (tree, typed)
        }};
    }

    /// Asserts that the one term of `typed` is the term of `tree`, and that
    /// `typed` has the labelled path.
    fn assert_the_tree_term<TERM>(tree: &StackCipherText, typed: EncryptedQuery<HList![TERM]>)
    where
        TERM: serde::Serialize,
    {
        let (path, HCons(term, HNil)) = typed.into_parts();
        assert_eq!(
            texts(&path),
            ["customers", "profile"],
            "the query should have the labelled path"
        );
        assert_eq!(
            typed_term(&term),
            tree_term(tree),
            "the typed term should be the term of the tree route"
        );
    }

    #[tokio::test]
    async fn contains_gives_the_json_query_of_the_tree_route() {
        let (tree, typed): (_, EncryptedQuery<HList![JsonQuery]>) =
            both!(op::Contains, json!({"tags": ["staff"]}));

        assert_the_tree_term(&tree, typed);
    }

    #[tokio::test]
    async fn contained_by_gives_the_json_query_of_the_tree_route() {
        let (tree, typed): (_, EncryptedQuery<HList![JsonQuery]>) =
            both!(op::ContainedBy, JsonPlaintext::from(profile()));

        assert_the_tree_term(&tree, typed);
    }

    #[tokio::test]
    async fn equality_at_a_path_gives_the_json_query_of_the_tree_route() {
        let (tree, typed): (_, EncryptedQuery<HList![JsonQuery]>) =
            both!(op::AtPath<op::Eq>, ("$.name", "Ada"));

        assert_the_tree_term(&tree, typed);
    }

    #[tokio::test]
    async fn a_json_null_at_a_path_gives_the_json_query_of_the_tree_route() {
        let (tree, typed): (_, EncryptedQuery<HList![JsonQuery]>) =
            both!(op::AtPath<op::Eq>, ("$.address.zip", ()));

        assert_the_tree_term(&tree, typed);
    }

    #[tokio::test]
    async fn less_than_at_a_path_gives_the_leaf_query_of_the_tree_route() {
        let (tree, typed): (_, EncryptedQuery<HList![JsonLeafQuery]>) =
            both!(op::AtPath<op::Lt>, ("$.age", 40));

        assert_the_tree_term(&tree, typed);
    }

    #[tokio::test]
    async fn at_most_at_a_path_gives_the_leaf_query_of_the_tree_route() {
        let (tree, typed): (_, EncryptedQuery<HList![JsonLeafQuery]>) =
            both!(op::AtPath<op::Lte>, ("$.age", 40));

        assert_the_tree_term(&tree, typed);
    }

    #[tokio::test]
    async fn greater_than_at_a_path_gives_the_leaf_query_of_the_tree_route() {
        let (tree, typed): (_, EncryptedQuery<HList![JsonLeafQuery]>) =
            both!(op::AtPath<op::Gt>, ("$.age", 30));

        assert_the_tree_term(&tree, typed);
    }

    #[tokio::test]
    async fn at_least_at_a_path_gives_the_leaf_query_of_the_tree_route() {
        let (tree, typed): (_, EncryptedQuery<HList![JsonLeafQuery]>) =
            both!(op::AtPath<op::Gte>, ("$.age", 30));

        assert_the_tree_term(&tree, typed);
    }

    #[tokio::test]
    async fn a_range_at_a_path_gives_one_range_of_the_two_leaf_queries_of_the_tree_route() {
        let (tree, typed): (_, EncryptedQuery<HList![RangeQuery<JsonLeafQuery>]>) =
            both!(op::AtPath<op::Between>, ("$.age", (30, 40)));

        let (path, HCons(range, HNil)) = typed.into_parts();
        let CipherText::Sequence(bounds) = json_node(&tree) else {
            panic!("expected a sequence of two bounds, got: {tree:?}");
        };
        let tree_bounds: Vec<Vec<u8>> = bounds
            .iter()
            .map(|bound| match bound {
                CipherText::Term(term) => term.as_bytes().to_vec(),
                other => panic!("expected a term, got: {other:?}"),
            })
            .collect();
        let (low, high) = range.into_bounds();
        assert_eq!(
            texts(&path),
            ["customers", "profile"],
            "the query should have the labelled path"
        );
        assert_eq!(
            [typed_term(&low), typed_term(&high)],
            tree_bounds.as_slice(),
            "the two leaf queries should be the two bounds of the tree route, low first"
        );
    }

    #[tokio::test]
    async fn refuses_an_ordering_at_a_path_that_is_not_ordered_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;

        let refused = profiles!()
            .query::<op::AtPath<op::Gt>>()
            .encrypt(("$.name", "Ada"), &cipher.default_keyset())
            .typed()
            .await;

        assert!(
            matches!(
                refused,
                Err(Error::Term(
                    stack_encrypt::index::TermError::JsonPathNotOrdered
                ))
            ),
            "an ordering at a path that is not ordered should be refused, got: {:?}",
            refused.err()
        );
        assert_eq!(generate_calls(&sent), 0, "no key should be requested");
    }
}
