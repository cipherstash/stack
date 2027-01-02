//! The EQL v4 type of a JSON document, built from the typed output of a
//! `json_tree()` declaration, and opened by that declaration.
//!
//! `transcode` builds a [`JsonTreeDocument`] from the output. The labelled
//! path is `i`: the table, then the column. Each other label is in `l`.
//! `into_output` gives the output back for `decrypt_typed`.
//!
//! Under a cipher with a fixed seed, the declaration stores the JSON of the
//! older target, apart from the ciphertext of each entry. Each ciphertext
//! has a random nonce. Each route opens the document of the other.
//!
//! The live test in PostgreSQL is in `json_tree.rs`.

mod common;

use eql_bindings::encryption::{IntoOutput as _, OutputError};
use eql_bindings::v4::json_tree::{JsonTree, JsonTreeDocument};
use eql_bindings::Identifier;
use serde_json::{json, Value};
use stack_encrypt::context::{label, TenantId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::index::json::{JsonOptions, JsonPath, JsonPlaintext};
use stack_encrypt::output::Reader as _;
use stack_encrypt::{segment, DecryptFrom as _, Error, NonEmpty, StackCipher};
use stack_kms::DeterministicSource;

/// The document that each test seals.
fn profile() -> Value {
    json!({
        "name": "Ada",
        "age": 35,
        "tags": ["admin", "staff"],
        "address": {"city": "London", "zip": null},
    })
}

/// The path with an order term.
const ORDERED: &str = "$.age";

/// The cipher of the tests that count key requests.
type Cipher = StackCipher<common::RecordingKeySource>;

/// What the key source of the tests has been asked for.
type Calls = std::sync::Arc<std::sync::Mutex<common::Calls>>;

/// The declaration of the column `users`, `profile`, with [`ORDERED`]
/// ordered. Each segment of the path is a label. With no argument, the
/// root is sealed.
macro_rules! users_profile {
    () => {
        users_profile!(true)
    };
    ($sealed_root:expr) => {{
        let declaration =
            json_tree().ordered([JsonPath::parse(ORDERED).expect("`$.age` is a path")]);
        let declaration = if $sealed_root {
            declaration
        } else {
            declaration.unsealed_root()
        };
        declaration
            .of::<Value>()
            .path(label(segment!("users")))
            .path(label(segment!("profile")))
    }};
}

/// The declaration of [`users_profile!`] in the partition of tenant 42.
/// The partition is a label.
macro_rules! tenant_profile {
    () => {
        users_profile!().partition(label(TenantId(42u64)))
    };
}

/// The column `users`, `profile`, as the older target takes it.
fn users_profile() -> NonEmpty<Identifier> {
    Identifier::for_column("users", "profile").expect("a column")
}

/// The options of [`users_profile!`], as the older target takes them.
fn options(sealed_root: bool) -> JsonOptions {
    JsonOptions {
        sealed_root,
        ..JsonOptions::default()
            .ordering([ORDERED])
            .expect("`$.age` is a path")
    }
}

/// [`profile`], stored by [`users_profile!`].
async fn declared<K>(cipher: &StackCipher<K>, sealed_root: bool) -> JsonTreeDocument
where
    K: stack_kms::DataKeySource + stack_kms::IndexKeySource + Send + Sync + 'static,
{
    users_profile!(sealed_root)
        .encrypt(profile(), &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the document")
        .transcode()
        .expect("a JsonTreeDocument")
}

/// [`profile`], stored by [`tenant_profile!`].
async fn tenant_declared(cipher: &Cipher) -> JsonTreeDocument {
    tenant_profile!()
        .encrypt(profile(), &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the document")
        .transcode()
        .expect("a JsonTreeDocument")
}

/// [`profile`], as the older target stores it in the column `users`,
/// `profile`.
async fn older<K>(cipher: &StackCipher<K>, sealed_root: bool) -> JsonTreeDocument
where
    K: stack_kms::DataKeySource + stack_kms::IndexKeySource + Send + Sync + 'static,
{
    cipher
        .default_keyset()
        .run(
            JsonTree::new(options(sealed_root)).encryption(),
            &profile(),
            users_profile(),
        )
        .await
        .expect("the older target should seal the document")
}

/// The number of data keys that the key source has been asked for.
fn keys_requested(calls: &Calls) -> usize {
    let calls = calls.lock().expect("the lock");
    calls.generate.len() + calls.retrieve.len()
}

/// The keys of `stored`, in the order of its JSON.
fn keys(stored: &JsonTreeDocument) -> Vec<String> {
    serde_json::to_value(stored)
        .expect("a document is JSON")
        .as_object()
        .expect("a document is an object")
        .keys()
        .cloned()
        .collect()
}

mod given_the_two_routes {
    use super::*;

    const SEED: [u8; 32] = [0x4a; 32];

    /// A new cipher of the seed. The keys, and the order of the entries,
    /// are drawn from it.
    async fn seeded() -> StackCipher<DeterministicSource> {
        StackCipher::builder()
            .kms(DeterministicSource::new(SEED))
            .json_seed(SEED)
            .init()
            .await
            .expect("a cipher of the seed")
    }

    /// `stored` as JSON, with no ciphertext `c` in any entry. The root
    /// entry and each leaf have one.
    fn without_ciphertexts(stored: &JsonTreeDocument) -> Value {
        let mut value = serde_json::to_value(stored).expect("a document is JSON");
        for entry in value["sv"].as_array_mut().expect("`sv` is an array") {
            let _ = entry
                .as_object_mut()
                .expect("an entry is an object")
                .remove("c");
        }
        value
    }

    async fn assert_the_json_of_the_older_target(sealed_root: bool) {
        let typed = declared(&seeded().await, sealed_root).await;
        let older = older(&seeded().await, sealed_root).await;

        assert_eq!(
            without_ciphertexts(&typed),
            without_ciphertexts(&older),
            "the two routes should store the same `v`, `i`, `h`, `sv`, and `q`, but for each `c`"
        );
    }

    async fn assert_each_opens_the_other(sealed_root: bool) {
        let cipher = seeded().await;
        let typed = declared(&cipher, sealed_root).await;
        let older = older(&cipher, sealed_root).await;

        let typed_by_the_older = JsonPlaintext::decrypt_from(typed, &cipher)
            .await
            .expect("the older target should open the document of the declaration");
        let older_by_the_typed: Value = users_profile!(sealed_root)
            .decrypt_typed(
                older.into_output().expect("the output of a document"),
                &cipher,
            )
            .await
            .expect("the declaration should open the document of the older target");

        assert_eq!(
            (typed_by_the_older.value(), &older_by_the_typed),
            (&profile(), &profile()),
            "each route should open the document of the other"
        );
    }

    #[tokio::test]
    async fn store_the_json_of_the_older_target_with_the_root_sealed() {
        assert_the_json_of_the_older_target(true).await;
    }

    #[tokio::test]
    async fn store_the_json_of_the_older_target_with_the_root_open() {
        assert_the_json_of_the_older_target(false).await;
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

mod given_a_declaration_with_no_label_but_its_path {
    use super::*;

    #[tokio::test]
    async fn stores_no_l() {
        let (cipher, _) = common::cipher().await;

        let stored = declared(&cipher, true).await;

        assert_eq!(
            keys(&stored),
            ["h", "i", "q", "sv", "v"],
            "a document with no label should have no key `l`"
        );
    }

    #[tokio::test]
    async fn stores_the_column_in_i() {
        let (cipher, _) = common::cipher().await;

        let stored = declared(&cipher, true).await;

        assert_eq!(
            stored.i,
            Identifier {
                t: "users".to_owned(),
                c: "profile".to_owned()
            },
            "`i` should be the table and the column"
        );
    }

    #[tokio::test]
    async fn is_stored_by_encrypt_with_and_opened_by_decrypt_with() {
        let (cipher, _) = common::cipher().await;

        let stored: JsonTreeDocument = cipher
            .default_keyset()
            .encrypt_with(users_profile!(), profile())
            .await
            .expect("encrypt_with should store the document");
        let opened: Value = cipher
            .decrypt_with(users_profile!(), stored)
            .await
            .expect("decrypt_with should open the document");

        assert_eq!(opened, profile(), "the document should open to the profile");
    }
}

mod given_a_declaration_with_a_labelled_partition {
    use super::*;

    #[tokio::test]
    async fn stores_the_tenant_in_l() {
        let (cipher, _) = common::cipher().await;

        let stored = tenant_declared(&cipher).await;

        assert_eq!(
            serde_json::to_value(&stored).expect("a document is JSON")["l"],
            json!({"tenant_id": 42}),
            "`l` should have the tenant"
        );
    }

    #[tokio::test]
    async fn is_opened_by_the_declaration() {
        let (cipher, _) = common::cipher().await;
        let stored = tenant_declared(&cipher).await;

        let opened: Value = tenant_profile!()
            .decrypt_typed(stored.into_output().expect("the output"), &cipher)
            .await
            .expect("the declaration should open its document");

        assert_eq!(opened, profile(), "the document should open to the profile");
    }

    #[tokio::test]
    async fn is_refused_by_a_declaration_of_another_tenant_before_any_key_request() {
        let (cipher, calls) = common::cipher().await;
        let stored = tenant_declared(&cipher).await;
        let before = keys_requested(&calls);

        let refused: Result<Value, _> = users_profile!()
            .partition(label(TenantId(7u64)))
            .decrypt_typed(stored.into_output().expect("the output"), &cipher)
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the document of another tenant should be refused, got: {refused:?}"
        );
        assert_eq!(
            keys_requested(&calls) - before,
            0,
            "no key should be requested"
        );
    }
}

mod given_a_stored_document_of_another_column {
    use super::*;

    #[tokio::test]
    async fn refuses_it_before_any_key_request() {
        let (cipher, calls) = common::cipher().await;
        let mut stored = declared(&cipher, true).await;
        stored.i.c = "bio".to_owned();
        let before = keys_requested(&calls);

        let refused: Result<Value, _> = users_profile!()
            .decrypt_typed(stored.into_output().expect("the output"), &cipher)
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a document of another column should be refused, got: {refused:?}"
        );
        assert_eq!(
            keys_requested(&calls) - before,
            0,
            "no key should be requested"
        );
    }
}

mod given_a_path_that_is_not_a_table_and_a_column {
    use super::*;

    #[tokio::test]
    async fn refuses_a_path_of_one_label() {
        let (cipher, _) = common::cipher().await;
        let output = json_tree()
            .of::<Value>()
            .path(label(segment!("profile")))
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the document");

        let refused = output.transcode::<JsonTreeDocument>();

        assert!(
            matches!(refused, Err(OutputError::PathLength { segments: 1 })),
            "a path of one label should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_path_of_three_labels() {
        let (cipher, _) = common::cipher().await;
        let output = json_tree()
            .of::<Value>()
            .path(label(segment!("public")))
            .path(label(segment!("users")))
            .path(label(segment!("profile")))
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the document");

        let refused = output.transcode::<JsonTreeDocument>();

        assert!(
            matches!(refused, Err(OutputError::PathLength { segments: 3 })),
            "a path of three labels should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_column_of_more_than_63_bytes() {
        let (cipher, _) = common::cipher().await;
        let output = json_tree()
            .of::<Value>()
            .path(label(segment!("users")))
            .path(label(segment!(
                "profile_of_the_user_with_a_name_that_is_longer_than_a_postgres_name"
            )))
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the document");

        let refused = output.transcode::<JsonTreeDocument>();

        assert!(
            matches!(refused, Err(OutputError::Column(_))),
            "a column of more than 63 bytes should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_path_that_is_not_a_label() {
        let (cipher, _) = common::cipher().await;
        let output = json_tree()
            .of::<Value>()
            .path(segment!("users"))
            .path(segment!("profile"))
            .encrypt(profile(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the document");

        let refused = output.transcode::<JsonTreeDocument>();

        assert!(
            matches!(refused, Err(OutputError::NoPath)),
            "a path with no label should be refused, got: {refused:?}"
        );
    }
}
