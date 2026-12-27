//! A JSON document in a declaration: `json_tree()`, the JSON tree.
//!
//! | Declaration | Its outputs | The context of the selectors | The context of the entries |
//! |---|---|---|---|
//! | `json_tree().path(customers).path(profile)` | `json` | `customers/profile` | `customers/profile` |
//! | The same with `.partition(TenantId(t))` | `json` | `(customers/profile, (tenant_id, t))` | The same |
//! | The same with `.bind(UniqueId(u))` too | `json` | `(customers/profile, (tenant_id, t))` | `((customers/profile, (tenant_id, t)), (unique_id, u))` |
//! | The same, with the path a label | `json`, then `path` | `customers/profile` | `customers/profile` |
//!
//! The stored document is the document that the older code stores for the
//! same keyset, context, options, and document. A cipher with a fixed seed
//! makes everything but each entry's ciphertext the same in both. Each
//! ciphertext has a random nonce, so the tests open it both ways instead.
//!
//! An absent value is a `None`, or a null from a language binding. At the
//! root, it stores no document. A document that is the JSON `null` is
//! stored.
//!
//! At the top of a call, the declaration takes a `serde_json::Value`, a
//! `JsonPlaintext`, or a struct or a map inside `AsJson`.

mod common;

use common::{recording_cipher, stack_cipher};
use recipher_aead::plaintext::{
    AnySink, Int, Logical, MapSink as _, Physical, SeqSink as _, TakesMap, TakesSeq as _,
};
use recipher_aead::EncryptMap as _;
use serde_json::{json, Value};
use stack_encrypt::context::{label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, json_tree, record, sequence, Declaration as _, EncryptionDeclaration,
    Encrypts, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::{self, Reason, Step};
use stack_encrypt::index::json::{JsonOptions, JsonPath, JsonPlaintext, JsonTree};
use stack_encrypt::index::TermError;
use stack_encrypt::{
    segment, AsJson, CipherText, Decrypt, Encrypt, EncryptNull, Error, KeysetCipher,
    StackCipherText, Term,
};
use zeroize::Zeroize;

/// The document that most tests seal.
fn profile() -> Value {
    json!({
        "name": "Ada",
        "age": 35,
        "tags": ["admin", "staff"],
        "address": {"city": "London", "zip": null},
        "active": true,
    })
}

/// The location, the row, and the cause of `refused`, when the document was
/// refused in the walk. `None` for every other error.
fn index_refused(refused: Option<Error>) -> Option<(Vec<Step>, Option<usize>, TermError)> {
    match refused {
        Some(Error::Input(refusal)) => match *refusal {
            refusal::Error::IndexRefused {
                location,
                row,
                cause,
                ..
            } => Some((location.steps().to_vec(), row, cause)),
            _ => None,
        },
        _ => None,
    }
}

/// The path `$.age`.
fn age() -> JsonPath {
    JsonPath::parse("$.age").expect("`$.age` is a path")
}

/// The options that order `$.age`, as the older code takes them.
fn age_ordered() -> JsonOptions {
    JsonOptions::new()
        .ordering(["$.age"])
        .expect("`$.age` is a path that can be ordered")
}

/// The declaration of a JSON tree with `options`, built from its methods.
fn json_tree_with(options: &JsonOptions) -> JsonTree {
    let declaration = json_tree().ordered(options.ordered.iter().cloned());
    if options.sealed_root {
        declaration
    } else {
        declaration.unsealed_root()
    }
}

/// The key of each output of `encrypted`, in order.
fn keys(encrypted: &StackCipherText) -> Vec<String> {
    match encrypted {
        CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.clone()).collect(),
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// The outputs of `declaration` for `value`.
async fn stored<D, V, K>(keyset: &KeysetCipher<'_, K>, declaration: D, value: V) -> StackCipherText
where
    D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<V>,
    K: 'static + stack_kms::DataKeySource + stack_kms::IndexKeySource + Send + Sync,
{
    declaration
        .encrypt(value, keyset)
        .await
        .expect("the document should be sealed")
}

/// How many data keys the cipher was asked to generate.
fn keys_requested(sent: &std::sync::Mutex<common::SentDescriptors>) -> usize {
    sent.lock().expect("lock").generated().len()
}

/// The reason and the location of a refused input, or `None` when there was
/// no error.
///
/// # Panics
///
/// On an error that is not a refused input, or a refusal with no reason.
/// So `None` means that the call succeeded, and nothing else.
fn refusal(refused: Option<Error>) -> Option<(Reason, Vec<String>)> {
    match refused {
        None => None,
        Some(Error::Input(refusal)) => Some((
            refusal
                .reason()
                .expect("a refused input should have a reason"),
            refusal
                .location()
                .map(|location| {
                    location
                        .steps()
                        .iter()
                        .map(|step| format!("{step:?}"))
                        .collect()
                })
                .unwrap_or_default(),
        )),
        Some(other) => panic!("expected a refused input, got: {other:?}"),
    }
}

/// A date: a scalar that JSON has no kind for. The walk gives it with the
/// logical type of a date.
struct Born;

impl Encrypt for Born {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(Some(Logical::Date), Physical::Int(Int::I32(19_000)))
    }
}

impl Encrypt for &Born {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        Born.visit(sink)
    }
}

impl EncryptNull for Born {}

/// A person, as a struct: the struct form of [`profile`].
#[derive(Encrypt)]
struct Profile {
    name: String,
    age: u32,
    tags: Vec<String>,
    address: Address,
    active: bool,
}

#[derive(Encrypt)]
struct Address {
    city: String,
    zip: Option<String>,
}

fn ada() -> Profile {
    Profile {
        name: "Ada".to_owned(),
        age: 35,
        tags: vec!["admin".to_owned(), "staff".to_owned()],
        address: Address {
            city: "London".to_owned(),
            zip: None,
        },
        active: true,
    }
}

/// A user with a profile, as a record.
#[derive(Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
    profile: JsonPlaintext,
}

/// A user whose profile can be absent.
#[derive(Encrypt, Decrypt, Zeroize)]
struct MaybeUser {
    email: String,
    profile: Option<JsonPlaintext>,
}

/// A person with a date in it: a document that the JSON tree refuses.
#[derive(Encrypt)]
struct Dated {
    name: String,
    born: Born,
}

/// A user whose profile has a date in it.
#[derive(Encrypt)]
struct DatedUser {
    email: String,
    profile: Dated,
}

/// The most levels of arrays and objects that a document can nest.
const MAX_LEVELS: usize = 127;

/// Objects nested `.0` levels deep: `{"a": {"a": .. 1 ..}}`. The walk
/// recurses once for each level, as for a type that contains itself. So
/// its depth is known only when the code runs.
struct Nested(usize);

impl Encrypt for Nested {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            0 => sink.scalar(None, Physical::Int(Int::U8(1))),
            _ => self.visit_map(sink),
        }
    }
}

impl Encrypt for &Nested {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        Nested(self.0).visit(sink)
    }
}

impl EncryptNull for Nested {}

impl recipher_aead::EncryptMap for Nested {
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(1))?;
        Nested(self.0.saturating_sub(1)).visit(map.entry("a")?)?;
        map.end()
    }
}

/// JavaScript's `undefined`, as a language binding gives it.
struct Undefined;

impl Encrypt for Undefined {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(Some(Logical::Undefined), Physical::Null)
    }
}

impl Encrypt for &Undefined {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        Undefined.visit(sink)
    }
}

impl EncryptNull for Undefined {}

/// A value whose walk drops the sink of a child and puts nothing in its
/// place: a bug in a hand-written walk.
enum DropsAChild {
    /// Drops the sink of the member `a`.
    Member,
    /// Drops the sink of the first element of `items`.
    Element,
}

impl Encrypt for DropsAChild {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_map(sink)
    }
}

impl EncryptNull for DropsAChild {}

impl recipher_aead::EncryptMap for DropsAChild {
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(1))?;
        match self {
            Self::Member => drop(map.entry("a")?),
            Self::Element => {
                let mut items = map.entry("items")?.seq(Some(2))?;
                drop(items.element()?);
                1u16.visit(items.element()?)?;
                items.end()?;
            }
        }
        map.end()
    }
}

/// Objects nested `.0` levels deep, with an array at the bottom: a
/// hand-written walk. Each object says that it has `usize::MAX` members,
/// and the array says that it has `usize::MAX` elements. Each gives one. A
/// length that a walk gives is only a hint.
struct ClaimsALongArray(usize);

impl Encrypt for ClaimsALongArray {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            0 => {
                let mut items = sink.seq(Some(usize::MAX))?;
                1u16.visit(items.element()?)?;
                items.end()
            }
            _ => self.visit_map(sink),
        }
    }
}

impl EncryptNull for ClaimsALongArray {}

impl recipher_aead::EncryptMap for ClaimsALongArray {
    fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(usize::MAX))?;
        ClaimsALongArray(self.0.saturating_sub(1)).visit(map.entry("a")?)?;
        map.end()
    }
}

mod given_a_document_at_the_top_of_a_call {
    use super::*;

    #[tokio::test]
    async fn stores_one_term_under_json() {
        let cipher = stack_cipher().await;

        let encrypted = stored(
            &cipher.default_keyset(),
            json_tree().path(segment!("customers")),
            JsonPlaintext::from(profile()),
        )
        .await;

        assert_eq!(
            keys(&encrypted),
            ["json"],
            "a document should have one output, under `json`"
        );
    }

    #[tokio::test]
    async fn encrypts_a_serde_json_value_and_decrypts_into_one() {
        let cipher = stack_cipher().await;
        let declaration = json_tree()
            .ordered([age()])
            .path(segment!("customers"))
            .path(segment!("profile"));
        let encrypted = stored(&cipher.default_keyset(), declaration.clone(), profile()).await;

        let opened: Value = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(opened, profile(), "the whole document should open");
    }

    #[tokio::test]
    async fn decrypts_into_an_option_of_a_serde_json_value() {
        let cipher = stack_cipher().await;
        let declaration = json_tree().path(segment!("customers"));
        let encrypted = stored(&cipher.default_keyset(), declaration.clone(), profile()).await;

        let opened: Option<Value> = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(
            opened,
            Some(profile()),
            "the document should open as `Some`"
        );
    }

    #[tokio::test]
    async fn stores_a_serde_json_value_that_is_the_json_null() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = json_tree().path(segment!("customers"));

        let encrypted = stored(&cipher.default_keyset(), declaration.clone(), Value::Null).await;
        let shape = (keys(&encrypted), keys_requested(&sent));
        let opened: Option<Value> = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(
            (shape, opened),
            ((vec!["json".to_owned()], 1), Some(Value::Null)),
            "the JSON `null` should be a document, stored under `json` with a key"
        );
    }

    /// `None` at the top of a call is an absent value, as at the root of a
    /// field: no `json` output, and no key.
    #[tokio::test]
    async fn stores_no_document_for_none() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = json_tree().path(segment!("customers"));

        let encrypted = stored(&cipher.default_keyset(), declaration.clone(), None::<Value>).await;
        let shape = (keys(&encrypted), keys_requested(&sent));
        let opened: Option<Value> = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(
            (shape, opened),
            ((Vec::<String>::new(), 0), None),
            "`None` should store no document, request no key, and open as `None`"
        );
    }

    /// The label of the path is still written for `None`, as for a null
    /// in a field.
    #[tokio::test]
    async fn writes_the_label_for_none() {
        let cipher = stack_cipher().await;

        let encrypted = stored(
            &cipher.default_keyset(),
            json_tree().path(label(segment!("customers"))),
            None::<JsonPlaintext>,
        )
        .await;

        assert_eq!(
            keys(&encrypted),
            ["path"],
            "`None` should have the label, and no document"
        );
    }

    #[tokio::test]
    async fn stores_some_as_the_value_inside() {
        let cipher = stack_cipher().await;
        let declaration = json_tree().path(segment!("customers"));
        let encrypted = stored(
            &cipher.default_keyset(),
            declaration.clone(),
            Some(AsJson(ada())),
        )
        .await;

        let opened: Value = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(opened, profile(), "`Some` should store the value inside");
    }

    /// `None` is refused under options that the document cannot use, as a
    /// null in a field is.
    #[tokio::test]
    async fn refuses_none_under_options_that_it_cannot_use() {
        let (cipher, sent) = recording_cipher().await;

        let refused = json_tree()
            .ordered([JsonPath::parse("$.tags[0]").expect("a path")])
            .path(segment!("customers"))
            .encrypt(None::<Value>, &cipher.default_keyset())
            .await
            .err();

        assert!(
            matches!(
                index_refused(refused),
                Some((location, None, TermError::JsonOrderingAtPosition)) if location.is_empty()
            ),
            "`None` should be refused for options that order a position"
        );
        assert_eq!(keys_requested(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn decrypts_the_whole_document() {
        let cipher = stack_cipher().await;
        let declaration = json_tree()
            .ordered([age()])
            .path(segment!("customers"))
            .path(segment!("profile"));
        let encrypted = stored(
            &cipher.default_keyset(),
            declaration.clone(),
            JsonPlaintext::from(profile()),
        )
        .await;

        let opened: JsonPlaintext = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(opened.value(), &profile(), "the whole document should open");
    }

    #[tokio::test]
    async fn decrypts_into_the_json_text() {
        let cipher = stack_cipher().await;
        let declaration = json_tree().path(segment!("customers"));
        let encrypted = stored(
            &cipher.default_keyset(),
            declaration.clone(),
            JsonPlaintext::from(json!({"b": [1, 2.5, null], "a": "é"})),
        )
        .await;

        let opened: String = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(
            opened, r#"{"a":"é","b":[1,2.5,null]}"#,
            "a `String` should be the JSON text of the document"
        );
    }

    #[tokio::test]
    async fn decrypts_a_document_with_the_root_open() {
        let cipher = stack_cipher().await;
        let declaration = json_tree().unsealed_root().path(segment!("customers"));
        let encrypted = stored(
            &cipher.default_keyset(),
            declaration.clone(),
            JsonPlaintext::from(profile()),
        )
        .await;

        let opened: JsonPlaintext = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(opened.value(), &profile(), "the whole document should open");
    }

    #[tokio::test]
    async fn walks_a_struct_into_the_document() {
        let cipher = stack_cipher().await;
        let declaration = json_tree().path(segment!("customers"));
        let encrypted = stored(&cipher.default_keyset(), declaration.clone(), AsJson(ada())).await;

        let opened: JsonPlaintext = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(
            opened.value(),
            &profile(),
            "each field should be a member, and each sequence an array"
        );
    }

    #[tokio::test]
    async fn walks_a_map_into_the_document() {
        let cipher = stack_cipher().await;
        let declaration = json_tree().path(segment!("customers"));
        let map = std::collections::BTreeMap::from([("city", "London"), ("country", "UK")]);
        let encrypted = stored(&cipher.default_keyset(), declaration.clone(), AsJson(map)).await;

        let opened: JsonPlaintext = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(
            opened.value(),
            &json!({"city": "London", "country": "UK"}),
            "each entry of a map should be a member"
        );
    }

    #[tokio::test]
    async fn requests_one_data_key_for_the_document() {
        let (cipher, sent) = recording_cipher().await;

        let _ = stored(
            &cipher.default_keyset(),
            json_tree().path(segment!("customers")),
            JsonPlaintext::from(profile()),
        )
        .await;

        assert_eq!(
            keys_requested(&sent),
            1,
            "one data key should be requested for the whole document"
        );
    }

    #[tokio::test]
    async fn stores_a_document_that_is_the_json_null() {
        let (cipher, sent) = recording_cipher().await;

        let encrypted = stored(
            &cipher.default_keyset(),
            json_tree().path(segment!("customers")),
            JsonPlaintext::from(Value::Null),
        )
        .await;

        assert_eq!(
            (keys(&encrypted), keys_requested(&sent)),
            (vec!["json".to_owned()], 1),
            "a document that is the JSON `null` should be stored under `json`, with a key"
        );
    }

    #[tokio::test]
    async fn decrypts_a_document_that_is_the_json_null_into_the_json_null() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let declaration = json_tree().path(segment!("customers"));
        let sealed = || {
            stored(
                &keyset,
                declaration.clone(),
                JsonPlaintext::from(Value::Null),
            )
        };

        let opened: JsonPlaintext = declaration
            .clone()
            .decrypt(sealed().await, &cipher)
            .await
            .expect("the declaration should open what it sealed");
        let maybe: Option<JsonPlaintext> = declaration
            .clone()
            .decrypt(sealed().await, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(
            (opened.value(), maybe.as_ref().map(JsonPlaintext::value)),
            (&Value::Null, Some(&Value::Null)),
            "the JSON `null` should open as itself, and as `Some` of it in an `Option`"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_under_another_path() {
        let cipher = stack_cipher().await;
        let encrypted = stored(
            &cipher.default_keyset(),
            json_tree().path(segment!("customers")),
            JsonPlaintext::from(profile()),
        )
        .await;

        let opened: Result<JsonPlaintext, _> = json_tree()
            .path(segment!("suppliers"))
            .decrypt(encrypted, &cipher)
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "a document should not open under another context, got: {opened:?}"
        );
    }
}

mod given_a_context_with_a_label {
    use super::*;

    #[tokio::test]
    async fn writes_the_label_after_the_document() {
        let cipher = stack_cipher().await;

        let encrypted = stored(
            &cipher.default_keyset(),
            json_tree().path(label(segment!("customers"))),
            JsonPlaintext::from(profile()),
        )
        .await;

        assert_eq!(
            keys(&encrypted),
            ["json", "path"],
            "the label should follow the document"
        );
    }

    #[tokio::test]
    async fn decrypts_with_the_same_declaration() {
        let cipher = stack_cipher().await;
        let declaration = json_tree().path(label(segment!("customers")));
        let encrypted = stored(
            &cipher.default_keyset(),
            declaration.clone(),
            JsonPlaintext::from(profile()),
        )
        .await;

        let opened: JsonPlaintext = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(opened.value(), &profile(), "the whole document should open");
    }
}

mod given_a_partition_and_a_bind {
    use super::*;

    #[tokio::test]
    async fn requests_the_data_key_under_the_context_of_a_ciphertext() {
        let (cipher, sent) = recording_cipher().await;
        let _ = stored(
            &cipher.default_keyset(),
            json_tree()
                .path(segment!("customers"))
                .partition(TenantId(7u64))
                .bind(UniqueId(42u64)),
            JsonPlaintext::from(profile()),
        )
        .await;
        let _ = stored(
            &cipher.default_keyset(),
            stack_encrypt::encrypt::ciphertext()
                .path(segment!("customers"))
                .partition(TenantId(7u64))
                .bind(UniqueId(42u64)),
            "ada@example.com",
        )
        .await;

        let descriptors = sent.lock().expect("lock").generated();
        assert_eq!(descriptors.len(), 2, "each value should request one key");
        assert_eq!(
            descriptors.first(),
            descriptors.get(1),
            "the data key should be requested under the path, the partition, and the bind"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_with_another_bind() {
        let cipher = stack_cipher().await;
        let encrypted = stored(
            &cipher.default_keyset(),
            json_tree()
                .path(segment!("customers"))
                .partition(TenantId(7u64))
                .bind(UniqueId(42u64)),
            JsonPlaintext::from(profile()),
        )
        .await;

        let opened: Result<JsonPlaintext, _> = json_tree()
            .path(segment!("customers"))
            .partition(TenantId(7u64))
            .bind(UniqueId(43u64))
            .decrypt(encrypted, &cipher)
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "the entries should be sealed under the bind, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_with_another_partition() {
        let cipher = stack_cipher().await;
        let encrypted = stored(
            &cipher.default_keyset(),
            json_tree()
                .path(segment!("customers"))
                .partition(TenantId(7u64)),
            JsonPlaintext::from(profile()),
        )
        .await;

        let opened: Result<JsonPlaintext, _> = json_tree()
            .path(segment!("customers"))
            .partition(TenantId(8u64))
            .decrypt(encrypted, &cipher)
            .await;

        assert!(
            matches!(opened, Err(Error::Aead)),
            "the entries should be sealed under the partition, got: {opened:?}"
        );
    }
}

mod given_a_field_of_a_record {
    use super::*;

    /// A record of users, with a JSON document under `profile`.
    fn users(
    ) -> impl stack_encrypt::encrypt::EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
           + stack_encrypt::decrypt::DecryptionDeclaration<DecryptPartitions = (), DecryptBinds = ()>
           + Encrypts<User>
           + Encrypts<MaybeUser>
           + Encrypts<DatedUser>
           + stack_encrypt::decrypt::Decrypts<User>
           + stack_encrypt::decrypt::Decrypts<MaybeUser> {
        record()
            .path(segment!("users"))
            .field(
                "email",
                stack_encrypt::encrypt::ciphertext().path(segment!("email")),
            )
            .field("profile", json_tree().path(segment!("profile")))
    }

    #[tokio::test]
    async fn reads_a_parsed_document_as_the_document_that_it_contains() {
        let cipher = stack_cipher().await;
        let user = User {
            email: "ada@example.com".to_owned(),
            profile: JsonPlaintext::from(profile()),
        };
        let encrypted = stored(&cipher.default_keyset(), users(), user).await;

        let opened: User = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open what it sealed");

        assert_eq!(
            opened.profile.value(),
            &profile(),
            "the field should open the document, not its text"
        );
    }

    #[tokio::test]
    async fn stores_no_document_for_a_null() {
        let (cipher, sent) = recording_cipher().await;
        let user = MaybeUser {
            email: "ada@example.com".to_owned(),
            profile: None,
        };

        let encrypted = stored(&cipher.default_keyset(), users(), user).await;

        let CipherText::Map(fields) = &encrypted else {
            panic!("expected a record, got: {encrypted:?}");
        };
        let profile = fields
            .iter()
            .find_map(|(name, outputs)| (name == "profile").then_some(outputs))
            .expect("the record should have the field");
        assert_eq!(
            (keys(profile), keys_requested(&sent)),
            (Vec::<String>::new(), 1),
            "a null should have no `json` node, and only the email should request a key"
        );
    }

    #[tokio::test]
    async fn decrypts_a_null_into_none() {
        let cipher = stack_cipher().await;
        let user = MaybeUser {
            email: "ada@example.com".to_owned(),
            profile: None,
        };
        let encrypted = stored(&cipher.default_keyset(), users(), user).await;

        let opened: MaybeUser = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open what it sealed");

        assert!(opened.profile.is_none(), "a null should open as `None`");
    }

    #[tokio::test]
    async fn refuses_a_date_in_the_document_before_any_key() {
        let (cipher, sent) = recording_cipher().await;
        let user = DatedUser {
            email: "ada@example.com".to_owned(),
            profile: Dated {
                name: "Ada".to_owned(),
                born: Born,
            },
        };

        let refused = users().encrypt(user, &cipher.default_keyset()).await.err();

        assert_eq!(
            (refusal(refused), keys_requested(&sent)),
            (
                Some((Reason::FieldType, vec![format!("{:?}", step("profile"))])),
                0
            ),
            "a date should be refused at the location of the field, before any key"
        );
    }

    /// The step of the field `name`.
    fn step(name: &str) -> recipher_aead::plaintext::Step {
        recipher_aead::plaintext::Step::Key(name.to_owned())
    }

    #[tokio::test]
    async fn refuses_text_before_any_key_even_when_it_is_json_text() {
        #[derive(Encrypt)]
        struct TextUser {
            email: String,
            profile: String,
        }
        let (cipher, sent) = recording_cipher().await;
        let user = TextUser {
            email: "ada@example.com".to_owned(),
            profile: r#"{"name": "Ada"}"#.to_owned(),
        };
        let users = record()
            .path(segment!("users"))
            .field(
                "email",
                stack_encrypt::encrypt::ciphertext().path(segment!("email")),
            )
            .field("profile", json_tree().path(segment!("profile")));

        let refused = users.encrypt(user, &cipher.default_keyset()).await.err();

        assert_eq!(
            (refusal(refused), keys_requested(&sent)),
            (
                Some((Reason::FieldType, vec![format!("{:?}", step("profile"))])),
                0
            ),
            "a `String` at the root should be refused, not read as JSON text"
        );
    }

    #[tokio::test]
    async fn stores_a_parsed_null_as_a_document() {
        let (cipher, sent) = recording_cipher().await;
        let user = MaybeUser {
            email: "ada@example.com".to_owned(),
            profile: Some(JsonPlaintext::from(Value::Null)),
        };

        let encrypted = stored(&cipher.default_keyset(), users(), user).await;

        let CipherText::Map(fields) = &encrypted else {
            panic!("expected a record, got: {encrypted:?}");
        };
        let profile = fields
            .iter()
            .find_map(|(name, outputs)| (name == "profile").then_some(outputs))
            .expect("the record should have the field");
        assert_eq!(
            (keys(profile), keys_requested(&sent)),
            (vec!["json".to_owned()], 2),
            "a document that is a JSON null should be stored under `json`, with a key of its own"
        );
        let opened: MaybeUser = users()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open what it sealed");
        assert_eq!(
            opened.profile.as_ref().map(JsonPlaintext::value),
            Some(&Value::Null),
            "a document that is a JSON null should open as `Some(null)`, not `None`"
        );
    }

    /// A null from a language binding: a scalar with no logical type and
    /// the null of the walk.
    struct HostNull;

    impl Encrypt for HostNull {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            sink.scalar(None, Physical::Null)
        }
    }

    impl Encrypt for &HostNull {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            HostNull.visit(sink)
        }
    }

    impl EncryptNull for HostNull {}

    /// A user whose profile is a null from a language binding.
    #[derive(Encrypt)]
    struct HostUser {
        email: String,
        profile: HostNull,
    }

    #[tokio::test]
    async fn stores_no_document_for_a_null_from_a_language_binding() {
        let (cipher, sent) = recording_cipher().await;
        let users = record()
            .path(segment!("users"))
            .field(
                "email",
                stack_encrypt::encrypt::ciphertext().path(segment!("email")),
            )
            .field("profile", json_tree().path(segment!("profile")));
        let user = HostUser {
            email: "ada@example.com".to_owned(),
            profile: HostNull,
        };

        let encrypted = stored(&cipher.default_keyset(), users.clone(), user).await;

        let CipherText::Map(fields) = &encrypted else {
            panic!("expected a record, got: {encrypted:?}");
        };
        let profile = fields
            .iter()
            .find_map(|(name, outputs)| (name == "profile").then_some(outputs))
            .expect("the record should have the field");
        assert_eq!(
            (keys(profile), keys_requested(&sent)),
            (Vec::<String>::new(), 1),
            "a null from a language binding should have no `json` node, and request no key"
        );
        let opened: MaybeUser = users
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open what it sealed");
        assert!(
            opened.profile.is_none(),
            "a null from a language binding should open as `None`"
        );
    }

    #[tokio::test]
    async fn does_not_decrypt_an_absent_value_outside_an_option() {
        let cipher = stack_cipher().await;
        let user = MaybeUser {
            email: "ada@example.com".to_owned(),
            profile: None,
        };
        let encrypted = stored(&cipher.default_keyset(), users(), user).await;

        let opened: Result<User, _> = users().decrypt(encrypted, &cipher).await;

        assert!(
            matches!(opened, Err(Error::OpenedType { .. })),
            "an absent value should not open as a `JsonPlaintext`, got: {:?}",
            opened.err()
        );
    }

    /// A user whose profile nests `levels` levels deep.
    #[derive(Encrypt)]
    struct DeepUser {
        email: String,
        profile: Nested,
    }

    /// The outcome of sealing a user whose profile nests `levels` levels
    /// deep, and how many data keys were requested.
    async fn sealed_deep(levels: usize) -> (Result<StackCipherText, Error>, usize) {
        let (cipher, sent) = recording_cipher().await;
        let user = DeepUser {
            email: "ada@example.com".to_owned(),
            profile: Nested(levels),
        };

        let sealed = record()
            .path(segment!("users"))
            .field(
                "email",
                stack_encrypt::encrypt::ciphertext().path(segment!("email")),
            )
            .field("profile", json_tree().path(segment!("profile")))
            .encrypt(user, &cipher.default_keyset())
            .await;
        (sealed, keys_requested(&sent))
    }

    #[tokio::test]
    async fn takes_a_document_as_deep_as_it_can_nest() {
        let (sealed, requested) = sealed_deep(MAX_LEVELS).await;

        if let Err(error) = sealed {
            panic!("a document of {MAX_LEVELS} levels in a field should be sealed, got: {error:?}");
        }
        assert_eq!(
            requested, 2,
            "one data key for the email, one for the profile"
        );
    }

    #[tokio::test]
    async fn refuses_a_document_that_nests_too_deep_before_any_key() {
        let (sealed, requested) = sealed_deep(MAX_LEVELS + 1).await;

        assert_eq!(
            (refusal(sealed.err()), requested),
            (
                Some((Reason::Unframeable, vec![format!("{:?}", step("profile"))])),
                0
            ),
            "a document of {} levels in a field should be refused before any key",
            MAX_LEVELS + 1
        );
    }

    #[tokio::test]
    async fn refuses_a_json_plaintext_that_nests_too_deep_before_any_key() {
        let (cipher, sent) = recording_cipher().await;
        let user = User {
            email: "ada@example.com".to_owned(),
            profile: JsonPlaintext::from(common::nested_arrays(MAX_LEVELS + 1)),
        };

        let refused = users().encrypt(user, &cipher.default_keyset()).await.err();

        // The `JsonPlaintext` checks its own depth before the sink reads it.
        // An error of the value does not pass the sinks that name a location,
        // so the error names none.
        assert_eq!(
            (refusal(refused), keys_requested(&sent)),
            (Some((Reason::SourceFailed, Vec::new())), 0),
            "a `JsonPlaintext` of {} levels in a field should refuse itself, before any key",
            MAX_LEVELS + 1
        );
    }

    #[tokio::test]
    async fn refuses_a_json_plaintext_that_nests_too_deep_where_it_is() {
        #[derive(Encrypt)]
        struct Profile {
            settings: JsonPlaintext,
        }
        #[derive(Encrypt)]
        struct SettingsUser {
            email: String,
            profile: Profile,
        }
        let (cipher, sent) = recording_cipher().await;
        // 127 levels in the `JsonPlaintext`, under one object: 128 levels.
        let user = SettingsUser {
            email: "ada@example.com".to_owned(),
            profile: Profile {
                settings: JsonPlaintext::from(common::nested_arrays(MAX_LEVELS)),
            },
        };

        let refused = record()
            .path(segment!("users"))
            .field(
                "email",
                stack_encrypt::encrypt::ciphertext().path(segment!("email")),
            )
            .field("profile", json_tree().path(segment!("profile")))
            .encrypt(user, &cipher.default_keyset())
            .await
            .err();

        assert_eq!(
            (refusal(refused), keys_requested(&sent)),
            (
                Some((Reason::Unframeable, vec![format!("{:?}", step("profile"))])),
                0
            ),
            "the sink should refuse the document where it is, before any key"
        );
    }

    #[test]
    fn refuses_a_document_nested_far_past_any_stack() {
        common::on_a_small_stack(|| async {
            let (cipher, sent) = recording_cipher().await;
            sent.lock().expect("lock").index_loads = 0;
            // A keyset that no call has loaded. So a load of its index key
            // is counted.
            let keyset = cipher.keyset(stack_encrypt::kms::IdentifiedBy::Uuid(
                uuid::Uuid::from_u128(7),
            ));
            let user = User {
                email: "ada@example.com".to_owned(),
                profile: JsonPlaintext::from(common::nested_arrays(common::FAR_PAST_ANY_STACK)),
            };

            let refused = users().encrypt(user, &keyset).await.err();

            // The `JsonPlaintext` refuses itself: it checks its depth before
            // it writes its text.
            let loads = sent.lock().expect("lock").index_loads;
            assert_eq!(
                (
                    refusal(refused).map(|(reason, _)| reason),
                    loads,
                    keys_requested(&sent)
                ),
                (Some(Reason::SourceFailed), 0, 0),
                "the document should be refused before any key"
            );
        });
    }

    #[tokio::test]
    async fn refuses_undefined_in_the_document_before_any_key() {
        #[derive(Encrypt)]
        struct Profile {
            name: Undefined,
        }
        #[derive(Encrypt)]
        struct UndefinedUser {
            email: String,
            profile: Profile,
        }
        let (cipher, sent) = recording_cipher().await;
        let user = UndefinedUser {
            email: "ada@example.com".to_owned(),
            profile: Profile { name: Undefined },
        };

        let refused = record()
            .path(segment!("users"))
            .field(
                "email",
                stack_encrypt::encrypt::ciphertext().path(segment!("email")),
            )
            .field("profile", json_tree().path(segment!("profile")))
            .encrypt(user, &cipher.default_keyset())
            .await
            .err();

        assert_eq!(
            (refusal(refused), keys_requested(&sent)),
            (
                Some((Reason::Undefined, vec![format!("{:?}", step("profile"))])),
                0
            ),
            "`undefined` should be refused for itself, at the location of the field"
        );
    }
}

/// The locations where a parsed document can be in a value: each is the
/// document that it contains, nested where it is.
mod given_a_parsed_document_inside_a_value {
    use super::*;

    /// The document that `value` opens as, sealed at the top of a call
    /// inside `AsJson`.
    async fn opened<V>(value: V) -> Value
    where
        stack_encrypt::encrypt::Path<JsonTree, stack_encrypt::context::PathSegment>:
            Encrypts<AsJson<V>>,
    {
        let cipher = stack_cipher().await;
        let declaration = json_tree().path(segment!("customers"));
        let encrypted = stored(&cipher.default_keyset(), declaration.clone(), AsJson(value)).await;
        let opened: JsonPlaintext = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");
        opened.value().clone()
    }

    #[tokio::test]
    async fn nests_a_member_of_a_struct_as_the_document() {
        #[derive(Encrypt)]
        struct Customer {
            name: String,
            meta: JsonPlaintext,
        }
        let customer = Customer {
            name: "Ada".to_owned(),
            meta: JsonPlaintext::from(json!({"tier": "gold", "since": 2019})),
        };

        assert_eq!(
            opened(customer).await,
            json!({"name": "Ada", "meta": {"tier": "gold", "since": 2019}}),
            "a member should be the document that it contains, not its JSON text"
        );
    }

    #[tokio::test]
    async fn nests_an_entry_of_a_map_as_the_document() {
        let map = std::collections::BTreeMap::from([
            ("home", JsonPlaintext::from(json!({"city": "London"}))),
            ("work", JsonPlaintext::from(json!([1, 2]))),
        ]);

        assert_eq!(
            opened(map).await,
            json!({"home": {"city": "London"}, "work": [1, 2]}),
            "an entry should be the document that it contains"
        );
    }

    #[tokio::test]
    async fn nests_an_element_as_the_document() {
        #[derive(Encrypt)]
        struct Customer {
            orders: Vec<JsonPlaintext>,
        }
        let customer = Customer {
            orders: vec![
                JsonPlaintext::from(json!({"id": 1})),
                JsonPlaintext::from(json!(null)),
            ],
        };

        assert_eq!(
            opened(customer).await,
            json!({"orders": [{"id": 1}, null]}),
            "an element should be the document that it contains"
        );
    }

    #[tokio::test]
    async fn stores_text_below_the_root_as_a_string() {
        #[derive(Encrypt)]
        struct Note {
            text: String,
        }
        let note = Note {
            text: r#"{"a": 1}"#.to_owned(),
        };

        assert_eq!(
            opened(note).await,
            json!({"text": r#"{"a": 1}"#}),
            "text below the root should be a JSON string, not JSON text"
        );
    }
}

/// The values that a document refuses at the top of a call. Each is
/// refused in the walk, before any key.
mod given_a_value_that_the_document_refuses {
    use super::*;

    /// The refusal of `value` at the top of a call, inside `AsJson`, and
    /// how many keys were requested.
    async fn refused<V>(value: V) -> (Option<(Reason, Vec<String>)>, usize)
    where
        stack_encrypt::encrypt::Path<JsonTree, stack_encrypt::context::PathSegment>:
            Encrypts<AsJson<V>>,
    {
        let (cipher, sent) = recording_cipher().await;
        let refused = json_tree()
            .path(segment!("customers"))
            .encrypt(AsJson(value), &cipher.default_keyset())
            .await
            .err();
        (refusal(refused), keys_requested(&sent))
    }

    #[tokio::test]
    async fn refuses_a_date() {
        let dated = Dated {
            name: "Ada".to_owned(),
            born: Born,
        };

        assert_eq!(
            refused(dated).await,
            (Some((Reason::FieldType, Vec::new())), 0),
            "a date should be refused before any key"
        );
    }

    #[tokio::test]
    async fn refuses_bytes() {
        #[derive(Encrypt)]
        struct Avatar {
            image: Vec<u8>,
        }

        assert_eq!(
            refused(Avatar { image: vec![0, 1] }).await,
            (Some((Reason::FieldType, Vec::new())), 0),
            "bytes should be refused: JSON has no bytes"
        );
    }

    #[tokio::test]
    async fn refuses_a_float_that_is_not_finite() {
        #[derive(Encrypt)]
        struct Score {
            value: f64,
        }
        for value in [f64::NAN, f64::INFINITY] {
            assert_eq!(
                refused(Score { value }).await,
                (Some((Reason::FieldType, Vec::new())), 0),
                "{value} should be refused: JSON has no number for it"
            );
        }
    }

    #[tokio::test]
    async fn refuses_an_integer_outside_the_range_of_64_bits() {
        #[derive(Encrypt)]
        struct Balance {
            value: i128,
        }
        for value in [i128::from(i64::MIN) - 1, i128::from(u64::MAX) + 1] {
            assert_eq!(
                refused(Balance { value }).await,
                (Some((Reason::FieldType, Vec::new())), 0),
                "{value} should be refused: it is outside the range of 64 bits"
            );
        }
    }

    #[tokio::test]
    async fn takes_a_document_as_deep_as_it_can_nest() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = json_tree()
            .path(segment!("customers"))
            .encrypt(AsJson(Nested(MAX_LEVELS)), &cipher.default_keyset())
            .await;

        if let Err(error) = encrypted {
            panic!("a document of {MAX_LEVELS} levels should be sealed, got: {error:?}");
        }
        assert_eq!(keys_requested(&sent), 1, "one data key for the document");
    }

    #[tokio::test]
    async fn refuses_a_document_that_nests_one_level_deeper() {
        for levels in [MAX_LEVELS + 1, 100_000] {
            assert_eq!(
                refused(Nested(levels)).await,
                (Some((Reason::Unframeable, Vec::new())), 0),
                "a document of {levels} levels should stop the walk, before any key"
            );
        }
    }

    /// A map of frames, as a language binding gives it, whose frame nests
    /// as deep as a document can. Under the map, the document is one level
    /// deeper. A frame can nest that deep, so the walk stops it.
    #[cfg(feature = "dynamic")]
    #[tokio::test]
    async fn refuses_a_map_of_frames_that_nests_one_level_deeper() {
        use common::frames::frame;

        let map = std::collections::HashMap::from([("a".to_owned(), frame(Nested(MAX_LEVELS)))]);

        assert_eq!(
            refused(map).await,
            (Some((Reason::Unframeable, Vec::new())), 0),
            "a document of {} levels should stop the walk, before any key",
            MAX_LEVELS + 1
        );
    }

    #[tokio::test]
    async fn refuses_a_member_whose_sink_was_dropped() {
        assert_eq!(
            refused(DropsAChild::Member).await,
            (Some((Reason::Unframeable, Vec::new())), 0),
            "an object should not lose a member"
        );
    }

    #[tokio::test]
    async fn refuses_an_element_whose_sink_was_dropped() {
        assert_eq!(
            refused(DropsAChild::Element).await,
            (Some((Reason::Unframeable, Vec::new())), 0),
            "no later element should move up one place"
        );
    }
}

/// A hand-written walk that gives a length that is not true. The sink does
/// not trust it for an allocation, at any depth.
mod given_a_walk_that_gives_a_length {
    use super::*;

    #[tokio::test]
    async fn seals_a_document_whose_walk_claims_usize_max_elements() {
        let cipher = stack_cipher().await;
        let declaration = json_tree().path(segment!("customers"));

        let encrypted = stored(
            &cipher.default_keyset(),
            declaration.clone(),
            AsJson(ClaimsALongArray(1)),
        )
        .await;
        let opened: JsonPlaintext = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(
            opened.value(),
            &json!({"a": [1]}),
            "the document should have the members and elements that the walk gave"
        );
    }

    #[tokio::test]
    async fn seals_an_array_that_claims_usize_max_elements_at_the_deepest_level() {
        let (cipher, sent) = recording_cipher().await;

        // 126 objects, then the array: 127 levels.
        let sealed = json_tree()
            .path(segment!("customers"))
            .encrypt(
                AsJson(ClaimsALongArray(MAX_LEVELS - 1)),
                &cipher.default_keyset(),
            )
            .await;

        if let Err(error) = sealed {
            panic!("an array at the deepest level should be sealed, got: {error:?}");
        }
        assert_eq!(keys_requested(&sent), 1, "one data key for the document");
    }

    #[tokio::test]
    async fn refuses_an_array_that_claims_usize_max_elements_one_level_deeper() {
        let (cipher, sent) = recording_cipher().await;

        // 127 objects, then the array: the 128th level.
        let refused = json_tree()
            .path(segment!("customers"))
            .encrypt(
                AsJson(ClaimsALongArray(MAX_LEVELS)),
                &cipher.default_keyset(),
            )
            .await
            .err();

        assert_eq!(
            (refusal(refused), keys_requested(&sent)),
            (Some((Reason::Unframeable, Vec::new())), 0),
            "the array should be refused as too deep, before any key"
        );
    }
}

/// The refusals of a `JsonPlaintext` at the top of a call, on a keyset that
/// no call has loaded. Each refusal comes before the index key of the
/// keyset is loaded and before a data key is requested.
mod given_a_keyset_that_no_call_has_loaded {
    use super::*;
    use stack_encrypt::kms::IdentifiedBy;

    /// The error of `document` under `options` on a new keyset, how many
    /// index keys were loaded, and how many data keys were requested.
    async fn refused(options: JsonOptions, document: Value) -> (Option<Error>, usize, usize) {
        let (cipher, sent) = recording_cipher().await;
        sent.lock().expect("lock").index_loads = 0;
        let keyset = cipher.keyset(IdentifiedBy::Uuid(uuid::Uuid::from_u128(7)));

        let refused = json_tree_with(&options)
            .path(segment!("customers"))
            .encrypt(JsonPlaintext::from(document), &keyset)
            .await
            .err();

        let loads = sent.lock().expect("lock").index_loads;
        (refused, loads, keys_requested(&sent))
    }

    #[tokio::test]
    async fn refuses_a_document_that_nests_too_deep_before_any_key() {
        // 128 arrays, one inside another: one level more than a document
        // can nest.
        let too_deep = (0..=MAX_LEVELS).fold(json!(1), |inner, _| Value::Array(vec![inner]));

        let (refused, loads, keys) = refused(JsonOptions::default(), too_deep).await;

        assert!(
            matches!(
                index_refused(refused),
                Some((location, None, TermError::JsonTooDeep)) if location.is_empty()
            ),
            "the document should be refused as too deep, at the root"
        );
        assert_eq!(
            (loads, keys),
            (0, 0),
            "no key should be loaded or requested"
        );
    }

    #[tokio::test]
    async fn refuses_an_ordered_leaf_that_has_no_order_before_any_key() {
        // U+0378 is not assigned in Unicode 16, so the text has no order.
        let unassigned = json!({"age": "\u{378}"});

        let (refused, loads, keys) = refused(age_ordered(), unassigned).await;

        assert!(
            matches!(
                index_refused(refused),
                Some((location, None, TermError::Normalize(_))) if location.is_empty()
            ),
            "the ordered leaf should be refused, at the root of the document"
        );
        assert_eq!(
            (loads, keys),
            (0, 0),
            "no key should be loaded or requested"
        );
    }

    #[tokio::test]
    async fn refuses_options_that_order_a_position_before_any_key() {
        let mut options = JsonOptions::default();
        let _ = options
            .ordered
            .insert(JsonPath::parse("$.tags[0]").expect("a path"));

        let (refused, loads, keys) = refused(options, profile()).await;

        assert!(
            matches!(
                index_refused(refused),
                Some((location, None, TermError::JsonOrderingAtPosition)) if location.is_empty()
            ),
            "options that order a position should be refused, before the walk"
        );
        assert_eq!(
            (loads, keys),
            (0, 0),
            "no key should be loaded or requested"
        );
    }

    /// In a record, the refusal of the document names its field. The location
    /// stops at the field: a key in the document is part of the value.
    #[tokio::test]
    async fn names_the_field_of_a_document_in_a_record() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let customers = record().path(segment!("customers")).field(
            "profile",
            json_tree().ordered([age()]).path(segment!("profile")),
        );
        let value = std::collections::HashMap::from([(
            String::from("profile"),
            JsonPlaintext::from(json!({"age": "\u{378}"})),
        )]);

        let refused = customers.encrypt(value, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((location, None, TermError::Normalize(_)))
                    if location == [Step::Key(String::from("profile"))]
            ),
            "the refusal should name the field, and no key in the document"
        );
    }

    /// In a batch, the refusal names the row, then the field.
    #[tokio::test]
    async fn names_the_row_of_a_batch_and_the_field() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let customers = sequence().each(record().path(segment!("customers")).field(
            "profile",
            json_tree().ordered([age()]).path(segment!("profile")),
        ));
        let rows = vec![
            std::collections::HashMap::from([(
                String::from("profile"),
                JsonPlaintext::from(json!({"age": 35})),
            )]),
            std::collections::HashMap::from([(
                String::from("profile"),
                JsonPlaintext::from(json!({"age": "\u{378}"})),
            )]),
        ];

        let refused = customers.encrypt(rows, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((location, Some(1), TermError::Normalize(_)))
                    if location == [Step::Key(String::from("profile"))]
            ),
            "the refusal should name the second row, then the field"
        );
    }

    /// A null in a record is refused for options that the document cannot
    /// use, whatever the value. The refusal names the field.
    #[tokio::test]
    async fn names_the_field_of_a_null_under_options_that_it_cannot_use() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let tags = json_tree().ordered([JsonPath::parse("$.tags[0]").expect("a path")]);
        let customers = record()
            .path(segment!("customers"))
            .field("profile", tags.path(segment!("profile")));
        let value =
            std::collections::HashMap::from([(String::from("profile"), None::<JsonPlaintext>)]);

        let refused = customers.encrypt(value, &keyset).await.err();

        assert!(
            matches!(
                index_refused(refused),
                Some((location, None, TermError::JsonOrderingAtPosition))
                    if location == [Step::Key(String::from("profile"))]
            ),
            "the null should be refused at the field"
        );
    }

    /// The control: a document that this keyset seals loads its index key
    /// once and requests one data key.
    #[tokio::test]
    async fn loads_the_index_key_for_a_document_that_it_seals() {
        let (cipher, sent) = recording_cipher().await;
        sent.lock().expect("lock").index_loads = 0;
        let keyset = cipher.keyset(IdentifiedBy::Uuid(uuid::Uuid::from_u128(7)));

        let sealed = json_tree()
            .path(segment!("customers"))
            .encrypt(JsonPlaintext::from(profile()), &keyset)
            .await;

        let loads = sent.lock().expect("lock").index_loads;
        if let Err(error) = sealed {
            panic!("the document should be sealed, got: {error:?}");
        }
        assert_eq!(
            (loads, keys_requested(&sent)),
            (1, 1),
            "the document should be sealed under one index key and one data key"
        );
    }
}

/// A document nested far deeper than the walk takes, and far deeper than
/// any stack can recurse through. The call refuses it and wipes it without
/// recursion. Each test runs on a small stack of its own
/// ([`common::on_a_small_stack`]).
mod given_a_document_nested_far_past_any_stack {
    use super::*;
    use common::{nested_arrays, on_a_small_stack, FAR_PAST_ANY_STACK};

    #[test]
    fn refuses_it_at_the_top_of_a_call() {
        on_a_small_stack(|| async {
            let (cipher, sent) = recording_cipher().await;
            sent.lock().expect("lock").index_loads = 0;
            // A keyset that no call has loaded. So a load of its index key
            // is counted.
            let keyset = cipher.keyset(stack_encrypt::kms::IdentifiedBy::Uuid(
                uuid::Uuid::from_u128(7),
            ));

            let refused = json_tree()
                .path(segment!("customers"))
                .encrypt(
                    JsonPlaintext::from(nested_arrays(FAR_PAST_ANY_STACK)),
                    &keyset,
                )
                .await
                .err();

            assert!(
                matches!(
                    index_refused(refused),
                    Some((location, None, TermError::JsonTooDeep)) if location.is_empty()
                ),
                "the document should be refused as too deep, at the root"
            );
            assert_eq!(
                sent.lock().expect("lock").index_loads,
                0,
                "no index key should be loaded"
            );
            assert_eq!(keys_requested(&sent), 0, "no key should be requested");
        });
    }
}

mod given_a_sequence {
    use super::*;

    #[tokio::test]
    async fn decrypts_each_document() {
        let cipher = stack_cipher().await;
        let declaration = sequence().each(json_tree().path(segment!("profiles")));
        let encrypted = stored(
            &cipher.default_keyset(),
            declaration.clone(),
            vec![
                JsonPlaintext::from(json!({"n": 1})),
                JsonPlaintext::from(json!([true, "x"])),
            ],
        )
        .await;

        let opened: Vec<JsonPlaintext> = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequence should open what it sealed");

        let values: Vec<&Value> = opened.iter().map(JsonPlaintext::value).collect();
        assert_eq!(
            values,
            [&json!({"n": 1}), &json!([true, "x"])],
            "each element should open as its document"
        );
    }

    #[tokio::test]
    async fn requests_one_data_key_for_each_document_and_none_for_a_null() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = sequence().each(json_tree().path(segment!("profiles")));

        let encrypted = stored(
            &cipher.default_keyset(),
            declaration.clone(),
            vec![
                Some(JsonPlaintext::from(json!({"n": 1}))),
                None,
                Some(JsonPlaintext::from(json!({"n": 3}))),
            ],
        )
        .await;

        assert_eq!(
            keys_requested(&sent),
            2,
            "each document should request one data key, and a null none"
        );
        let opened: Vec<Option<JsonPlaintext>> = declaration
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequence should open what it sealed");
        assert_eq!(
            opened
                .iter()
                .map(|document| document.as_ref().map(JsonPlaintext::value))
                .collect::<Vec<_>>(),
            [Some(&json!({"n": 1})), None, Some(&json!({"n": 3}))],
            "a null should open as `None`"
        );
    }

    #[tokio::test]
    async fn refuses_a_date_in_an_element_before_any_key() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = sequence().each(json_tree().path(segment!("profiles")));

        let refused = declaration
            .encrypt(
                vec![
                    Dated {
                        name: "Ada".to_owned(),
                        born: Born,
                    },
                    Dated {
                        name: "Grace".to_owned(),
                        born: Born,
                    },
                ],
                &cipher.default_keyset(),
            )
            .await
            .err();

        let row = match &refused {
            Some(Error::Input(refusal)) => refusal.row(),
            _ => None,
        };
        assert_eq!(
            (row, refusal(refused), keys_requested(&sent)),
            (Some(0), Some((Reason::FieldType, Vec::new())), 0),
            "a date should be refused in the first row, before any key"
        );
    }

    #[tokio::test]
    async fn refuses_a_json_plaintext_that_nests_too_deep_in_an_element() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = sequence().each(json_tree().path(segment!("profiles")));

        let refused = declaration
            .encrypt(
                vec![
                    JsonPlaintext::from(json!({"n": 1})),
                    JsonPlaintext::from(common::nested_arrays(MAX_LEVELS + 1)),
                ],
                &cipher.default_keyset(),
            )
            .await
            .err();

        // An error of the value does not pass the sinks that name a location
        // or a row, so the error names neither.
        let row = match &refused {
            Some(Error::Input(refusal)) => refusal.row(),
            _ => None,
        };
        assert_eq!(
            (row, refusal(refused), keys_requested(&sent)),
            (None, Some((Reason::SourceFailed, Vec::new())), 0),
            "the `JsonPlaintext` in the second row should refuse itself, before any key"
        );
    }

    #[tokio::test]
    async fn refuses_a_document_that_nests_too_deep_in_an_element() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = sequence().each(json_tree().path(segment!("profiles")));

        let refused = declaration
            .encrypt(
                vec![Nested(1), Nested(MAX_LEVELS + 1)],
                &cipher.default_keyset(),
            )
            .await
            .err();

        let row = match &refused {
            Some(Error::Input(refusal)) => refusal.row(),
            _ => None,
        };
        assert_eq!(
            (row, refusal(refused), keys_requested(&sent)),
            (Some(1), Some((Reason::Unframeable, Vec::new())), 0),
            "the walk should stop in the second row, before any key"
        );
    }
}

mod given_a_stored_value_that_is_not_a_document {
    use super::*;

    #[tokio::test]
    async fn opens_no_json_node_as_none() {
        let cipher = stack_cipher().await;

        let opened: Option<JsonPlaintext> = json_tree()
            .path(segment!("customers"))
            .decrypt(CipherText::Map(Vec::new()), &cipher)
            .await
            .expect("no `json` node should open as a null");

        assert!(opened.is_none(), "no `json` node should be `None`");
    }

    /// A stored value with no `json` node, and only labels, is absent. The
    /// label is not read by a declaration whose path is not a label.
    #[tokio::test]
    async fn opens_only_labels_as_none() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let labelled = json_tree().path(label(segment!("customers")));
        let only_a_label = || stored(&keyset, labelled.clone(), None::<JsonPlaintext>);
        let encrypted = only_a_label().await;
        assert_eq!(
            keys(&encrypted),
            ["path"],
            "`None` should store only the label"
        );

        let opened: Option<JsonPlaintext> = labelled
            .clone()
            .decrypt(encrypted, &cipher)
            .await
            .expect("only a label should open as a null");
        let unlabelled: Option<JsonPlaintext> = json_tree()
            .path(segment!("customers"))
            .decrypt(only_a_label().await, &cipher)
            .await
            .expect("only a label should open as a null without a labelled path");

        assert_eq!(
            (opened.is_none(), unlabelled.is_none()),
            (true, true),
            "only a label should be `None`, with or without a labelled path"
        );
    }

    /// With a `json` node, another node beside it is not read.
    #[tokio::test]
    async fn opens_a_json_node_beside_another_node() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let declaration = json_tree().path(segment!("customers"));
        let document = stored(&keyset, declaration.clone(), profile()).await;
        let sealed = stored(&keyset, ciphertext().path(segment!("customers")), "Ada").await;
        let (CipherText::Map(mut outputs), CipherText::Map(more)) = (document, sealed) else {
            panic!("a declaration should return a map of outputs");
        };
        outputs.extend(more);

        let opened: Value = declaration
            .decrypt(CipherText::Map(outputs), &cipher)
            .await
            .expect("the `json` node should open");

        assert_eq!(opened, profile(), "the other node should not be read");
    }

    /// The output of a `ciphertext()` is not a JSON tree. With no `json`
    /// node, a node that is not a label is refused, not read as absent.
    #[tokio::test]
    async fn refuses_the_output_of_a_ciphertext() {
        let cipher = stack_cipher().await;
        let keyset = cipher.default_keyset();
        let sealed = stored(&keyset, ciphertext().path(segment!("customers")), "Ada").await;
        let indexed = stored(
            &keyset,
            ciphertext().index(equality()).path(segment!("customers")),
            "Ada",
        )
        .await;
        assert_eq!(keys(&sealed), ["c"], "a ciphertext should store `c`");
        assert_eq!(
            keys(&indexed),
            ["c", "eq"],
            "a ciphertext with an index should store `c` and `eq`"
        );

        for encrypted in [sealed, indexed] {
            let shape = keys(&encrypted);
            let refused = json_tree()
                .path(segment!("customers"))
                .decrypt::<Option<Value>, _>(encrypted, &cipher)
                .await
                .err();

            assert_eq!(
                refusal(refused),
                Some((Reason::NotJsonDocument, Vec::new())),
                "{shape:?} should be refused, not read as absent"
            );
        }
    }

    /// In a record, a field declared as a JSON tree whose stored field is
    /// the output of a `ciphertext()` is refused.
    #[tokio::test]
    async fn refuses_the_output_of_a_ciphertext_in_a_field() {
        #[derive(Encrypt)]
        struct TextUser {
            email: String,
            profile: String,
        }
        let cipher = stack_cipher().await;
        let sealed = stored(
            &cipher.default_keyset(),
            record()
                .path(segment!("users"))
                .field("email", ciphertext().path(segment!("email")))
                .field("profile", ciphertext().path(segment!("profile"))),
            TextUser {
                email: "ada@example.com".to_owned(),
                profile: "Ada".to_owned(),
            },
        )
        .await;

        let refused = record()
            .path(segment!("users"))
            .field("email", ciphertext().path(segment!("email")))
            .field("profile", json_tree().path(segment!("profile")))
            .decrypt::<MaybeUser, _>(sealed, &cipher)
            .await
            .err();

        let reason = match &refused {
            Some(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        };
        assert_eq!(
            reason,
            Some(Reason::NotJsonDocument),
            "the field should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_json_node_that_is_not_a_term() {
        let cipher = stack_cipher().await;
        let encrypted = CipherText::Map(vec![("json".to_owned(), CipherText::Map(Vec::new()))]);

        let refused = json_tree()
            .path(segment!("customers"))
            .decrypt::<JsonPlaintext, _>(encrypted, &cipher)
            .await
            .err();

        assert_eq!(
            refusal(refused).map(|(reason, _)| reason),
            Some(Reason::NotJsonDocument),
            "a node that is not a term should be refused"
        );
    }

    #[tokio::test]
    async fn refuses_a_term_that_is_not_a_stored_document() {
        let cipher = stack_cipher().await;
        let encrypted = CipherText::Map(vec![(
            "json".to_owned(),
            CipherText::Term(Term::new(b"{}".to_vec())),
        )]);

        let refused = json_tree()
            .path(segment!("customers"))
            .decrypt::<JsonPlaintext, _>(encrypted, &cipher)
            .await
            .err();

        assert_eq!(
            refusal(refused).map(|(reason, _)| reason),
            Some(Reason::NotJsonDocument),
            "a term that is not a stored document should be refused"
        );
    }
}

/// The stored document of a declaration is the document of the older code,
/// under a cipher with a fixed seed.
#[cfg(feature = "test-support")]
mod given_the_older_code {
    use super::*;
    use common::{deterministic_cipher, DeterministicSource};
    use stack_encrypt::context::{CallerContext, Scope};
    use stack_encrypt::eql_simulator;
    use stack_encrypt::index::json::{JsonDocument, JsonPath};
    use stack_encrypt::target::{json_document as older_json_document, Owned};
    use stack_encrypt::{
        ContextPiece, DecryptFrom, IntoContext as _, Label, NonEmpty, StackCipher,
    };

    const SEED: [u8; 32] = [0x4a; 32];

    /// The stored document under `json`.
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

    /// The outputs of a declaration whose stored document is `document`: what
    /// the older code stores, under `json`.
    fn as_outputs(document: &JsonDocument) -> StackCipherText {
        let bytes = serde_json::to_vec(document).expect("a stored document is written");
        CipherText::Map(vec![(
            "json".to_owned(),
            CipherText::Term(Term::new(bytes)),
        )])
    }

    /// The paths of each node of [`profile`].
    const NODES: [&str; 10] = [
        "$",
        "$.name",
        "$.age",
        "$.tags",
        "$.tags[0]",
        "$.tags[1]",
        "$.address",
        "$.address.city",
        "$.address.zip",
        "$.active",
    ];

    /// The stored document as a value, with no entry's ciphertext: each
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

    /// The document that the older code stores for [`profile`], under
    /// `context`, with a new cipher of the seed.
    async fn older(
        options: &JsonOptions,
        context: CallerContext,
    ) -> (StackCipher<DeterministicSource>, JsonDocument) {
        let cipher = deterministic_cipher(SEED).await;
        let document = cipher
            .default_keyset()
            .run(
                older_json_document::<_, Owned>(options.clone()),
                profile(),
                context,
            )
            .await
            .expect("the older code should seal the document");
        (cipher, document)
    }

    /// The document that `declaration` stores for `value`, with a new
    /// cipher of the seed.
    async fn declared<D, V>(
        declaration: D,
        value: V,
    ) -> (StackCipher<DeterministicSource>, JsonDocument)
    where
        D: EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<V>,
    {
        let cipher = deterministic_cipher(SEED).await;
        let encrypted = stored(&cipher.default_keyset(), declaration, value).await;
        let document = stored_document(&encrypted);
        (cipher, document)
    }

    /// The context of the paths `customers`, `profile`, as the older code
    /// takes it.
    fn customers_profile() -> CallerContext {
        CallerContext::from(NonEmpty::from(
            Label::parse("customers/profile").expect("a label"),
        ))
    }

    /// The slot of the entry of each node in `document`, found by the token
    /// that a read under `context` sends.
    async fn slots(
        cipher: &StackCipher<DeterministicSource>,
        document: &JsonDocument,
        options: &JsonOptions,
        context: ContextPiece<'static>,
    ) -> Vec<Option<usize>> {
        let mut slots = Vec::new();
        for path in NODES {
            let key = cipher
                .default_keyset()
                .json_subtree_key(
                    &JsonPath::parse(path).expect("a path"),
                    options,
                    NonEmpty::new(context.clone()).expect("a context"),
                )
                .await
                .expect("the key of a read");
            slots.push(
                eql_simulator::find_by_token(document, &key.token_bytes()[0]).map(|(slot, _)| slot),
            );
        }
        slots
    }

    /// The four forms of the document: a `serde_json::Value`, parsed, a
    /// struct, and a map of frames from a language binding.
    mod given_each_form_of_the_document {
        use super::*;

        async fn assert_the_older_document<V>(value: V, options: JsonOptions)
        where
            stack_encrypt::encrypt::Path<
                stack_encrypt::encrypt::Path<JsonTree, stack_encrypt::context::PathSegment>,
                stack_encrypt::context::PathSegment,
            >: Encrypts<V>,
        {
            let declaration = json_tree_with(&options)
                .path(segment!("customers"))
                .path(segment!("profile"));
            let (_, older) = older(&options, customers_profile()).await;
            let (_, declared) = declared(declaration, value).await;

            assert_eq!(
                without_ciphertexts(&declared),
                without_ciphertexts(&older),
                "the header, the selectors, the tags, the order terms, the order of the entries, and the selector set should be the older ones"
            );
        }

        #[tokio::test]
        async fn a_parsed_document_stores_the_older_document() {
            for options in [
                JsonOptions::default(),
                age_ordered(),
                JsonOptions {
                    sealed_root: false,
                    ..JsonOptions::new()
                },
            ] {
                assert_the_older_document(JsonPlaintext::from(profile()), options).await;
            }
        }

        #[tokio::test]
        async fn a_serde_json_value_stores_the_older_document() {
            for options in [
                JsonOptions::default(),
                age_ordered(),
                JsonOptions {
                    sealed_root: false,
                    ..JsonOptions::new()
                },
            ] {
                assert_the_older_document(profile(), options).await;
            }
        }

        #[tokio::test]
        async fn a_struct_stores_the_older_document() {
            for options in [
                JsonOptions::default(),
                age_ordered(),
                JsonOptions {
                    sealed_root: false,
                    ..JsonOptions::new()
                },
            ] {
                assert_the_older_document(AsJson(ada()), options).await;
            }
        }

        #[cfg(feature = "dynamic")]
        #[tokio::test]
        async fn a_map_of_frames_stores_the_older_document() {
            use common::frames::{frame, object};
            use std::collections::HashMap;

            let map = || -> HashMap<String, stack_encrypt::dynamic::frame::OwnedFrame> {
                HashMap::from([
                    ("name".to_owned(), frame("Ada")),
                    ("age".to_owned(), frame(35u32)),
                    ("tags".to_owned(), frame(vec!["admin", "staff"])),
                    (
                        "address".to_owned(),
                        object(vec![
                            ("city", frame("London")),
                            ("zip", frame(None::<String>)),
                        ]),
                    ),
                    ("active".to_owned(), frame(true)),
                ])
            };
            for options in [
                JsonOptions::default(),
                age_ordered(),
                JsonOptions {
                    sealed_root: false,
                    ..JsonOptions::new()
                },
            ] {
                assert_the_older_document(AsJson(map()), options).await;
            }
        }
    }

    mod given_a_document_under_two_paths {
        use super::*;

        fn declaration() -> stack_encrypt::encrypt::Path<
            stack_encrypt::encrypt::Path<JsonTree, stack_encrypt::context::PathSegment>,
            stack_encrypt::context::PathSegment,
        > {
            json_tree()
                .ordered([age()])
                .path(segment!("customers"))
                .path(segment!("profile"))
        }

        #[tokio::test]
        async fn the_older_code_decrypts_the_document_of_the_declaration() {
            let (cipher, declared) = declared(declaration(), JsonPlaintext::from(profile())).await;

            let opened =
                JsonPlaintext::decrypt_from_with_context(declared, &cipher, customers_profile())
                    .await
                    .expect("the older code should open the document");

            assert_eq!(opened.value(), &profile(), "the whole document should open");
        }

        #[tokio::test]
        async fn the_declaration_decrypts_the_document_of_the_older_code() {
            let (cipher, older) = older(&age_ordered(), customers_profile()).await;

            let opened: JsonPlaintext = declaration()
                .decrypt(as_outputs(&older), &cipher)
                .await
                .expect("the declaration should open the older document");

            assert_eq!(opened.value(), &profile(), "the whole document should open");
        }

        #[tokio::test]
        async fn a_read_finds_the_same_entries_in_both() {
            let (cipher, older) = older(&age_ordered(), customers_profile()).await;
            let (_, declared) = declared(declaration(), JsonPlaintext::from(profile())).await;
            let context = Label::parse("customers/profile")
                .expect("a label")
                .into_context();

            let in_older = slots(&cipher, &older, &age_ordered(), context.clone()).await;
            let in_declared = slots(&cipher, &declared, &age_ordered(), context).await;

            assert!(
                in_declared.iter().all(Option::is_some),
                "a read should find every node, got: {in_declared:?}"
            );
            assert_eq!(
                in_declared, in_older,
                "a read should find each node at the same slot in both"
            );
        }
    }

    mod given_a_partition_and_a_bind {
        use super::*;

        /// The context of the selectors: the path and the partition.
        fn term() -> ContextPiece<'static> {
            ("customers", ("tenant_id", 7u64)).into_context()
        }

        /// The older context with the same two contexts: the path and the
        /// partition as the scope, and the unique ID as the binding.
        fn older_context() -> CallerContext {
            CallerContext::from(Scope::new(term()).bind(("unique_id", 42u64)))
        }

        fn declaration() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()>
               + stack_encrypt::decrypt::DecryptionDeclaration<
            DecryptPartitions = (),
            DecryptBinds = (),
        > + Encrypts<JsonPlaintext>
               + stack_encrypt::decrypt::Decrypts<JsonPlaintext> {
            json_tree()
                .path(segment!("customers"))
                .partition(TenantId(7u64))
                .bind(UniqueId(42u64))
        }

        #[tokio::test]
        async fn stores_the_document_of_the_older_code() {
            let (_, older) = older(&JsonOptions::default(), older_context()).await;
            let (_, declared) = declared(declaration(), JsonPlaintext::from(profile())).await;

            assert_eq!(
                without_ciphertexts(&declared),
                without_ciphertexts(&older),
                "the selectors should be under the path and the partition, and the key under the bind too"
            );
        }

        #[tokio::test]
        async fn the_two_decrypt_each_other() {
            let (cipher, older) = older(&JsonOptions::default(), older_context()).await;
            let (_, declared) = declared(declaration(), JsonPlaintext::from(profile())).await;

            let by_the_declaration: JsonPlaintext = declaration()
                .decrypt(as_outputs(&older), &cipher)
                .await
                .expect("the declaration should open the older document");
            let by_the_older_code =
                JsonPlaintext::decrypt_from_with_context(declared, &cipher, older_context())
                    .await
                    .expect("the older code should open the document of the declaration");

            assert_eq!(
                (by_the_declaration.value(), by_the_older_code.value()),
                (&profile(), &profile()),
                "each should open the other's document"
            );
        }

        #[tokio::test]
        async fn a_read_under_the_path_and_the_partition_finds_every_node() {
            let (cipher, declared) = declared(declaration(), JsonPlaintext::from(profile())).await;

            let found = slots(&cipher, &declared, &JsonOptions::default(), term()).await;

            assert!(
                found.iter().all(Option::is_some),
                "a read under the path and the partition should find every node, got: {found:?}"
            );
        }

        #[tokio::test]
        async fn a_read_under_the_bind_finds_no_node() {
            let (cipher, declared) = declared(declaration(), JsonPlaintext::from(profile())).await;

            let found = slots(
                &cipher,
                &declared,
                &JsonOptions::default(),
                (term(), ("unique_id", 42u64)).into_context(),
            )
            .await;

            assert!(
                found.iter().all(Option::is_none),
                "the selectors should not be under the bind, got: {found:?}"
            );
        }
    }

    mod given_a_field_of_a_record {
        use super::*;

        #[tokio::test]
        async fn stores_the_document_of_the_older_code() {
            let (_, older) = older(&JsonOptions::default(), customers_profile()).await;
            let cipher = deterministic_cipher(SEED).await;
            let users = record()
                .path(segment!("customers"))
                .field("profile", json_tree().path(segment!("profile")));

            #[derive(Encrypt)]
            struct Customer {
                profile: JsonPlaintext,
            }
            let encrypted = stored(
                &cipher.default_keyset(),
                users,
                Customer {
                    profile: JsonPlaintext::from(profile()),
                },
            )
            .await;

            let CipherText::Map(fields) = &encrypted else {
                panic!("expected a record, got: {encrypted:?}");
            };
            let field = fields
                .iter()
                .find_map(|(name, outputs)| (name == "profile").then_some(outputs))
                .expect("the record should have the field");
            assert_eq!(
                without_ciphertexts(&stored_document(field)),
                without_ciphertexts(&older),
                "a parsed document in a field should store the older document"
            );
        }
    }
}
