//! The typed output of a declaration of one value.
//!
//! `EncryptCall::typed` returns an `output::Encrypted` whose type lists the
//! labels of the declaration, in its order. A labelled path segment is
//! stored with the output. A partition, a bind, or a segment that is not a
//! label is in the context only. `decrypt_typed` opens the output.
//!
//! The typed route and the tree route seal under the same key descriptor
//! and the same AAD. So a scalar sealed by one route opens by the other.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use serde::ser::{Impossible, Serialize, Serializer};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::error::refusal::Reason;
use stack_encrypt::output;
use stack_encrypt::output::{
    list, Encrypted, HList, HNil, IntoLeaf as _, Label, OutputVisitor, OutputsReader, Reader, Term,
    UnsupportedShape, Visitor,
};
use stack_encrypt::{nonempty, segment, CipherText, Error, NonEmpty, SealedValue, StackCipher};

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

/// The number of requests for the keys of a decryption.
fn retrieve_calls(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").retrieve.len()
}

/// The descriptors of every request for a new key.
fn generated(sent: &Arc<Mutex<SentDescriptors>>) -> Vec<String> {
    sent.lock().expect("the lock").generated()
}

/// A stored path of the segments `texts`, outermost first.
fn stored_path<const N: usize>(texts: [&'static str; N]) -> output::Path {
    output::Path::from_texts(texts).expect("each text should be a path segment")
}

/// The reason of a refusal of the input, if `result` is one.
fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
    match result {
        Err(Error::Input(refusal)) => refusal.reason(),
        _ => None,
    }
}

/// The email declaration: a labelled path, a labelled tenant, and a
/// labelled unique ID that the caller gives.
macro_rules! email {
    () => {
        ciphertext()
            .of::<String>()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(TenantId(nonempty!("acme"))))
            .bind(label(given::<UniqueId<u64>>()))
    };
}

/// The output of the email declaration.
type EmailOutput = Encrypted<String, HNil, HList![TenantId<NonEmpty<&'static str>>, UniqueId<u64>]>;

/// An output with a tenant and a unique ID.
type TenantAndUser = Encrypted<u64, HNil, HList![TenantId<u64>, UniqueId<u32>]>;

/// The email of Ada, for the unique ID 7.
async fn ada(cipher: &Cipher) -> EmailOutput {
    email!()
        .encrypt("ada@example.com", &cipher.default_keyset())
        .typed()
        .with_bind(UniqueId(7))
        .await
        .expect("the typed call should seal the value")
}

mod given_a_declaration_of_one_value {
    use super::*;

    #[tokio::test]
    async fn lists_its_labels_in_the_order_of_the_declaration() {
        let (cipher, _) = recording_cipher().await;

        // The type says the order: the tenant, then the unique ID.
        let encrypted: EmailOutput = ada(&cipher).await;

        let (_, _, HNil, labels) = encrypted.into_parts();
        assert_eq!(
            labels,
            list![TenantId(nonempty!("acme")), UniqueId(7u64)],
            "the output should have the tenant and then the unique ID"
        );
    }

    #[tokio::test]
    async fn keeps_a_partition_and_a_bind_that_are_not_labels_in_the_context_only() {
        let (cipher, _) = recording_cipher().await;
        let declaration = ciphertext()
            .of::<u64>()
            .path(segment!("users"))
            .partition(TenantId(42u64))
            .bind(label(UniqueId(7u64)));

        let encrypted: Encrypted<u64, HNil, HList![UniqueId<u64>]> = declaration
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let (_, _, HNil, labels) = encrypted.into_parts();
        assert_eq!(
            labels,
            list![UniqueId(7u64)],
            "the output should have the labelled bind and not the tenant"
        );
        let contexts = declaration
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .pending()
            .context();
        assert!(
            format!("{contexts:?}").contains("tenant_id"),
            "the tenant should be in the context: {contexts:?}"
        );
    }

    #[tokio::test]
    async fn stores_a_labelled_path() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = ada(&cipher).await;

        assert_eq!(
            encrypted.path().segments(),
            ["users", "email"],
            "the output should store each labelled segment, outermost first"
        );
    }

    #[tokio::test]
    async fn does_not_store_a_path_that_is_not_a_label() {
        let (cipher, _) = recording_cipher().await;

        let encrypted: Encrypted<u64> = ciphertext()
            .of::<u64>()
            .path(segment!("users"))
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        assert!(
            encrypted.path().is_empty(),
            "the output should store no segment that is not a label"
        );
    }

    #[tokio::test]
    async fn has_a_given_label_with_its_type() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = ada(&cipher).await;

        let user: &UniqueId<u64> = encrypted.label();
        assert_eq!(
            user,
            &UniqueId(7),
            "the output should have the unique ID that the caller gave"
        );
    }

    #[tokio::test]
    async fn gives_each_label_by_its_type() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = ada(&cipher).await;

        let tenant: &TenantId<NonEmpty<&str>> = encrypted.label();
        assert_eq!(
            tenant,
            &TenantId(nonempty!("acme")),
            "the output should have the tenant of the declaration"
        );
    }

    #[tokio::test]
    async fn gives_a_given_partition_and_a_given_bind_each_to_its_own_adapter() {
        let (cipher, _) = recording_cipher().await;

        let encrypted: TenantAndUser = ciphertext()
            .of::<u64>()
            .path(segment!("users"))
            .partition(label(given::<TenantId<u64>>()))
            .bind(label(given::<UniqueId<u32>>()))
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .with_bind(UniqueId(7))
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the value");

        let (_, _, HNil, labels) = encrypted.into_parts();
        assert_eq!(
            labels,
            list![TenantId(42u64), UniqueId(7u32)],
            "the partition and the bind should each have the value given for it"
        );
    }
}

mod given_an_output_to_decrypt {
    use super::*;

    #[tokio::test]
    async fn opens_to_the_sealed_value() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = ada(&cipher).await;

        let opened: String = email!()
            .decrypt_typed(encrypted, &cipher)
            .expect(UniqueId(7u64))
            .await
            .expect("the declaration should open its output");

        assert_eq!(
            opened, "ada@example.com",
            "the output should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn opens_an_absent_value() {
        let (cipher, _) = recording_cipher().await;
        let declaration = ciphertext()
            .of::<Option<u64>>()
            .path(segment!("users"))
            .partition(label(TenantId(42u64)));

        let encrypted = declaration
            .encrypt(None::<u64>, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal an absent value");
        let opened: Option<u64> = declaration
            .decrypt_typed(encrypted, &cipher)
            .await
            .expect("the declaration should open an absent value");

        assert_eq!(opened, None, "an absent value should open as absent");
    }

    #[tokio::test]
    async fn opens_a_label_of_the_declaration_with_no_expect() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = ciphertext()
            .of::<u64>()
            .path(segment!("users"))
            .partition(label(TenantId(42u64)));
        let encrypted = declaration
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let opened: u64 = declaration
            .decrypt_typed(encrypted, &cipher)
            .await
            .expect("a label of the declaration should need no `expect`");

        assert_eq!(opened, 1, "the output should open to the sealed value");
        assert_eq!(retrieve_calls(&sent), 1, "the call should request the key");
    }

    #[tokio::test]
    async fn opens_a_label_of_the_declaration_that_the_call_expects_too() {
        let (cipher, _) = recording_cipher().await;
        let declaration = ciphertext()
            .of::<u64>()
            .path(segment!("users"))
            .partition(label(TenantId(42u64)));
        let encrypted = declaration
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let opened: u64 = declaration
            .decrypt_typed(encrypted, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("`expect` should take a label of the declaration");

        assert_eq!(opened, 1, "the output should open to the sealed value");
    }

    #[tokio::test]
    async fn opens_with_each_given_label_expected() {
        let (cipher, _) = recording_cipher().await;
        let declaration = || {
            ciphertext()
                .of::<u64>()
                .path(segment!("users"))
                .partition(label(given::<TenantId<u64>>()))
                .bind(label(given::<UniqueId<u32>>()))
        };
        let seal = || async {
            declaration()
                .encrypt(1u64, &cipher.default_keyset())
                .typed()
                .with_partition(TenantId(42))
                .with_bind(UniqueId(7))
                .await
                .expect("the typed call should seal the value")
        };

        let in_two_calls: u64 = declaration()
            .decrypt_typed(seal().await, &cipher)
            .expect(TenantId(42u64))
            .expect(UniqueId(7u32))
            .await
            .expect("the call should open with each label expected in turn");
        let as_a_tuple: u64 = declaration()
            .decrypt_typed(seal().await, &cipher)
            .expect((UniqueId(7u32), TenantId(42u64)))
            .await
            .expect("the call should open with both labels expected at once");

        assert_eq!(
            in_two_calls, 1,
            "the output should open to the sealed value"
        );
        assert_eq!(as_a_tuple, 1, "the output should open to the sealed value");
    }

    #[tokio::test]
    async fn refuses_another_expected_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let declaration = || {
            ciphertext()
                .of::<u64>()
                .path(segment!("users"))
                .partition(label(given::<TenantId<u64>>()))
        };
        let of_tenant_7 = declaration()
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(7))
            .await
            .expect("the typed call should seal the value");

        let refused: Result<u64, _> = declaration()
            .decrypt_typed(of_tenant_7, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the tenant 42 should not open a value of the tenant 7, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn takes_a_given_partition_that_is_not_a_label() {
        let (cipher, _) = recording_cipher().await;
        let declaration = || {
            ciphertext()
                .of::<u64>()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .bind(label(UniqueId(7u64)))
        };
        let encrypted = declaration()
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .await
            .expect("the typed call should seal the value");

        let opened: u64 = declaration()
            .decrypt_typed(encrypted, &cipher)
            .with_partition(TenantId(42))
            .await
            .expect("the declaration should open with the tenant that sealed it");

        assert_eq!(opened, 1, "the output should open to the sealed value");
    }

    #[tokio::test]
    async fn refuses_another_expected_label_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = ada(&cipher).await;

        let refused: Result<String, _> = email!()
            .decrypt_typed(encrypted, &cipher)
            .expect(UniqueId(8u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "another unique ID than expected should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_another_declared_label_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = ada(&cipher).await;

        let refused: Result<String, _> = ciphertext()
            .of::<String>()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(TenantId(nonempty!("other"))))
            .bind(label(given::<UniqueId<u64>>()))
            .decrypt_typed(encrypted, &cipher)
            .expect(UniqueId(7u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the output of another tenant should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_another_labelled_path_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let (sealed, _, HNil, labels) = ada(&cipher).await.into_parts();
        let moved = Encrypted::from_parts(sealed, stored_path(["users", "phone"]), HNil, labels);

        let refused: Result<String, _> = email!()
            .decrypt_typed(moved, &cipher)
            .expect(UniqueId(7u64))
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
        let (sealed, _, HNil, labels) = ada(&cipher).await.into_parts();
        let pathless = Encrypted::from_parts(sealed, output::Path::empty(), HNil, labels);

        let refused: Result<String, _> = email!()
            .decrypt_typed(pathless, &cipher)
            .expect(UniqueId(7u64))
            .await;

        assert_eq!(
            reason(&refused),
            Some(Reason::NoLabelNode),
            "an output with no path should be refused as the tree route refuses one, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }
}

mod given_a_declaration_that_labels_no_path_segment {
    use super::*;

    /// The declaration of an email: the path `(users, email)`, with no
    /// segment a label.
    macro_rules! unlabelled {
        () => {
            ciphertext()
                .of::<String>()
                .path(segment!("users"))
                .path(segment!("email"))
        };
    }

    /// The email of Ada, sealed by the declaration that labels no path
    /// segment.
    async fn sealed(cipher: &Cipher) -> Encrypted<String> {
        unlabelled!()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value")
    }

    #[tokio::test]
    async fn stores_no_path() {
        let (cipher, _) = recording_cipher().await;

        let encrypted = sealed(&cipher).await;

        assert!(
            encrypted.path().segments().is_empty(),
            "a declaration that labels no segment should store no path"
        );
    }

    #[tokio::test]
    async fn refuses_a_stored_path_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let (sealed, _, HNil, HNil) = sealed(&cipher).await.into_parts();
        // An EQL value always stores its path in `i`. So an output read
        // back from one has the path, whatever the declaration labels.
        let with_a_path =
            Encrypted::from_parts(sealed, stored_path(["users", "email"]), HNil, HNil);

        let refused: Result<String, _> = unlabelled!().decrypt_typed(with_a_path, &cipher).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a stored path that the declaration does not label should be refused, got: {refused:?}"
        );
        assert_eq!(retrieve_calls(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn opens_an_output_with_no_stored_path() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = sealed(&cipher).await;

        let opened: String = unlabelled!()
            .decrypt_typed(encrypted, &cipher)
            .await
            .expect("the declaration should open what it sealed");

        assert_eq!(
            opened, "ada@example.com",
            "the output should open to the sealed value"
        );
    }
}

mod given_the_two_routes {
    use super::*;

    /// The declaration of both routes.
    macro_rules! declaration {
        () => {
            ciphertext()
                .of::<u64>()
                .path(label(segment!("users")))
                .partition(label(TenantId(42u64)))
                .bind(UniqueId(9u64))
        };
    }

    /// The stored outputs of the tree route, with the node under `c`
    /// replaced by `scalar`.
    fn with_the_scalar(
        tree: stack_encrypt::StackCipherText,
        scalar: SealedValue,
    ) -> stack_encrypt::StackCipherText {
        let CipherText::Map(entries) = tree else {
            panic!("a ciphertext stores a map");
        };
        let entries = entries
            .into_iter()
            .map(|(key, node)| match key.as_str() {
                "c" => (key, CipherText::Single(scalar.clone())),
                _ => (key, node),
            })
            .collect();
        CipherText::Map(entries)
    }

    /// The sealed scalar under `c` of the stored outputs of the tree route.
    fn scalar_of(tree: stack_encrypt::StackCipherText) -> SealedValue {
        let CipherText::Map(entries) = tree else {
            panic!("a ciphertext stores a map");
        };
        entries
            .into_iter()
            .find_map(|(key, node)| match (key.as_str(), node) {
                ("c", CipherText::Single(scalar)) => Some(scalar),
                _ => None,
            })
            .expect("a ciphertext should store its scalar under `c`")
    }

    #[tokio::test]
    async fn seal_under_the_same_contexts() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let tree = declaration!().encrypt(7u64, &keyset).pending().context();
        let typed = declaration!()
            .encrypt(7u64, &keyset)
            .typed()
            .pending()
            .context();

        assert_eq!(tree, typed, "the two routes should seal under one context");
    }

    #[tokio::test]
    async fn request_keys_under_the_same_descriptor() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let _tree = declaration!()
            .encrypt(7u64, &keyset)
            .await
            .expect("the tree route should seal the value");
        let tree = generated(&sent);
        let _typed = declaration!()
            .encrypt(7u64, &keyset)
            .typed()
            .await
            .expect("the typed route should seal the value");
        let both = generated(&sent);

        assert_eq!(both.len(), 2, "each route should request one key");
        assert_eq!(
            both[1], tree[0],
            "the two routes should request their keys under one descriptor"
        );
    }

    #[tokio::test]
    async fn open_a_typed_scalar_by_the_tree_route() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let typed = declaration!()
            .encrypt(7u64, &keyset)
            .typed()
            .await
            .expect("the typed route should seal the value");
        let tree = declaration!()
            .encrypt(8u64, &keyset)
            .await
            .expect("the tree route should seal the value");

        let (scalar, _, HNil, _) = typed.into_parts();
        let opened: u64 = declaration!()
            .decrypt(with_the_scalar(tree, scalar.into_leaf()), &cipher)
            .await
            .expect("the tree route should open the typed scalar");

        assert_eq!(opened, 7, "the typed scalar should open to its value");
    }

    #[tokio::test]
    async fn open_a_tree_scalar_by_the_typed_route() {
        let (cipher, _) = recording_cipher().await;
        let tree = declaration!()
            .encrypt(7u64, &cipher.default_keyset())
            .await
            .expect("the tree route should seal the value");

        let scalar = output::Ciphertext::try_from_leaf(scalar_of(tree))
            .expect("the tree scalar should have the length of a u64");
        let stored =
            Encrypted::from_parts(scalar, stored_path(["users"]), HNil, list![TenantId(42u64)]);
        let opened: u64 = declaration!()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the typed route should open the tree scalar");

        assert_eq!(opened, 7, "the tree scalar should open to its value");
    }
}

mod given_a_stated_plaintext {
    use super::*;
    use stack_encrypt::{Decrypt, Encrypt};
    use zeroize::Zeroize;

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
    async fn names_the_plaintext_in_the_sealed_value_of_its_output() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let age = || ciphertext().of::<i32>().path(segment!("age"));
        let maybe_age = || ciphertext().of::<Option<i32>>().path(segment!("age"));

        let stored: Encrypted<i32> = age()
            .encrypt(7, &keyset)
            .typed()
            .await
            .expect("the typed route should seal an i32");
        let opened: i32 = age()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the typed route should open the i32");
        assert_eq!(opened, 7, "an i32 should open as an i32");

        let stored: Encrypted<Option<i32>> = maybe_age()
            .encrypt(None::<i32>, &keyset)
            .typed()
            .await
            .expect("the typed route should seal a null");
        let opened: Option<i32> = maybe_age()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the typed route should open the null");
        assert_eq!(opened, None, "a null should open as None");
    }

    #[tokio::test]
    async fn gives_its_sealed_value_and_takes_it_back() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let age = || ciphertext().of::<i32>().path(segment!("age"));

        let stored = age()
            .encrypt(7, &keyset)
            .typed()
            .await
            .expect("the typed route should seal an i32");
        let (sealed, path, HNil, labels) = stored.into_parts();
        let value: SealedValue = sealed.into_leaf();
        let scalar = output::Ciphertext::<i32, _>::try_from_leaf(value)
            .expect("the sealed value of an i32 should be taken back");
        let stored = Encrypted::from_parts(scalar, path, HNil, labels);

        let opened: i32 = age()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("a sealed value given back should open");
        assert_eq!(
            opened, 7,
            "a sealed value given back should open as the value"
        );
    }

    #[tokio::test]
    async fn seals_a_newtype_and_a_fieldless_enum_as_the_type_that_they_are_stored_as() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let email = || ciphertext().of::<String>().path(segment!("email"));
        let status = || ciphertext().of::<u32>().path(segment!("status"));

        let stored: Encrypted<String> = email()
            .encrypt(Email(String::from("ada@example.com")), &keyset)
            .typed()
            .await
            .expect("an Email should be sealed as a String");
        let opened: Email = email()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the Email should open");
        assert_eq!(
            opened,
            Email(String::from("ada@example.com")),
            "an Email should open as an Email"
        );

        let stored: Encrypted<u32> = status()
            .encrypt(Status::Closed, &keyset)
            .typed()
            .await
            .expect("a Status should be sealed as a u32");
        let opened: Status = status()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the Status should open");
        assert_eq!(opened, Status::Closed, "a Status should open as a Status");
    }
}

/// The form in which a value was serialized: the method of the serializer
/// that it called, and what it was given.
#[derive(Debug, PartialEq)]
enum Form {
    U64(u64),
    Str(String),
    Bytes(Vec<u8>),
}

/// A serializer that takes an unsigned integer, text, or bytes, and says
/// which one it was given.
struct FormOf;

/// The refusal of `FormOf` for any other form.
#[derive(Debug)]
struct OtherForm;

impl std::fmt::Display for OtherForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another form")
    }
}

impl std::error::Error for OtherForm {}

impl serde::ser::Error for OtherForm {
    fn custom<T: std::fmt::Display>(_: T) -> Self {
        OtherForm
    }
}

/// A method of `FormOf` for a form that it refuses.
macro_rules! refused {
    ($($method:ident($($arg:ty),*)),* $(,)?) => {$(
        fn $method(self, $(_: $arg),*) -> Result<Form, OtherForm> {
            Err(OtherForm)
        }
    )*};
}

impl Serializer for FormOf {
    type Ok = Form;
    type Error = OtherForm;
    type SerializeSeq = Impossible<Form, OtherForm>;
    type SerializeTuple = Impossible<Form, OtherForm>;
    type SerializeTupleStruct = Impossible<Form, OtherForm>;
    type SerializeTupleVariant = Impossible<Form, OtherForm>;
    type SerializeMap = Impossible<Form, OtherForm>;
    type SerializeStruct = Impossible<Form, OtherForm>;
    type SerializeStructVariant = Impossible<Form, OtherForm>;

    fn serialize_u64(self, value: u64) -> Result<Form, OtherForm> {
        Ok(Form::U64(value))
    }

    fn serialize_str(self, value: &str) -> Result<Form, OtherForm> {
        Ok(Form::Str(value.to_owned()))
    }

    fn serialize_bytes(self, value: &[u8]) -> Result<Form, OtherForm> {
        Ok(Form::Bytes(value.to_vec()))
    }

    refused!(
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_f32(f32),
        serialize_f64(f64),
        serialize_char(char),
        serialize_none(),
        serialize_unit(),
        serialize_unit_struct(&'static str),
        serialize_unit_variant(&'static str, u32, &'static str),
    );

    fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<Form, OtherForm> {
        Err(OtherForm)
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: &T,
    ) -> Result<Form, OtherForm> {
        Err(OtherForm)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Form, OtherForm> {
        Err(OtherForm)
    }

    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, OtherForm> {
        Err(OtherForm)
    }

    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, OtherForm> {
        Err(OtherForm)
    }

    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, OtherForm> {
        Err(OtherForm)
    }

    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, OtherForm> {
        Err(OtherForm)
    }

    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, OtherForm> {
        Err(OtherForm)
    }

    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, OtherForm> {
        Err(OtherForm)
    }

    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, OtherForm> {
        Err(OtherForm)
    }
}

/// A visitor that gives the key and the form of each label, and the path.
struct Forms;

impl Visitor<SealedValue> for Forms {
    type Value = (Vec<String>, Vec<(&'static str, Form)>);
    type Error = UnsupportedShape;

    fn encrypted<R>(self, outputs: R) -> Result<Self::Value, UnsupportedShape>
    where
        R: OutputsReader<SealedValue>,
    {
        let read = outputs.read_outputs(FormsOfOne::default())?;
        Ok((read.path, read.labels))
    }
}

/// A visitor that gives the stored bytes of the sealed value. Its type
/// names no plaintext.
struct LeafBytes;

impl Visitor<SealedValue> for LeafBytes {
    type Value = Vec<u8>;
    type Error = UnsupportedShape;

    fn encrypted<R>(self, outputs: R) -> Result<Vec<u8>, UnsupportedShape>
    where
        R: OutputsReader<SealedValue>,
    {
        Ok(outputs.read_outputs(FormsOfOne::default())?.leaf)
    }
}

/// What [`Forms`] and [`LeafBytes`] read from one value.
#[derive(Default)]
struct FormsOfOne {
    leaf: Vec<u8>,
    path: Vec<String>,
    labels: Vec<(&'static str, Form)>,
}

impl OutputVisitor<SealedValue> for FormsOfOne {
    type Error = UnsupportedShape;

    fn ciphertext(self, leaf: SealedValue) -> Result<Self, UnsupportedShape> {
        Ok(Self {
            leaf: leaf.to_bytes(),
            ..self
        })
    }

    fn path(self, path: output::Path) -> Result<Self, UnsupportedShape> {
        let path = path
            .segments()
            .iter()
            .map(|segment| segment.as_str().to_owned())
            .collect();
        Ok(Self { path, ..self })
    }

    fn label<L: Label>(mut self, label: &L) -> Result<Self, UnsupportedShape> {
        let form = label
            .value()
            .serialize(FormOf)
            .map_err(|_| UnsupportedShape)?;
        self.labels.push((L::KEY, form));
        Ok(self)
    }

    fn term<T: Term>(self, _: T) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }
}

mod given_a_visitor {
    use super::*;

    #[tokio::test]
    async fn is_given_the_sealed_value_without_the_type_of_the_plaintext() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let name = || ciphertext().of::<String>().path(segment!("name"));
        let age = || ciphertext().of::<u32>().path(segment!("age"));

        // One visitor type reads the output of a `String` and of a `u32`.
        let name_bytes = name()
            .encrypt(String::from("ada"), &keyset)
            .typed()
            .await
            .expect("the typed route should seal the name")
            .read(LeafBytes)
            .expect("the visitor should read the output of a String");
        let age_bytes = age()
            .encrypt(37u32, &keyset)
            .typed()
            .await
            .expect("the typed route should seal the age")
            .read(LeafBytes)
            .expect("the visitor should read the output of a u32");

        // The bytes that the visitor was given open to each value.
        let name_read = output::Ciphertext::<String, SealedValue>::try_from(&name_bytes[..])
            .expect("the visitor should be given the sealed value of the name");
        let opened: String = name()
            .decrypt_typed(
                Encrypted::from_parts(name_read, output::Path::empty(), HNil, HNil),
                &cipher,
            )
            .await
            .expect("the sealed value of the name should open");
        assert_eq!(opened, "ada", "the visitor should be given the sealed name");

        let age_read = output::Ciphertext::<u32, SealedValue>::try_from(&age_bytes[..])
            .expect("the visitor should be given the sealed value of the age");
        let opened: u32 = age()
            .decrypt_typed(
                Encrypted::from_parts(age_read, output::Path::empty(), HNil, HNil),
                &cipher,
            )
            .await
            .expect("the sealed value of the age should open");
        assert_eq!(opened, 37, "the visitor should be given the sealed age");
    }

    #[tokio::test]
    async fn is_given_the_path_and_each_label_in_the_order_of_the_declaration() {
        let (cipher, _) = recording_cipher().await;

        let read = ada(&cipher).await.read(Forms);

        assert_eq!(
            read,
            Ok((
                vec!["users".to_owned(), "email".to_owned()],
                vec![
                    ("tenant_id", Form::Str("acme".to_owned())),
                    ("unique_id", Form::U64(7)),
                ]
            )),
            "the visitor should be given the path, then the tenant, then the unique ID"
        );
    }

    #[tokio::test]
    async fn is_given_an_integer_as_an_integer() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = ciphertext()
            .of::<u64>()
            .path(segment!("users"))
            .partition(label(TenantId(42u64)))
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let (_, labels) = encrypted
            .read(Forms)
            .expect("the visitor should read the output");

        assert_eq!(
            labels,
            [("tenant_id", Form::U64(42))],
            "an integer should be serialized with `serialize_u64`"
        );
    }

    #[tokio::test]
    async fn is_given_text_as_text() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = ciphertext()
            .of::<u64>()
            .path(segment!("users"))
            .partition(label(TenantId(nonempty!("acme"))))
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let (_, labels) = encrypted
            .read(Forms)
            .expect("the visitor should read the output");

        assert_eq!(
            labels,
            [("tenant_id", Form::Str("acme".to_owned()))],
            "text should be serialized with `serialize_str`"
        );
    }

    #[tokio::test]
    async fn is_given_owned_text_as_text() {
        let (cipher, _) = recording_cipher().await;
        let tenant = NonEmpty::new(String::from("acme")).expect("the text is not empty");
        let encrypted = ciphertext()
            .of::<u64>()
            .path(segment!("users"))
            .partition(label(TenantId(tenant)))
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let (_, labels) = encrypted
            .read(Forms)
            .expect("the visitor should read the output");

        assert_eq!(
            labels,
            [("tenant_id", Form::Str("acme".to_owned()))],
            "a `String` should be serialized with `serialize_str`, holding its text"
        );
    }

    #[tokio::test]
    async fn is_given_bytes_as_bytes() {
        let (cipher, _) = recording_cipher().await;
        let tenant = NonEmpty::new(vec![1u8, 2, 3]).expect("the bytes are not empty");
        let encrypted = ciphertext()
            .of::<u64>()
            .path(segment!("users"))
            .partition(label(TenantId(tenant)))
            .encrypt(1u64, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let (_, labels) = encrypted
            .read(Forms)
            .expect("the visitor should read the output");

        assert_eq!(
            labels,
            [("tenant_id", Form::Bytes(vec![1, 2, 3]))],
            "bytes should be serialized with `serialize_bytes`"
        );
    }
}

mod given_the_stored_bytes_of_a_sealed_value {
    use super::*;
    use recipher_aead::plaintext::ValueKind;
    use stack_encrypt::SealedValueError;

    /// Seal `$value` as a `$ty` by the typed route, read its stored bytes
    /// back as a `Ciphertext<$ty, SealedValue>`, and open it.
    macro_rules! through_bytes {
        ($cipher:expr, $ty:ty, $value:expr) => {{
            let declaration = || ciphertext().of::<$ty>().path(segment!("value"));
            let stored = declaration()
                .encrypt($value, &$cipher.default_keyset())
                .typed()
                .await
                .expect(concat!("the typed route should seal ", stringify!($value)));
            let (sealed, path, HNil, labels) = stored.into_parts();
            let bytes = sealed.into_leaf().to_bytes();
            let read = output::Ciphertext::<$ty, SealedValue>::try_from(&bytes[..]).expect(
                concat!("the bytes of ", stringify!($value), " should be read"),
            );
            let opened: $ty = declaration()
                .decrypt_typed(Encrypted::from_parts(read, path, HNil, labels), &$cipher)
                .await
                .expect(concat!("the bytes of ", stringify!($value), " should open"));
            opened
        }};
    }

    /// The stored bytes of `value`, sealed as a `$ty` by the typed route.
    macro_rules! bytes_of {
        ($cipher:expr, $ty:ty, $value:expr) => {{
            ciphertext()
                .of::<$ty>()
                .path(segment!("value"))
                .encrypt($value, &$cipher.default_keyset())
                .typed()
                .await
                .expect(concat!("the typed route should seal ", stringify!($value)))
                .into_parts()
                .0
                .into_leaf()
                .to_bytes()
        }};
    }

    /// Check that each value round trips through its stored bytes, as the
    /// type and as an `Option` of the type. Check that a null does too.
    macro_rules! each_round_trips {
        ($cipher:expr, $($ty:ty => $value:expr),* $(,)?) => {$(
            assert_eq!(
                through_bytes!($cipher, $ty, $value),
                $value,
                concat!("a ", stringify!($ty), " should round trip through its bytes")
            );
            assert_eq!(
                through_bytes!($cipher, Option<$ty>, Some($value)),
                Some($value),
                concat!("an Option<", stringify!($ty), "> should round trip through its bytes")
            );
            assert_eq!(
                through_bytes!($cipher, Option<$ty>, None::<$ty>),
                None,
                concat!("a null of ", stringify!($ty), " should round trip through its bytes")
            );
        )*};
    }

    #[tokio::test]
    async fn reads_back_and_opens_a_value_of_each_kind_and_its_null() {
        let (cipher, _) = recording_cipher().await;
        each_round_trips!(
            cipher,
            bool => true,
            i8 => -7i8,
            i16 => -7i16,
            i32 => -7i32,
            i64 => -7i64,
            i128 => -7i128,
            u16 => 7u16,
            u32 => 7u32,
            u64 => 7u64,
            u128 => 7u128,
            f32 => 1.5f32,
            f64 => 1.5f64,
            String => String::from("ada"),
            Vec<u8> => vec![1u8, 2, 3],
        );
    }

    #[cfg(feature = "jiff")]
    #[tokio::test]
    async fn reads_back_and_opens_a_date_and_a_timestamp_and_their_nulls() {
        use stack_encrypt::value::{Date, Timestamp};
        let (cipher, _) = recording_cipher().await;
        let date = || Date::new(jiff::civil::date(2026, 12, 27));
        let timestamp = || {
            Timestamp::new(jiff::Timestamp::new(1_800_000_000, 5).expect("in range"))
                .expect("in range")
        };
        each_round_trips!(cipher, Date => date(), Timestamp => timestamp());
    }

    #[cfg(feature = "rust_decimal")]
    #[tokio::test]
    async fn reads_back_and_opens_a_decimal_and_its_null() {
        use stack_encrypt::value::Decimal;
        let (cipher, _) = recording_cipher().await;
        let decimal = || Decimal::new(rust_decimal::Decimal::new(12_345, 2));
        each_round_trips!(cipher, Decimal => decimal());
    }

    #[cfg(feature = "uuid")]
    #[tokio::test]
    async fn reads_back_and_opens_a_uuid_and_its_null() {
        use stack_encrypt::value::Uuid;
        let (cipher, _) = recording_cipher().await;
        let uuid = || Uuid::new(uuid::Uuid::from_u128(7));
        each_round_trips!(cipher, Uuid => uuid());
    }

    #[tokio::test]
    async fn refuses_the_bytes_of_an_i64_as_an_i32() {
        let (cipher, _) = recording_cipher().await;
        let bytes = bytes_of!(cipher, i64, 7);
        let refused = output::Ciphertext::<i32, SealedValue>::try_from(&bytes[..]).err();
        assert_eq!(
            refused,
            Some(SealedValueError::PlaintextLength {
                kind: ValueKind::Int32,
                len: 9,
            }),
            "the bytes of an i64 should be refused as an i32 before decryption"
        );
    }

    #[tokio::test]
    async fn refuses_the_bytes_of_text_as_an_i32_when_the_length_differs() {
        let (cipher, _) = recording_cipher().await;
        let bytes = bytes_of!(cipher, String, "ada");
        let refused = output::Ciphertext::<i32, SealedValue>::try_from(&bytes[..]).err();
        assert_eq!(
            refused,
            Some(SealedValueError::PlaintextLength {
                kind: ValueKind::Int32,
                len: 4,
            }),
            "the bytes of text of another length should be refused as an i32"
        );
    }

    #[tokio::test]
    async fn takes_text_of_the_length_of_an_i32_because_only_decryption_reads_the_type() {
        let (cipher, _) = recording_cipher().await;
        let bytes = bytes_of!(cipher, String, "abcd");
        let taken = output::Ciphertext::<i32, SealedValue>::try_from(&bytes[..]);
        assert!(
            taken.is_ok(),
            "text with a leaf as long as an i32 should be taken until it is opened"
        );
    }

    #[tokio::test]
    async fn takes_a_u32_as_an_i32_because_the_two_seal_to_one_length() {
        let (cipher, _) = recording_cipher().await;
        let age = || ciphertext().of::<i32>().path(segment!("value"));
        let as_an_i32 = |bytes: Vec<u8>| {
            output::Ciphertext::<i32, SealedValue>::try_from(&bytes[..])
                .map(|read| Encrypted::from_parts(read, output::Path::empty(), HNil, HNil))
        };

        let small = as_an_i32(bytes_of!(cipher, u32, 7))
            .expect("the bytes of a u32 should be taken as an i32");
        let opened: i32 = age()
            .decrypt_typed(small, &cipher)
            .await
            .expect("a u32 that fits should open as an i32");
        assert_eq!(opened, 7, "a u32 of 7 should open as the i32 7");

        let large = as_an_i32(bytes_of!(cipher, u32, u32::MAX))
            .expect("the bytes of a u32 should be taken as an i32");
        let refused: Result<i32, _> = age().decrypt_typed(large, &cipher).await;
        assert!(
            matches!(refused, Err(Error::OpenedType { .. })),
            "a u32 that does not fit should be refused when it is opened as an i32"
        );
    }

    #[tokio::test]
    async fn takes_the_plain_null_as_an_option_of_a_fixed_width_kind() {
        let (cipher, _) = recording_cipher().await;
        // A ciphertext that states no plaintext seals the `None` of text as
        // the plain null, one byte long.
        let tree = ciphertext()
            .path(segment!("value"))
            .encrypt(None::<String>, &cipher.default_keyset())
            .await
            .expect("the tree route should seal the null");
        let CipherText::Map(entries) = tree else {
            panic!("a ciphertext stores a map");
        };
        let scalar = entries
            .into_iter()
            .find_map(|(key, node)| match (key.as_str(), node) {
                ("c", CipherText::Single(scalar)) => Some(scalar),
                _ => None,
            })
            .expect("a ciphertext should store its scalar under `c`");
        let bytes = scalar.to_bytes();

        assert_eq!(
            output::Ciphertext::<i16, SealedValue>::try_from(&bytes[..]).err(),
            Some(SealedValueError::PlaintextLength {
                kind: ValueKind::Int16,
                len: 1,
            }),
            "the plain null should be refused as an i16, which is never null"
        );
        let read = output::Ciphertext::<Option<i16>, SealedValue>::try_from(&bytes[..])
            .expect("the plain null should be taken as an Option<i16>");
        let stored = Encrypted::from_parts(read, output::Path::empty(), HNil, HNil);
        let opened: Option<i16> = ciphertext()
            .of::<Option<i16>>()
            .path(segment!("value"))
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the plain null should open as an Option<i16>");
        assert_eq!(opened, None, "the plain null should open as None");
    }

    #[tokio::test]
    async fn refuses_an_unknown_version_and_truncated_bytes() {
        let (cipher, _) = recording_cipher().await;
        let bytes = bytes_of!(cipher, i32, 7);
        let read = |bytes: &[u8]| output::Ciphertext::<i32, SealedValue>::try_from(bytes).err();

        let mut envelope = bytes.clone();
        envelope[0] = 9;
        assert_eq!(
            read(&envelope),
            Some(SealedValueError::UnknownVersion(9)),
            "an unknown envelope version should be refused"
        );

        // The local ciphertext starts after the keyset id, the iv, the
        // length of the key tag, and the key tag.
        let tag_len = usize::from(u16::from_le_bytes([bytes[33], bytes[34]]));
        let local = 35 + tag_len;
        let mut inner = bytes.clone();
        inner[local] = 9;
        assert_eq!(
            read(&inner),
            Some(SealedValueError::UnknownCiphertextVersion(9)),
            "an unknown version of the local ciphertext should be refused"
        );

        assert_eq!(
            read(&bytes[..20]),
            Some(SealedValueError::Truncated),
            "bytes that end inside the envelope should be refused"
        );
        assert_eq!(
            read(&bytes[..local + 29]),
            Some(SealedValueError::Truncated),
            "a local ciphertext with no plaintext should be refused"
        );
    }
}
