//! A dynamic declaration that takes its partition and its bind from the
//! caller, beside the static declaration that takes them with `given`.
//!
//! | Static declaration | The data |
//! |---|---|
//! | `.partition(given::<TenantId<u64>>())` | `"partition": { "given": "tenant_id" }` |
//! | `.bind(label(given::<UniqueId<u64>>()))` | `"bind": { "label": { "given": "unique_id" } }` |
//! | `.with_partition(TenantId(42))` on the call | `.with_given(values)` on the call |
//!
//! Each test gives the two the same values. The two give the same context,
//! the same output, and the same errors.
#![cfg(feature = "dynamic")]

mod common;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::dynamic::{DynamicDeclaration, DynamicGivenValues, GivenError};
use stack_encrypt::encrypt::{
    ciphertext, equality, sequence, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::{segment, CipherText, Descriptor, Error, StackCipher, StackCipherText};

/// The value that every test seals.
const EMAIL: &str = "ada@example.com";

/// The values of a call for the tenant 42 and the row 9.
const TENANT_42_ROW_9: &str = r#"{ "partition": { "tenant_id": 42 }, "bind": { "unique_id": 9 } }"#;

/// A declaration with a given partition and a given bind.
macro_rules! email {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .bind(given::<UniqueId<u64>>())
    };
}

/// `email!()` with each component a label.
macro_rules! labelled_email {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("users")))
            .partition(label(given::<TenantId<u64>>()))
            .bind(label(given::<UniqueId<u64>>()))
    };
}

/// The data of `email!()`, as a language SDK sends it.
const EMAIL_DATA: &str = r#"{ "ciphertext": {
    "path": ["users"],
    "partition": { "given": "tenant_id" },
    "bind": { "given": "unique_id" },
    "plaintext": { "kind": "string" },
    "index": ["equality"]
} }"#;

/// The data of `labelled_email!()`.
const LABELLED_EMAIL_DATA: &str = r#"{ "ciphertext": {
    "path": { "label": ["users"] },
    "partition": { "label": { "given": "tenant_id" } },
    "bind": { "label": { "given": "unique_id" } },
    "plaintext": { "kind": "string" },
    "index": ["equality"]
} }"#;

/// The declaration that `data` is.
fn declaration(data: &str) -> DynamicDeclaration {
    serde_json::from_str(data).expect("the data is a declaration")
}

fn values(data: &str) -> DynamicGivenValues {
    serde_json::from_str(data).expect("the data has the values of a call")
}

/// Each output of `encrypted` under its key: the bytes of a term or of a
/// label, and `None` for the sealed value. Two encryptions of one value have
/// other sealed bytes.
fn outputs(encrypted: StackCipherText) -> Vec<(String, Option<Vec<u8>>)> {
    let CipherText::Map(outputs) = encrypted else {
        panic!("a ciphertext should be a map of outputs, got: {encrypted:?}");
    };
    outputs
        .into_iter()
        .map(|(key, node)| match node {
            CipherText::Term(term) => (key, Some(term.into_bytes())),
            CipherText::Label(frame) => (key, Some(frame.0)),
            _ => (key, None),
        })
        .collect()
}

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

mod given_the_same_values {
    use super::*;

    #[test]
    fn the_static_declaration_is_written_as_the_data() {
        for (in_rust, data) in [
            (
                DynamicDeclaration::from_declaration(email!()).ok(),
                EMAIL_DATA,
            ),
            (
                DynamicDeclaration::from_declaration(labelled_email!()).ok(),
                LABELLED_EMAIL_DATA,
            ),
        ] {
            assert_eq!(
                in_rust,
                Some(declaration(data)),
                "the static declaration should be written as {data}"
            );
        }
    }

    #[tokio::test]
    async fn each_seals_under_the_same_descriptor_with_the_same_terms_and_labels() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let of_rust = labelled_email!()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(42))
            .with_bind(UniqueId(9))
            .await
            .expect("the static declaration should encrypt");
        let of_data = declaration(LABELLED_EMAIL_DATA)
            .encrypt(EMAIL, &keyset)
            .with_given(values(TENANT_42_ROW_9))
            .await
            .expect("the data should encrypt");

        let of_data = outputs(of_data);
        let keys: Vec<&str> = of_data.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(
            keys,
            ["c", "path", "tenant_id", "unique_id", "eq"],
            "the data should write the term and each label"
        );
        assert_eq!(
            of_data,
            outputs(of_rust),
            "the data should write the outputs of the static declaration"
        );
        let generated = sent.lock().expect("the lock").generated();
        assert_eq!(generated.len(), 2, "each should request one key");
        assert_eq!(
            generated[0], generated[1],
            "the two should request their keys under one descriptor"
        );
    }

    #[tokio::test]
    async fn each_opens_what_the_other_sealed() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let of_rust = email!()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(42))
            .with_bind(UniqueId(9))
            .await
            .expect("the static declaration should encrypt");
        let of_data = declaration(EMAIL_DATA)
            .encrypt(EMAIL, &keyset)
            .with_given(values(TENANT_42_ROW_9))
            .await
            .expect("the data should encrypt");

        let by_data: Result<String, _> = declaration(EMAIL_DATA)
            .decrypt(of_rust, &cipher)
            .with_given(values(TENANT_42_ROW_9))
            .await;
        let by_rust: Result<String, _> = email!()
            .decrypt(of_data, &cipher)
            .with_partition(TenantId(42))
            .with_bind(UniqueId(9))
            .await;

        assert_eq!(
            by_data.ok().as_deref(),
            Some(EMAIL),
            "the data should open what the static declaration sealed"
        );
        assert_eq!(
            by_rust.ok().as_deref(),
            Some(EMAIL),
            "the static declaration should open what the data sealed"
        );
    }

    #[tokio::test]
    async fn each_opens_the_labelled_value_that_the_other_sealed() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let of_rust = labelled_email!()
            .encrypt(EMAIL, &keyset)
            .with_partition(TenantId(42))
            .with_bind(UniqueId(9))
            .await
            .expect("the static declaration should encrypt");
        let of_data = declaration(LABELLED_EMAIL_DATA)
            .encrypt(EMAIL, &keyset)
            .with_given(values(TENANT_42_ROW_9))
            .await
            .expect("the data should encrypt");

        let by_data: Result<String, _> = declaration(LABELLED_EMAIL_DATA)
            .decrypt(of_rust, &cipher)
            .expect(TenantId(42u64))
            .expect(UniqueId(9u64))
            .await;
        let by_rust: Result<String, _> = labelled_email!()
            .decrypt(of_data, &cipher)
            .expect(TenantId(42u64))
            .expect(UniqueId(9u64))
            .await;

        assert_eq!(
            [by_data.ok().as_deref(), by_rust.ok().as_deref()],
            [Some(EMAIL), Some(EMAIL)],
            "each should open the labelled value of the other"
        );
    }
}

mod given_other_values_at_decryption {
    use super::*;

    /// [`EMAIL`], sealed for the tenant 42 and the row 9 by the static
    /// declarations: with no label, and with labels.
    async fn sealed(cipher: &Cipher) -> [StackCipherText; 2] {
        let keyset = cipher.default_keyset();
        [
            email!()
                .encrypt(EMAIL, &keyset)
                .with_partition(TenantId(42))
                .with_bind(UniqueId(9))
                .await
                .expect("the value is sealed"),
            labelled_email!()
                .encrypt(EMAIL, &keyset)
                .with_partition(TenantId(42))
                .with_bind(UniqueId(9))
                .await
                .expect("the value is sealed"),
        ]
    }

    const TENANT_7_ROW_9: &str =
        r#"{ "partition": { "tenant_id": 7 }, "bind": { "unique_id": 9 } }"#;
    const TENANT_42_ROW_10: &str =
        r#"{ "partition": { "tenant_id": 42 }, "bind": { "unique_id": 10 } }"#;

    #[tokio::test]
    async fn each_refuses_the_value_as_not_authentic() {
        let (cipher, _) = recording_cipher().await;

        for (other, tenant, row) in [(TENANT_7_ROW_9, 7, 9), (TENANT_42_ROW_10, 42, 10)] {
            let [for_data, _] = sealed(&cipher).await;
            let [for_rust, _] = sealed(&cipher).await;
            let by_data: Result<String, _> = declaration(EMAIL_DATA)
                .decrypt(for_data, &cipher)
                .with_given(values(other))
                .await;
            let by_rust: Result<String, _> = email!()
                .decrypt(for_rust, &cipher)
                .with_partition(TenantId(tenant))
                .with_bind(UniqueId(row))
                .await;

            assert!(
                matches!((&by_data, &by_rust), (Err(Error::Aead), Err(Error::Aead))),
                "each should be `Error::Aead`, got: {by_data:?} and {by_rust:?}"
            );
        }
    }

    #[tokio::test]
    async fn each_refuses_the_label_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;

        for (tenant, row) in [(7u64, 9u64), (42, 10)] {
            let [_, for_data] = sealed(&cipher).await;
            let [_, for_rust] = sealed(&cipher).await;
            let by_data: Result<String, _> = declaration(LABELLED_EMAIL_DATA)
                .decrypt(for_data, &cipher)
                .expect(TenantId(tenant))
                .expect(UniqueId(row))
                .await;
            let by_rust: Result<String, _> = labelled_email!()
                .decrypt(for_rust, &cipher)
                .expect(TenantId(tenant))
                .expect(UniqueId(row))
                .await;

            assert_eq!(
                by_data.as_ref().err().map(ToString::to_string),
                by_rust.as_ref().err().map(ToString::to_string),
                "the two should refuse with one message"
            );
            assert!(
                matches!(by_data, Err(Error::ContextMismatch { .. })),
                "expected `Error::ContextMismatch`, got: {by_data:?}"
            );
        }
        assert!(
            sent.lock().expect("the lock").retrieved().is_empty(),
            "no key should be requested"
        );
    }
}

mod given_a_label_with_no_value_at_decryption {
    use super::*;

    #[tokio::test]
    async fn each_reads_the_label_from_the_encrypted_value() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let seal = || async {
            declaration(LABELLED_EMAIL_DATA)
                .encrypt(EMAIL, &keyset)
                .with_given(values(TENANT_42_ROW_9))
                .await
                .expect("the data should encrypt")
        };

        let by_data: Result<String, _> = declaration(LABELLED_EMAIL_DATA)
            .decrypt(seal().await, &cipher)
            .await;
        let by_rust: Result<String, _> = labelled_email!().decrypt(seal().await, &cipher).await;

        assert_eq!(
            [by_data.ok().as_deref(), by_rust.ok().as_deref()],
            [Some(EMAIL), Some(EMAIL)],
            "neither should need a value for a label"
        );
    }
}

mod given_values_that_do_not_fit {
    //! The static calls that these tests are the data form of do not
    //! compile.
    use super::*;

    /// The email of the tenant 42 and the row 9, both stated.
    const STATED: &str = r#"{ "ciphertext": {
        "path": ["users"],
        "partition": { "tenant_id": 42 },
        "bind": { "unique_id": 9 },
        "plaintext": { "kind": "string" }
    } }"#;

    const TENANT_42: &str = r#"{ "partition": { "tenant_id": 42 } }"#;
    const ROW_9: &str = r#"{ "bind": { "unique_id": 9 } }"#;

    /// A declaration, the values of a call, and the refusal of the call.
    type Case = (&'static str, &'static str, GivenError);

    /// Each case is refused in the same way to encrypt and to decrypt.
    const REFUSED: [Case; 6] = [
        (EMAIL_DATA, TENANT_42, GivenError::NoValue("unique_id")),
        (EMAIL_DATA, ROW_9, GivenError::NoValue("tenant_id")),
        (STATED, TENANT_42, GivenError::ExtraValue("tenant_id")),
        (STATED, ROW_9, GivenError::ExtraValue("unique_id")),
        (
            r#""passthrough""#,
            TENANT_42,
            GivenError::ExtraValue("tenant_id"),
        ),
        (
            r#""passthrough""#,
            ROW_9,
            GivenError::ExtraValue("unique_id"),
        ),
    ];

    /// The refusal in the error of a call.
    fn why<T>(result: Result<T, Error>) -> Option<GivenError> {
        match result.err()? {
            Error::Other(inside) => inside.downcast_ref().cloned(),
            other => panic!("expected a `GivenError`, got: {other:?}"),
        }
    }

    /// An encrypted value, or a value in the clear, that `data` can read.
    async fn stored(data: &str, cipher: &Cipher) -> StackCipherText {
        let keyset = cipher.default_keyset();
        let call = declaration(data).encrypt(EMAIL, &keyset);
        let call = match data {
            EMAIL_DATA | LABELLED_EMAIL_DATA => call.with_given(values(TENANT_42_ROW_9)),
            _ => call,
        };
        call.await.expect("the data should encrypt")
    }

    #[tokio::test]
    async fn the_encrypt_call_and_its_typed_call_are_refused_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        for (data, given, refusal) in REFUSED {
            let call = || declaration(data).encrypt(EMAIL, &keyset);

            assert_eq!(
                why(call().with_given(values(given)).await),
                Some(refusal.clone()),
                "the call of {data} should be refused with {given}"
            );
            assert_eq!(
                why(call().typed().with_given(values(given)).await),
                Some(refusal),
                "the typed call of {data} should be refused with {given}"
            );
        }

        let sent = sent.lock().expect("the lock");
        assert!(sent.generated().is_empty(), "no key should be requested");
    }

    #[tokio::test]
    async fn the_decrypt_call_and_its_typed_call_are_refused_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        for (data, given, refusal) in REFUSED {
            let encrypted = stored(data, &cipher).await;
            let typed = declaration(data).encrypt(EMAIL, &keyset).typed();
            let typed = match data {
                EMAIL_DATA => typed.with_given(values(TENANT_42_ROW_9)),
                _ => typed,
            };
            let typed = typed.await.expect("the data should encrypt");

            let plain: Result<String, _> = declaration(data)
                .decrypt(encrypted, &cipher)
                .with_given(values(given))
                .await;
            let typed: Result<String, _> = declaration(data)
                .decrypt_typed(typed, &cipher)
                .with_given(values(given))
                .await;

            assert_eq!(
                [why(plain), why(typed)],
                [Some(refusal.clone()), Some(refusal)],
                "the two calls of {data} should be refused with {given}"
            );
        }

        let sent = sent.lock().expect("the lock");
        assert!(sent.retrieved().is_empty(), "no key should be requested");
    }

    #[tokio::test]
    async fn a_call_with_no_values_at_all_is_refused() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        for data in [EMAIL_DATA, LABELLED_EMAIL_DATA] {
            let call = || declaration(data).encrypt(EMAIL, &keyset);

            assert_eq!(
                [why(call().await), why(call().typed().await.map(|_| ()))],
                [
                    Some(GivenError::NoValue("unique_id")),
                    Some(GivenError::NoValue("unique_id")),
                ],
                "a call of {data} with no `with_given` should be refused"
            );
        }
        assert!(
            sent.lock().expect("the lock").generated().is_empty(),
            "no key should be requested to encrypt"
        );

        let encrypted = stored(EMAIL_DATA, &cipher).await;
        let refused: Result<String, _> = declaration(EMAIL_DATA).decrypt(encrypted, &cipher).await;
        assert_eq!(
            why(refused),
            Some(GivenError::NoValue("unique_id")),
            "a decrypt call needs the value of a component that is not a label"
        );
        assert!(
            sent.lock().expect("the lock").retrieved().is_empty(),
            "no key should be requested to decrypt"
        );
    }

    #[tokio::test]
    async fn the_calls_with_no_with_given_refuse_data_with_a_given_component() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let in_a_sequence = sequence()
            .each(declaration(EMAIL_DATA))
            .encrypt(vec![EMAIL], &keyset)
            .await;
        assert_eq!(
            why(in_a_sequence),
            Some(GivenError::NoValue("unique_id")),
            "a call of a sequence cannot give the value"
        );

        let DynamicDeclaration::Ciphertext(alone) = declaration(EMAIL_DATA) else {
            panic!("the data is a ciphertext");
        };
        assert_eq!(
            why(alone.encrypt(EMAIL, &keyset).await),
            Some(GivenError::NoValue("unique_id")),
            "a call of a `DynamicCiphertext` cannot give the value"
        );

        assert!(
            sent.lock().expect("the lock").generated().is_empty(),
            "no key should be requested to encrypt"
        );
    }

    #[tokio::test]
    async fn a_label_takes_no_value_from_with_given_at_decryption() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = stored(LABELLED_EMAIL_DATA, &cipher).await;

        let refused: Result<String, _> = declaration(LABELLED_EMAIL_DATA)
            .decrypt(encrypted, &cipher)
            .with_given(values(TENANT_42_ROW_9))
            .await;

        assert_eq!(
            why(refused),
            Some(GivenError::ExtraValue("unique_id")),
            "`expect` says what a label must be, and `with_given` does not"
        );
        assert!(
            sent.lock().expect("the lock").retrieved().is_empty(),
            "no key should be requested"
        );
    }

    #[tokio::test]
    async fn an_expected_value_of_a_component_that_is_not_a_label_is_refused() {
        let (cipher, sent) = recording_cipher().await;

        for data in [STATED, r#""passthrough""#] {
            let encrypted = stored(data, &cipher).await;
            let refused: Result<String, _> = declaration(data)
                .decrypt(encrypted, &cipher)
                .expect(TenantId(42u64))
                .await;

            assert_eq!(
                why(refused),
                Some(GivenError::ExtraValue("tenant_id")),
                "{data} has no label to compare the tenant with"
            );
        }
        assert!(
            sent.lock().expect("the lock").retrieved().is_empty(),
            "no key should be requested"
        );
    }

    #[tokio::test]
    async fn a_long_tenant_is_refused_as_in_a_static_declaration() {
        let (cipher, sent) = recording_cipher().await;
        let long = format!(
            r#"{{ "partition": {{ "tenant_id": "{}" }}, "bind": {{ "unique_id": 9 }} }}"#,
            "t".repeat(Descriptor::MAX_LEN)
        );

        let refused = declaration(EMAIL_DATA)
            .encrypt(EMAIL, &cipher.default_keyset())
            .with_given(values(&long))
            .await
            .err();

        assert!(
            matches!(refused, Some(Error::DescriptorTooLong { .. })),
            "expected `Error::DescriptorTooLong`, got: {refused:?}"
        );
        assert!(
            sent.lock().expect("the lock").generated().is_empty(),
            "no key should be requested"
        );
    }
}

mod given_a_sequence_in_the_data {
    use super::*;

    /// A sequence in the data, of the declaration that `each` is.
    fn sequence_of(each: &str) -> DynamicDeclaration {
        declaration(&format!(r#"{{ "sequence": {{ "each": {each} }} }}"#))
    }

    fn emails() -> Vec<String> {
        vec![EMAIL.to_owned(), "grace@example.com".to_owned()]
    }

    #[tokio::test]
    async fn each_opens_the_elements_that_the_other_sealed_for_one_tenant_and_row() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let from_rust = sequence()
            .each(email!())
            .encrypt(emails(), &keyset)
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(9u64))
            .await
            .expect("the static declaration should encrypt");
        let from_data = sequence_of(EMAIL_DATA)
            .encrypt(emails(), &keyset)
            .with_given(values(TENANT_42_ROW_9))
            .await
            .expect("the data should encrypt");
        assert_eq!(
            sent.lock().expect("the lock").generate.len(),
            2,
            "each call should make one key request, for every element"
        );

        let by_data: Result<Vec<String>, _> = sequence_of(EMAIL_DATA)
            .decrypt(from_rust, &cipher)
            .with_given(values(TENANT_42_ROW_9))
            .await;
        let by_rust: Result<Vec<String>, _> = sequence()
            .each(email!())
            .decrypt(from_data, &cipher)
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(9u64))
            .await;

        assert_eq!(by_data.ok(), Some(emails()), "the data should open each");
        assert_eq!(by_rust.ok(), Some(emails()), "Rust should open each");
    }

    #[tokio::test]
    async fn the_typed_calls_take_the_values_and_the_labels() {
        let (cipher, _) = recording_cipher().await;

        let stored = sequence_of(LABELLED_EMAIL_DATA)
            .encrypt(emails(), &cipher.default_keyset())
            .typed()
            .with_given(values(TENANT_42_ROW_9))
            .await
            .expect("the data should encrypt");
        let opened: Result<Vec<String>, _> = sequence_of(LABELLED_EMAIL_DATA)
            .decrypt_typed(stored, &cipher)
            .expect(TenantId(42u64))
            .expect(UniqueId(9u64))
            .await;

        assert_eq!(opened.ok(), Some(emails()), "the data should open each");
    }

    #[tokio::test]
    async fn a_missing_value_is_refused_before_any_key_request_with_and_without_an_element() {
        let (cipher, sent) = recording_cipher().await;

        for rows in [Vec::new(), emails()] {
            let refused = sequence_of(EMAIL_DATA)
                .encrypt(rows, &cipher.default_keyset())
                .await;

            let Err(Error::Other(inside)) = refused else {
                panic!("a missing value should be refused, got: {refused:?}");
            };
            assert_eq!(
                inside.downcast_ref(),
                Some(&GivenError::NoValue("unique_id")),
                "the refusal should name the kind"
            );
        }
        assert!(
            sent.lock().expect("the lock").generated().is_empty(),
            "no key should be requested"
        );
    }
}

mod given_an_integer_of_each_type {
    //! The type of an integer is in the context: its width, and whether it
    //! has a sign. The data does not state the type of a `given` value. A
    //! frame keeps the type of the value that it has. JSON does not.
    use std::collections::BTreeMap;

    use vitaminc_protected::Controlled as _;

    use super::*;

    /// The data of a declaration that takes its tenant from the caller.
    const OF_A_TENANT: &str =
        r#"{ "ciphertext": { "path": ["users"], "partition": { "given": "tenant_id" } } }"#;

    /// The tenant `tenant` as the values of a call, read from JSON.
    fn from_json(tenant: i64) -> DynamicGivenValues {
        values(&format!(
            r#"{{ "partition": {{ "tenant_id": {tenant} }} }}"#
        ))
    }

    /// The tenant `tenant` as the values of a call, read from a frame.
    fn from_a_frame<T>(tenant: T) -> DynamicGivenValues
    where
        TenantId<T>: serde::Serialize,
    {
        let frame =
            recipher_frame::serde::to_vec(&BTreeMap::from([("partition", TenantId(tenant))]))
                .expect("the values are written to a frame");
        recipher_frame::serde::from_slice(frame.risky_ref()).expect("the frame has the values")
    }

    /// Whether two declarations each open what the other sealed. One is the
    /// static declaration that takes a `TenantId<$integer>`, with the tenant
    /// `$tenant`. The other is the data with `$values`. The result of the
    /// data is first.
    macro_rules! each_opens_the_other {
        ($integer:ty, $tenant:expr, $values:expr) => {{
            let (cipher, _) = recording_cipher().await;
            let keyset = cipher.default_keyset();
            let in_rust = ciphertext()
                .path(segment!("users"))
                .partition(given::<TenantId<$integer>>());
            let data = declaration(OF_A_TENANT);
            let given: DynamicGivenValues = $values;
            let of_rust = in_rust
                .encrypt(EMAIL, &keyset)
                .with_partition(TenantId($tenant))
                .await
                .expect("the static declaration should encrypt");
            let of_data = data
                .clone()
                .encrypt(EMAIL, &keyset)
                .with_given(given.clone())
                .await
                .expect("the data should encrypt");

            let by_data: Result<String, _> = data.decrypt(of_rust, &cipher).with_given(given).await;
            let by_rust: Result<String, _> = in_rust
                .decrypt(of_data, &cipher)
                .with_partition(TenantId($tenant))
                .await;
            [by_data, by_rust].map(|opened| match opened {
                Ok(_) => true,
                Err(Error::Aead) => false,
                Err(other) => panic!("expected `Error::Aead`, got: {other:?}"),
            })
        }};
    }

    #[tokio::test]
    async fn a_json_number_is_a_u64_or_a_negative_i64_and_no_other_type() {
        assert_eq!(
            each_opens_the_other!(u64, 42, from_json(42)),
            [true, true],
            "42 in JSON should be the `u64` 42"
        );
        assert_eq!(
            each_opens_the_other!(i64, -42, from_json(-42)),
            [true, true],
            "-42 in JSON should be the `i64` -42"
        );
        assert_eq!(
            each_opens_the_other!(i64, 42, from_json(42)),
            [false, false],
            "42 in JSON should not be the `i64` 42: the sign is in the type"
        );
        assert_eq!(
            each_opens_the_other!(u32, 42, from_json(42)),
            [false, false],
            "42 in JSON should not be the `u32` 42: the width is in the type"
        );
        assert_eq!(
            each_opens_the_other!(i32, -42, from_json(-42)),
            [false, false],
            "-42 in JSON should not be the `i32` -42"
        );
    }

    #[tokio::test]
    async fn a_frame_keeps_the_width_and_the_sign_of_the_type() {
        assert_eq!(
            [
                each_opens_the_other!(i64, 42, from_a_frame(42i64)),
                each_opens_the_other!(u64, 42, from_a_frame(42u64)),
                each_opens_the_other!(u32, 42, from_a_frame(42u32)),
            ],
            [[true, true]; 3],
            "a value from a frame should have the type that was written"
        );
        assert_eq!(
            [
                each_opens_the_other!(i64, 42, from_a_frame(42u64)),
                each_opens_the_other!(u64, 42, from_a_frame(42u32)),
            ],
            [[false, false]; 2],
            "a value of another integer type should be another context"
        );
    }
}
