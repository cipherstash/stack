//! An EQL v4 text type opened by the declaration that stored it.
//!
//! `into_output` gives the typed output back to `decrypt_typed`. Before it
//! asks for a key, the declaration compares the path of the output with
//! its path segments that are labels. It compares a label whose value is
//! in the declaration with that value.
//!
//! A label that the caller gives, with `given`, is compared with the value
//! of `.expect(..)`. A call with no `.expect(..)` for that label does not
//! compile. One test opens the row of the tenant that the call expects. One
//! test refuses the row of another tenant before any key request.
//!
//! Each text type is built by a declaration, then opened by that
//! declaration and by the older target. The value of each type that the
//! older target stored is opened by the declaration.
//!
//! The test of the way there is in `text_from_typed_output.rs`.

mod common;

use std::sync::{Arc, Mutex};

use eql_bindings::encryption::{IntoOutput as _, OutputError};
use eql_bindings::v4::bigint::BigintEq;
use eql_bindings::v4::terms::Hmac256;
use eql_bindings::v4::text::{Text, TextEq, TextOrd, TextOrdOpe, TextOrdOre};
use eql_bindings::v4::LabelError;
use eql_bindings::Identifier;
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, ope, ore_block, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::index::{EqualityTerm, OpeTerm, OreBlockTerm};
use stack_encrypt::output::{list, Encrypted, HList, LabelList, PathSegment, Reader as _};
use stack_encrypt::{segment, DecryptFrom as _, EncryptInto as _, Error, NonEmpty, StackCipher};

/// The value that each test seals.
const EMAIL: &str = "ada@example.com";

/// The cipher of the tests.
type Cipher = StackCipher<common::RecordingKeySource>;

/// What the key source of the tests has been asked for.
type Calls = Arc<Mutex<common::Calls>>;

/// The declaration of the column `users`, `email`: a ciphertext with an
/// equality index, and an order index when one is given. Each segment of
/// the path is a label.
macro_rules! email {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
    };
    ($order:expr) => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .index($order)
            .path(label(segment!("users")))
            .path(label(segment!("email")))
    };
}

/// The declaration of the column `users`, `email`, in the partition of
/// tenant 42, bound to the row 9. The partition and the bind are labels.
macro_rules! tenant_email {
    () => {
        email!()
            .partition(label(TenantId(42u64)))
            .bind(label(UniqueId(9u64)))
    };
}

/// The column `users`, `email`, as the older target takes it.
fn users_email() -> NonEmpty<Identifier> {
    Identifier::for_column("users", "email").expect("a column")
}

/// [`EMAIL`], stored by [`email!`].
async fn declared(cipher: &Cipher) -> TextEq {
    email!()
        .encrypt(EMAIL, &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the value")
        .transcode()
        .expect("a TextEq")
}

/// [`EMAIL`], stored by [`tenant_email!`].
async fn tenant_declared(cipher: &Cipher) -> TextEq {
    tenant_email!()
        .encrypt(EMAIL, &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the value")
        .transcode()
        .expect("a TextEq")
}

/// The declaration of [`tenant_email!`] with a tenant of a `u32`.
macro_rules! u32_tenant_email {
    () => {
        email!()
            .partition(label(TenantId(42u32)))
            .bind(label(UniqueId(9u64)))
    };
}

/// [`EMAIL`], stored by [`u32_tenant_email!`].
async fn u32_tenant_declared(cipher: &Cipher) -> TextEq {
    u32_tenant_email!()
        .encrypt(EMAIL, &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the value")
        .transcode()
        .expect("a TextEq")
}

/// `stored`, opened by [`email!`].
async fn opened(stored: TextEq, cipher: &Cipher) -> Result<String, Error> {
    email!().decrypt_typed(stored.into_output()?, cipher).await
}

/// `stored`, opened by [`tenant_email!`].
async fn tenant_opened(stored: TextEq, cipher: &Cipher) -> Result<String, Error> {
    tenant_email!()
        .decrypt_typed(stored.into_output()?, cipher)
        .await
}

/// `stored`, with `l` read from `labels`, a JSON object.
fn with_l(stored: TextEq, labels: serde_json::Value) -> TextEq {
    let mut json = serde_json::to_value(stored).expect("a TextEq is JSON");
    json["l"] = labels;
    serde_json::from_value(json).expect("the JSON should be a TextEq")
}

/// The number of data keys that the key source has been asked for.
fn keys_requested(calls: &Calls) -> usize {
    let calls = calls.lock().expect("the lock");
    calls.generate.len() + calls.retrieve.len()
}

/// The [`OutputError`] inside `error`, if it is one.
fn output_error(error: &Error) -> Option<&OutputError> {
    match error {
        Error::Other(inner) => inner.downcast_ref(),
        _ => None,
    }
}

/// The output of [`email!`] with `labels` in place of its own.
///
/// The value is sealed under no label. So use it only to test how `l` is
/// written and read. A test that decrypts seals through a declaration with
/// its labels.
async fn labelled<LABELS>(
    labels: LABELS,
    cipher: &Cipher,
) -> Encrypted<String, HList![EqualityTerm], LABELS>
where
    LABELS: LabelList,
{
    let (sealed, path, terms, _) = email!()
        .encrypt(EMAIL, &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the value")
        .into_parts();
    Encrypted::from_parts(sealed, path, terms, labels)
}

mod given_a_text_eq_that_a_declaration_stored {
    use super::*;

    #[tokio::test]
    async fn is_opened_by_the_declaration() {
        let (cipher, _) = common::cipher().await;

        let opened = opened(declared(&cipher).await, &cipher)
            .await
            .expect("the declaration should open the TextEq that it stored");

        assert_eq!(
            opened, EMAIL,
            "the declaration should open the sealed value"
        );
    }

    #[tokio::test]
    async fn is_opened_by_the_declaration_after_a_round_trip_through_json() {
        let (cipher, _) = common::cipher().await;
        let json = serde_json::to_string(&declared(&cipher).await).expect("a TextEq is JSON");

        let stored: TextEq = serde_json::from_str(&json).expect("the JSON is a TextEq");
        let opened = opened(stored, &cipher)
            .await
            .expect("the declaration should open the TextEq read from its JSON");

        assert_eq!(
            opened, EMAIL,
            "the declaration should open the sealed value"
        );
    }

    #[tokio::test]
    async fn gives_back_the_term_and_the_path_that_it_stored() {
        let (cipher, _) = common::cipher().await;
        let output = email!()
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value");
        let term = *output.term::<EqualityTerm, _>().as_bytes();

        let stored: TextEq = output.transcode().expect("a TextEq");
        let back: Encrypted<String, HList![EqualityTerm]> =
            stored.into_output().expect("the typed output");

        assert_eq!(
            back.term::<EqualityTerm, _>().as_bytes(),
            &term,
            "the term from `hm` should be the term of the declaration"
        );
        let segments: Vec<&str> = back
            .path()
            .segments()
            .iter()
            .map(PathSegment::as_str)
            .collect();
        assert_eq!(
            segments,
            ["users", "email"],
            "the path should be the table and the column of `i`"
        );
    }

    #[tokio::test]
    async fn refuses_a_c_that_is_not_a_sealed_value() {
        let (cipher, _) = common::cipher().await;
        let mut json = serde_json::to_value(declared(&cipher).await).expect("a TextEq is JSON");
        json["c"] = serde_json::json!("stack-encrypt:1:AA==");
        let stored: TextEq = serde_json::from_value(json).expect("the JSON should be a TextEq");

        let refused: Result<Encrypted<String, HList![EqualityTerm]>, _> = stored.into_output();

        assert!(
            matches!(refused, Err(OutputError::Ciphertext(_))),
            "a `c` that is not a sealed value should be refused, got: {:?}",
            refused.err()
        );
    }
}

mod given_a_text_eq_for_another_column {
    use super::*;

    /// `stored` with `i` naming `table`, `column`, opened by [`email!`],
    /// and the number of keys requested while it was opened.
    async fn refused(
        stored: TextEq,
        table: &str,
        column: &str,
        cipher: &Cipher,
        calls: &Calls,
    ) -> (Result<String, Error>, usize) {
        let moved = TextEq {
            i: Identifier {
                t: table.to_owned(),
                c: column.to_owned(),
            },
            ..stored
        };
        let before = keys_requested(calls);
        let result = opened(moved, cipher).await;
        (result, keys_requested(calls) - before)
    }

    #[tokio::test]
    async fn refuses_another_table_before_any_key_request() {
        let (cipher, calls) = common::cipher().await;

        let (result, requested) = refused(
            declared(&cipher).await,
            "accounts",
            "email",
            &cipher,
            &calls,
        )
        .await;

        assert!(
            matches!(result, Err(Error::ContextMismatch { .. })),
            "another table should be refused, got: {result:?}"
        );
        assert_eq!(requested, 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_another_column_before_any_key_request() {
        let (cipher, calls) = common::cipher().await;

        let (result, requested) =
            refused(declared(&cipher).await, "users", "name", &cipher, &calls).await;

        assert!(
            matches!(result, Err(Error::ContextMismatch { .. })),
            "another column should be refused, got: {result:?}"
        );
        assert_eq!(requested, 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_a_table_and_a_column_that_are_swapped_before_any_key_request() {
        let (cipher, calls) = common::cipher().await;

        let (result, requested) =
            refused(declared(&cipher).await, "email", "users", &cipher, &calls).await;

        assert!(
            matches!(result, Err(Error::ContextMismatch { .. })),
            "a swapped table and column should be refused, got: {result:?}"
        );
        assert_eq!(requested, 0, "no key should be requested");
    }
}

mod given_a_declaration_with_no_labelled_path_segment {
    use super::*;

    /// The column `users`, `email`, declared with the same segments as
    /// [`email!`], but with no `label(..)`. Such a declaration was not
    /// written for EQL.
    macro_rules! unlabelled_email {
        () => {
            ciphertext()
                .of::<String>()
                .index(equality())
                .path(segment!("users"))
                .path(segment!("email"))
        };
    }

    #[tokio::test]
    async fn refuses_a_text_eq_before_any_key_request() {
        let (cipher, calls) = common::cipher().await;
        let stored = declared(&cipher).await;
        let before = keys_requested(&calls);

        // `i` is always stored, so the output always has the path.
        let output = stored
            .into_output()
            .expect("the TextEq should give its output back");
        let result: Result<String, Error> =
            unlabelled_email!().decrypt_typed(output, &cipher).await;

        assert!(
            matches!(result, Err(Error::ContextMismatch { .. })),
            "a declaration that labels no path segment should refuse the path in `i`, got: {result:?}"
        );
        assert_eq!(
            keys_requested(&calls) - before,
            0,
            "no key should be requested"
        );
    }
}

mod given_a_text_eq_with_labels {
    use super::*;

    #[tokio::test]
    async fn is_opened_by_the_declaration_after_a_round_trip_through_json() {
        let (cipher, _) = common::cipher().await;
        let json =
            serde_json::to_string(&tenant_declared(&cipher).await).expect("a TextEq is JSON");

        let stored: TextEq = serde_json::from_str(&json).expect("the JSON is a TextEq");
        let opened = tenant_opened(stored, &cipher)
            .await
            .expect("the declaration should open the TextEq with its labels");

        assert_eq!(
            opened, EMAIL,
            "the declaration should open the sealed value"
        );
    }

    #[tokio::test]
    async fn refuses_another_tenant_before_any_key_request() {
        let (cipher, calls) = common::cipher().await;
        let stored = with_l(
            tenant_declared(&cipher).await,
            serde_json::json!({"tenant_id": 43, "unique_id": 9}),
        );

        let before = keys_requested(&calls);
        let result = tenant_opened(stored, &cipher).await;

        assert!(
            matches!(result, Err(Error::ContextMismatch { .. })),
            "another tenant should be refused, got: {result:?}"
        );
        assert_eq!(
            keys_requested(&calls) - before,
            0,
            "no key should be requested"
        );
    }

    #[tokio::test]
    async fn refuses_an_l_with_no_tenant() {
        let (cipher, _) = common::cipher().await;
        let stored = with_l(
            tenant_declared(&cipher).await,
            serde_json::json!({"unique_id": 9}),
        );

        let error = tenant_opened(stored, &cipher)
            .await
            .expect_err("an `l` with no tenant should be refused");

        assert!(
            matches!(
                output_error(&error),
                Some(OutputError::Label(LabelError::Missing { key: "tenant_id" }))
            ),
            "the refusal should name the missing tenant, got: {error:?}"
        );
    }

    #[tokio::test]
    async fn reads_a_tenant_of_a_u32_as_a_u64_and_decryption_refuses_the_value() {
        let (cipher, calls) = common::cipher().await;
        let stored = u32_tenant_declared(&cipher).await;
        assert_eq!(
            serde_json::to_value(&stored.l).expect("labels are JSON"),
            serde_json::json!({ "tenant_id": 42, "unique_id": 9 }),
            "a u32 and a u64 of 42 should have the same JSON"
        );

        let before = keys_requested(&calls);
        let result = tenant_opened(stored, &cipher).await;

        assert!(
            matches!(result, Err(Error::Aead)),
            "a value sealed under a tenant of a u32 should not open under a u64, got: {result:?}"
        );
        assert!(
            keys_requested(&calls) > before,
            "decryption should refuse the value after it requests a key"
        );
    }

    #[tokio::test]
    async fn opens_a_tenant_of_a_u32_under_the_declaration_of_a_u32() {
        let (cipher, _) = common::cipher().await;
        let stored = u32_tenant_declared(&cipher).await;

        let opened: String = u32_tenant_email!()
            .decrypt_typed(stored.into_output().expect("the typed output"), &cipher)
            .await
            .expect("the declaration of a u32 should open the value that it stored");

        assert_eq!(
            opened, EMAIL,
            "the declaration should open the sealed value"
        );
    }

    #[tokio::test]
    async fn ignores_a_label_in_l_that_the_declaration_does_not_name() {
        let (cipher, _) = common::cipher().await;
        let stored = with_l(
            tenant_declared(&cipher).await,
            serde_json::json!({
                "tenant_id": 42,
                "unique_id": 9,
                "region": "eu",
            }),
        );

        let opened = tenant_opened(stored, &cipher)
            .await
            .expect("a label that the declaration does not name should be ignored");

        assert_eq!(
            opened, EMAIL,
            "the declaration should open the sealed value"
        );
    }
}

mod given_a_label_of_each_kind {
    use super::*;

    /// The typed output of [`email!`] with one tenant of the type `T`.
    type WithTenant<VALUE> = Encrypted<String, HList![EqualityTerm], HList![TenantId<VALUE>]>;

    #[tokio::test]
    async fn gives_back_a_u128_that_is_wider_than_a_u64() {
        let (cipher, _) = common::cipher().await;
        let stored: TextEq = labelled(list![TenantId(u128::MAX)], &cipher)
            .await
            .transcode()
            .expect("a TextEq");

        let back: WithTenant<u128> = stored.into_output().expect("the u128 should read back");

        assert_eq!(
            back.label::<TenantId<u128>, _>(),
            &TenantId(u128::MAX),
            "the u128 should read back whole"
        );
    }

    #[tokio::test]
    async fn gives_back_text() {
        let (cipher, _) = common::cipher().await;
        let tenant = TenantId(NonEmpty::new("acme".to_owned()).expect("text"));
        let stored: TextEq = labelled(list![tenant], &cipher)
            .await
            .transcode()
            .expect("a TextEq");

        let back: WithTenant<NonEmpty<String>> =
            stored.into_output().expect("the text should read back");

        assert_eq!(
            back.label::<TenantId<NonEmpty<String>>, _>().0.get(),
            "acme",
            "the text should read back"
        );
    }

    #[tokio::test]
    async fn gives_back_bytes() {
        let (cipher, _) = common::cipher().await;
        let tenant = TenantId(NonEmpty::new(vec![1u8, 2, 255]).expect("bytes"));
        let stored: TextEq = labelled(list![tenant], &cipher)
            .await
            .transcode()
            .expect("a TextEq");

        let back: WithTenant<NonEmpty<Vec<u8>>> =
            stored.into_output().expect("the bytes should read back");

        assert_eq!(
            back.label::<TenantId<NonEmpty<Vec<u8>>>, _>().0.get(),
            &vec![1u8, 2, 255],
            "the bytes should read back"
        );
    }

    #[tokio::test]
    async fn refuses_300_of_a_u64_as_a_u8() {
        let (cipher, _) = common::cipher().await;
        let stored: TextEq = labelled(list![TenantId(300u64)], &cipher)
            .await
            .transcode()
            .expect("a TextEq");

        let refused: Result<WithTenant<u8>, _> = stored.into_output();

        assert!(
            matches!(
                refused,
                Err(OutputError::Label(LabelError::Type {
                    key: "tenant_id",
                    ..
                }))
            ),
            "300 is out of the range of a u8, so it should not read back as one, got: {:?}",
            refused.err()
        );
    }
}

mod given_a_text_ord_ore_that_a_declaration_stored {
    use super::*;

    /// [`EMAIL`], stored with an equality index and a block ORE index.
    async fn ore_declared(cipher: &Cipher) -> TextOrdOre {
        email!(ore_block::<String>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value")
            .transcode()
            .expect("a TextOrdOre")
    }

    #[tokio::test]
    async fn gives_back_the_ob_that_it_stored() {
        let (cipher, _) = common::cipher().await;
        let stored = ore_declared(&cipher).await;
        let ob = stored.ob.clone();

        let back: Encrypted<String, HList![EqualityTerm, OreBlockTerm<String>]> =
            stored.into_output().expect("the typed output");

        assert_eq!(
            back.term::<OreBlockTerm<String>, _>(),
            &ob,
            "the term from `ob` should be the stored term"
        );
    }
}

mod given_a_declaration_of_an_option_of_text {
    use super::*;

    /// The declaration of the column `users`, `email`, over text that can
    /// be null.
    macro_rules! nullable_email {
        () => {
            ciphertext()
                .of::<Option<String>>()
                .index(equality())
                .path(label(segment!("users")))
                .path(label(segment!("email")))
        };
    }

    #[tokio::test]
    async fn opens_the_null_that_the_older_target_stored() {
        let (cipher, _) = common::cipher().await;
        let stored: TextEq = None::<String>
            .encrypt_into_with_context(&cipher.default_keyset(), users_email())
            .await
            .expect("the older target should seal the null");

        let opened: Option<String> = nullable_email!()
            .decrypt_typed(stored.into_output().expect("the typed output"), &cipher)
            .await
            .expect("the declaration should open the null of the older target");

        assert_eq!(opened, None, "the null should open as a null");
    }

    #[tokio::test]
    async fn opens_present_text_that_the_declaration_of_text_stored() {
        let (cipher, _) = common::cipher().await;

        let opened: Option<String> = nullable_email!()
            .decrypt_typed(
                declared(&cipher)
                    .await
                    .into_output()
                    .expect("the typed output"),
                &cipher,
            )
            .await
            .expect("a declaration of an Option should open text that is present");

        assert_eq!(opened.as_deref(), Some(EMAIL), "the text should open");
    }
}

mod given_a_c_that_is_not_a_sealed_value_of_the_plaintext {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use stack_encrypt::{SealedValue, SealedValueError};

    use super::*;

    /// `stored`, with the version byte of the local ciphertext in its `c`
    /// set to `version`.
    fn with_ciphertext_version(stored: TextEq, version: u8) -> TextEq {
        let mut json = serde_json::to_value(stored).expect("a TextEq is JSON");
        let c = json["c"].as_str().expect("`c` is text").to_owned();
        let (prefix, body) = c.rsplit_once(':').expect("`c` has a prefix");
        let bytes = STANDARD.decode(body).expect("the body of `c` is base64");
        let sealed = SealedValue::from_bytes(&bytes).expect("a sealed value");
        let (keyset, iv, tag, mut ciphertext) = sealed.into_parts();
        ciphertext[0] = version;
        let sealed = SealedValue::from_parts(keyset, iv, tag, ciphertext).expect("the parts");
        json["c"] = serde_json::json!(format!("{prefix}:{}", STANDARD.encode(sealed.to_bytes())));
        serde_json::from_value(json).expect("the JSON should be a TextEq")
    }

    #[tokio::test]
    async fn returns_the_error_of_the_sealed_value() {
        let (cipher, calls) = common::cipher().await;
        let stored = with_ciphertext_version(declared(&cipher).await, 0xff);
        let before = keys_requested(&calls);

        let refused: Result<Encrypted<String, HList![EqualityTerm]>, _> = stored.into_output();

        assert!(
            matches!(
                refused,
                Err(OutputError::SealedValue(
                    SealedValueError::UnknownCiphertextVersion(0xff)
                ))
            ),
            "a `c` of an unknown version should be refused with its error, got: {:?}",
            refused.err()
        );
        assert_eq!(keys_requested(&calls), before, "no key should be requested");
    }
}

mod given_a_text_ord_that_a_declaration_stored {
    use super::*;

    #[tokio::test]
    async fn gives_back_the_op_that_it_stored() {
        let (cipher, _) = common::cipher().await;
        let stored: TextOrd = email!(ope::<String>())
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value")
            .transcode()
            .expect("a TextOrd");
        let op = stored.op.clone();

        let back: Encrypted<String, HList![EqualityTerm, OpeTerm<String>]> =
            stored.into_output().expect("the typed output");

        assert_eq!(
            back.term::<OpeTerm<String>, _>(),
            &op,
            "the term from `op` should be the stored term"
        );
    }
}

/// The tests of one stored text type, in a module named `$module`. The
/// value is stored by `$declaration`, then opened by that declaration and
/// by the older target. The value that the older target stored is opened
/// by the declaration.
macro_rules! opened_both_ways {
    ($module:ident, $stored:ty, $declaration:expr) => {
        mod $module {
            use super::*;

            /// [`EMAIL`], stored by the declaration.
            async fn declared(cipher: &Cipher) -> $stored {
                $declaration
                    .encrypt(EMAIL, &cipher.default_keyset())
                    .typed()
                    .await
                    .expect("the declaration should seal the value")
                    .transcode()
                    .expect(concat!("a ", stringify!($stored)))
            }

            #[tokio::test]
            async fn is_opened_by_the_declaration_that_stored_it() {
                let (cipher, _) = common::cipher().await;
                let stored = declared(&cipher).await;

                let opened: String = $declaration
                    .decrypt_typed(stored.into_output().expect("the typed output"), &cipher)
                    .await
                    .expect("the declaration should open the value that it stored");

                assert_eq!(
                    opened,
                    EMAIL,
                    "{}: the declaration should open the sealed value",
                    stringify!($stored)
                );
            }

            #[tokio::test]
            async fn is_opened_by_the_older_target() {
                let (cipher, _) = common::cipher().await;
                let stored = declared(&cipher).await;

                let opened = String::decrypt_from_with_context(stored, &cipher, users_email())
                    .await
                    .expect("the older target should open the value of the declaration");

                assert_eq!(
                    opened,
                    EMAIL,
                    "{}: the older target should open the sealed value",
                    stringify!($stored)
                );
            }

            #[tokio::test]
            async fn opens_the_value_of_the_older_target_after_a_round_trip_through_json() {
                let (cipher, _) = common::cipher().await;
                let older: $stored = EMAIL
                    .to_owned()
                    .encrypt_into_with_context(&cipher.default_keyset(), users_email())
                    .await
                    .expect("the older target should seal the value");
                let json = serde_json::to_string(&older).expect("the stored type is JSON");
                let stored: $stored = serde_json::from_str(&json).expect("the JSON is the type");

                let opened: String = $declaration
                    .decrypt_typed(stored.into_output().expect("the typed output"), &cipher)
                    .await
                    .expect("the declaration should open the value of the older target");

                assert_eq!(
                    opened,
                    EMAIL,
                    "{}: the declaration should open the sealed value",
                    stringify!($stored)
                );
            }
        }
    };
}

mod given_each_text_type {
    use super::*;

    opened_both_ways!(
        text,
        Text,
        ciphertext()
            .of::<String>()
            .path(label(segment!("users")))
            .path(label(segment!("email")))
    );
    opened_both_ways!(text_eq, TextEq, email!());
    opened_both_ways!(text_ord_ore, TextOrdOre, email!(ore_block::<String>()));
    opened_both_ways!(text_ord, TextOrd, email!(ope::<String>()));
    opened_both_ways!(text_ord_ope, TextOrdOpe, email!(ope::<String>()));
}

mod given_a_text_eq_with_a_tenant_that_the_caller_gives {
    use super::*;

    /// The declaration of the column `users`, `email`, in the partition of
    /// a tenant that the caller gives. The partition is a label.
    macro_rules! given_tenant_email {
        () => {
            email!().partition(label(given::<TenantId<u64>>()))
        };
    }

    /// [`EMAIL`], stored by [`given_tenant_email!`] for the tenant 7.
    async fn stored_for_tenant_7(cipher: &Cipher) -> TextEq {
        given_tenant_email!()
            .encrypt(EMAIL, &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(7))
            .await
            .expect("the declaration should seal the value")
            .transcode()
            .expect("a TextEq")
    }

    #[tokio::test]
    async fn opens_the_row_of_the_tenant_that_the_call_expects() {
        let (cipher, _) = common::cipher().await;
        let stored = stored_for_tenant_7(&cipher).await;

        let opened: String = given_tenant_email!()
            .decrypt_typed(stored.into_output().expect("the typed output"), &cipher)
            .expect(TenantId(7u64))
            .await
            .expect("the row of the tenant that the call expects should open");

        assert_eq!(
            opened, EMAIL,
            "the row of the tenant 7 should open for the tenant 7"
        );
    }

    #[tokio::test]
    async fn refuses_the_row_of_another_tenant_before_any_key_request() {
        let (cipher, calls) = common::cipher().await;
        let stored = stored_for_tenant_7(&cipher).await;
        let before = keys_requested(&calls);

        let result: Result<String, Error> = given_tenant_email!()
            .decrypt_typed(stored.into_output().expect("the typed output"), &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(result, Err(Error::ContextMismatch { .. })),
            "`.expect(TenantId(42))` should refuse the row of the tenant 7, got: {result:?}"
        );
        assert_eq!(
            keys_requested(&calls) - before,
            0,
            "no key should be requested"
        );
    }
}

mod given_a_c_of_a_sealed_i64_in_a_text_eq {
    use super::*;

    #[tokio::test]
    async fn is_given_back_and_refused_when_it_is_opened_after_a_key_request() {
        let (cipher, calls) = common::cipher().await;
        let integer: BigintEq = 42i64
            .encrypt_into_with_context(&cipher.default_keyset(), users_email())
            .await
            .expect("the older target should seal the integer");
        let stored = TextEq {
            c: integer.c,
            ..declared(&cipher).await
        };

        // Text has no fixed width, so `into_output` has no length to
        // compare with the sealed value.
        let output: Encrypted<String, HList![EqualityTerm]> = stored
            .into_output()
            .expect("the check before a key request should not see the plaintext of `c`");
        let before = keys_requested(&calls);
        let result: Result<String, Error> = email!().decrypt_typed(output, &cipher).await;

        assert!(
            matches!(result, Err(Error::OpenedType { .. })),
            "a sealed i64 should not open as text, got: {result:?}"
        );
        assert!(
            keys_requested(&calls) > before,
            "the refusal should come after a key request"
        );
    }
}

mod given_a_stored_value_that_is_not_read {
    use super::*;

    #[tokio::test]
    async fn refuses_a_column_that_ends_in_a_space() {
        let (cipher, _) = common::cipher().await;
        let stored = TextEq {
            i: Identifier {
                t: "users".to_owned(),
                c: "email ".to_owned(),
            },
            ..declared(&cipher).await
        };

        let refused: Result<Encrypted<String, HList![EqualityTerm]>, _> = stored.into_output();

        assert!(
            matches!(refused, Err(OutputError::StoredPath(_))),
            "a column that is not a path segment should be refused, got: {:?}",
            refused.err()
        );
    }

    #[tokio::test]
    async fn refuses_an_hm_that_is_not_hex() {
        let (cipher, _) = common::cipher().await;
        let stored = TextEq {
            hm: Hmac256("not hex".to_owned()),
            ..declared(&cipher).await
        };

        let refused: Result<Encrypted<String, HList![EqualityTerm]>, _> = stored.into_output();

        assert!(
            matches!(
                refused,
                Err(OutputError::TermNotRead { term })
                    if term == std::any::type_name::<EqualityTerm>()
            ),
            "an `hm` that is not hex should be refused, got: {:?}",
            refused.err()
        );
    }

    #[tokio::test]
    async fn refuses_an_hm_of_another_length() {
        let (cipher, _) = common::cipher().await;
        let stored = TextEq {
            hm: Hmac256("00".to_owned()),
            ..declared(&cipher).await
        };

        let refused: Result<Encrypted<String, HList![EqualityTerm]>, _> = stored.into_output();

        assert!(
            matches!(
                refused,
                Err(OutputError::TermNotRead { term })
                    if term == std::any::type_name::<EqualityTerm>()
            ),
            "an `hm` of one byte should be refused, got: {:?}",
            refused.err()
        );
    }
}
