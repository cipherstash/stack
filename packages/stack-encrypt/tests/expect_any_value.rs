//! A decryption that accepts any value of a label:
//! `expect(any::<TenantId<u64>>())`.
//!
//! One call opens the values of two tenants, or of two rows. The one check
//! that `any` turns off is the comparison with a value of the caller. Each
//! test here also counts the key requests.
//!
//! The calls that do not compile are in `tests/ui/expect_*.rs`. The same
//! calls of a declaration as data are in `tests/records_of_data.rs`.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, SentDescriptors};
use stack_encrypt::context::{from_field, given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::{any, DecryptionDeclaration as _};
use stack_encrypt::encrypt::{
    ciphertext, passthrough, record, sequence, Declaration as _, EncryptionDeclaration as _,
    RecordDeclaration as _,
};
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{segment, Decrypt, Encrypt, Error, SealedValue};
use zeroize::Zeroize;

/// The number of requests to retrieve keys so far, and none after.
fn take_retrievals(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    let mut sent = sent.lock().expect("the lock");
    let retrievals = sent.retrieve.len();
    sent.retrieve.clear();
    retrievals
}

/// The plaintext of one note of a tenant.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Note {
    tenant: u64,
    body: String,
}

/// The note of the tenant `tenant`.
fn note(tenant: u64) -> Note {
    Note {
        tenant,
        body: format!("the note of the tenant {tenant}"),
    }
}

/// A note of the tenant 42, and a note of the tenant 43.
fn notes_of_two_tenants() -> Vec<Note> {
    vec![note(42), note(43)]
}

/// The record of a note, in the partition `$partition`.
macro_rules! note_record {
    ($partition:expr) => {
        record()
            .path(segment!("notes"))
            .partition($partition)
            .field("tenant", passthrough().of::<u64>())
            .field("body", ciphertext().of::<String>().path(segment!("body")))
    };
}

/// A text under a tenant and a row that the caller gives. Both are labels.
macro_rules! text {
    () => {
        ciphertext()
            .of::<String>()
            .path(segment!("texts"))
            .partition(label(given::<TenantId<u64>>()))
            .bind(label(given::<UniqueId<u64>>()))
    };
}

/// The output of [`text!`] for the tenant `$tenant` and the row `$row`.
macro_rules! sealed_text {
    ($cipher:expr, $tenant:expr, $row:expr) => {
        text!()
            .encrypt(
                format!("tenant {}, row {}", $tenant, $row),
                &$cipher.default_keyset(),
            )
            .typed()
            .with_partition(TenantId($tenant))
            .with_bind(UniqueId($row))
            .await
            .expect("the typed call should seal the text")
    };
}

mod given_a_labelled_partition_from_the_caller {
    use super::*;

    #[tokio::test]
    async fn one_call_opens_the_rows_of_two_tenants() {
        let (cipher, sent) = recording_cipher().await;
        let rows = vec![
            sealed_text!(cipher, 42u64, 7u64),
            sealed_text!(cipher, 43u64, 7u64),
        ];

        let opened: Vec<String> = sequence()
            .each(text!())
            .decrypt_typed(rows, &cipher)
            .expect(any::<TenantId<u64>>())
            .expect(UniqueId(7u64))
            .await
            .expect("the rows of both tenants should open");

        assert_eq!(
            opened,
            ["tenant 42, row 7", "tenant 43, row 7"],
            "each row should open to its text"
        );
        assert_eq!(
            take_retrievals(&sent),
            1,
            "the two rows should need one request"
        );
    }

    #[tokio::test]
    async fn a_stated_tenant_refuses_the_row_of_another_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let rows = vec![
            sealed_text!(cipher, 42u64, 7u64),
            sealed_text!(cipher, 43u64, 7u64),
        ];

        let refused: Result<Vec<String>, Error> = sequence()
            .each(text!())
            .decrypt_typed(rows, &cipher)
            .expect(TenantId(42u64))
            .expect(any::<UniqueId<u64>>())
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the row of the tenant 43 should be refused, got: {refused:?}"
        );
        assert_eq!(take_retrievals(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn the_other_label_is_checked_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;

        for in_a_tuple in [true, false] {
            let row = sealed_text!(cipher, 42u64, 7u64);
            let call = text!().decrypt_typed::<String, _>(row, &cipher);
            let refused = match in_a_tuple {
                true => call.expect((any::<TenantId<u64>>(), UniqueId(8u64))).await,
                false => {
                    call.expect(UniqueId(8u64))
                        .expect(any::<TenantId<u64>>())
                        .await
                }
            };

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "the row 7 should be refused for the row 8 (tuple: {in_a_tuple}), got: {refused:?}"
            );
            assert_eq!(take_retrievals(&sent), 0, "no key should be requested");
        }
    }
}

mod given_a_labelled_bind_from_the_caller {
    use super::*;

    #[tokio::test]
    async fn one_call_opens_two_rows_of_one_tenant() {
        let (cipher, sent) = recording_cipher().await;
        let rows = vec![
            sealed_text!(cipher, 42u64, 7u64),
            sealed_text!(cipher, 42u64, 8u64),
        ];

        let opened: Vec<String> = sequence()
            .each(text!())
            .decrypt_typed(rows, &cipher)
            .expect((TenantId(42u64), any::<UniqueId<u64>>()))
            .await
            .expect("both rows should open");

        assert_eq!(
            opened,
            ["tenant 42, row 7", "tenant 42, row 8"],
            "each row should open to its text"
        );
        assert_eq!(
            take_retrievals(&sent),
            1,
            "the two rows should need one request"
        );
    }
}

mod given_a_partition_read_from_a_field {
    use super::*;

    /// One call opens the notes of both tenants from a record with the
    /// partition `$partition`. A call for the tenant 42 is refused.
    macro_rules! check_two_tenants {
        ($partition:expr) => {{
            let (cipher, sent) = recording_cipher().await;
            let notes = || sequence().each(note_record!($partition));
            let sealed = || async {
                notes()
                    .encrypt(notes_of_two_tenants(), &cipher.default_keyset())
                    .typed()
                    .await
                    .expect("the typed call should seal the notes")
            };

            let opened: Vec<Note> = notes()
                .decrypt_typed(sealed().await, &cipher)
                .expect(any::<TenantId<u64>>())
                .await
                .expect("the notes of both tenants should open");
            let to_open = take_retrievals(&sent);
            let refused: Result<Vec<Note>, Error> = notes()
                .decrypt_typed(sealed().await, &cipher)
                .expect(TenantId(42u64))
                .await;

            assert_eq!(
                opened,
                notes_of_two_tenants(),
                "each note should open as its own"
            );
            assert_eq!(to_open, 1, "the two notes should need one request");
            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "the note of the tenant 43 should be refused, got: {refused:?}"
            );
            assert_eq!(
                take_retrievals(&sent),
                0,
                "the refused call should request no key"
            );
        }};
    }

    #[tokio::test]
    async fn one_call_opens_the_rows_of_two_tenants() {
        check_two_tenants!(from_field::<TenantId<u64>>("tenant"));
    }

    #[tokio::test]
    async fn one_call_opens_the_labelled_rows_of_two_tenants() {
        check_two_tenants!(label(from_field::<TenantId<u64>>("tenant")));
    }

    #[tokio::test]
    async fn a_field_alone_opens_for_any_tenant() {
        let (cipher, sent) = recording_cipher().await;
        let body = record()
            .path(segment!("notes"))
            .partition(label(from_field::<TenantId<u64>>("tenant")))
            .only(ciphertext().of::<String>().path(segment!("body")));
        let sealed = body
            .encrypt(String::from("the body"), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(43u64))
            .await
            .expect("the field alone should seal the body");

        let opened: String = body
            .decrypt_typed(sealed, &cipher)
            .expect(any::<TenantId<u64>>())
            .await
            .expect("the body should open for any tenant");

        assert_eq!(
            opened, "the body",
            "the body should open to what was sealed"
        );
        assert_eq!(take_retrievals(&sent), 1, "the body should need its key");
    }

    #[tokio::test]
    async fn the_tree_route_opens_any_tenant_and_checks_a_stated_one() {
        let (cipher, sent) = recording_cipher().await;
        let notes = || note_record!(from_field::<TenantId<u64>>("tenant"));
        let sealed = || async {
            notes()
                .encrypt(note(43), &cipher.default_keyset())
                .await
                .expect("the record should seal the note")
        };

        let opened: Note = notes()
            .decrypt(sealed().await, &cipher)
            .expect(any::<TenantId<u64>>())
            .await
            .expect("the note should open for any tenant");
        let to_open = take_retrievals(&sent);
        let refused: Result<Note, Error> = notes()
            .decrypt(sealed().await, &cipher)
            .expect(any::<TenantId<u64>>())
            .expect(TenantId(42u64))
            .await;

        assert_eq!(opened, note(43), "the note should open as it was sealed");
        assert_eq!(to_open, 1, "the note should need its key");
        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a stated tenant should be checked beside `any`, got: {refused:?}"
        );
        assert_eq!(take_retrievals(&sent), 0, "no key should be requested");
    }
}

/// A text as a row stores it, with the tenant that the caller gives.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
#[stash(path = "texts", partition(label, TenantId<u64>))]
struct StoredText {
    sealed: SealedValue,
    tenant: TenantId<u64>,
}

/// The body of a note, with the tenant of its record as a label.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct LabelledBody {
    sealed: SealedValue,
    tenant: TenantId<u64>,
}

/// The body of a note, with no label.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Body {
    sealed: SealedValue,
}

/// A note as a stored record, in the partition of its own tenant. The
/// partition is a label.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Note, path = "notes", partition(label, TenantId<u64> = field(tenant)))]
struct LabelledNote {
    #[stash(passthrough)]
    tenant: u64,
    body: LabelledBody,
}

/// A note as a stored record, in the partition of its own tenant. The
/// partition is not a label.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Note, path = "notes", partition(TenantId<u64> = field(tenant)))]
struct UnlabelledNote {
    #[stash(passthrough)]
    tenant: u64,
    body: Body,
}

mod given_a_stored_call {
    use super::*;

    #[tokio::test]
    async fn one_call_opens_the_stored_rows_of_two_tenants() {
        let (cipher, sent) = recording_cipher().await;
        let stored: Vec<LabelledNote> = cipher
            .default_keyset()
            .encrypt_stored(notes_of_two_tenants())
            .await
            .expect("the stored call should seal the notes");

        let opened: Vec<Note> = cipher
            .decrypt_stored(stored)
            .expect(any::<TenantId<u64>>())
            .await
            .expect("the notes of both tenants should open");

        assert_eq!(
            opened,
            notes_of_two_tenants(),
            "each note should open as its own"
        );
        assert_eq!(
            take_retrievals(&sent),
            1,
            "the two notes should need one request"
        );
    }

    #[tokio::test]
    async fn one_call_opens_two_stored_values_with_a_given_tenant() {
        let (cipher, sent) = recording_cipher().await;
        let mut rows: Vec<StoredText> = Vec::new();
        for tenant in [42u64, 43] {
            rows.push(
                cipher
                    .default_keyset()
                    .encrypt_stored(format!("tenant {tenant}"))
                    .with_partition(TenantId(tenant))
                    .await
                    .expect("the stored call should seal the text"),
            );
        }

        let opened: Vec<String> = cipher
            .decrypt_stored(rows)
            .expect(any::<TenantId<u64>>())
            .await
            .expect("the texts of both tenants should open");

        assert_eq!(
            opened,
            ["tenant 42", "tenant 43"],
            "each text should open to what was sealed"
        );
        assert_eq!(
            take_retrievals(&sent),
            1,
            "the two texts should need one request"
        );
    }
}

mod given_a_row_whose_tenant_was_changed {
    use super::*;

    /// `note` sealed by the stored call, as a `STORED`.
    macro_rules! sealed {
        ($cipher:expr, $stored:ty) => {{
            let stored: $stored = $cipher
                .default_keyset()
                .encrypt_stored(note(42))
                .await
                .expect("the stored call should seal the note");
            stored
        }};
    }

    #[tokio::test]
    async fn a_field_that_differs_from_its_label_is_refused_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let mut of_the_field = sealed!(cipher, LabelledNote);
        of_the_field.tenant = 43;
        let mut of_the_label = sealed!(cipher, LabelledNote);
        of_the_label.body.tenant = TenantId(43);

        for changed in [of_the_field, of_the_label] {
            let refused: Result<Note, Error> = cipher
                .decrypt_stored(changed)
                .expect(any::<TenantId<u64>>())
                .await;

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "a field and a label that differ should be refused, got: {refused:?}"
            );
            assert_eq!(take_retrievals(&sent), 0, "no key should be requested");
        }
    }

    #[tokio::test]
    async fn a_field_and_a_label_that_agree_do_not_open_under_another_tenant() {
        let (cipher, sent) = recording_cipher().await;
        let mut changed = sealed!(cipher, LabelledNote);
        changed.tenant = 43;
        changed.body.tenant = TenantId(43);

        let refused: Result<Note, Error> = cipher
            .decrypt_stored(changed)
            .expect(any::<TenantId<u64>>())
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "the context of the tenant 43 should not open the note, got: {refused:?}"
        );
        assert_eq!(take_retrievals(&sent), 1, "the key should be requested");
    }

    #[tokio::test]
    async fn a_field_with_no_label_does_not_open_under_another_tenant() {
        let (cipher, sent) = recording_cipher().await;
        let mut changed = sealed!(cipher, UnlabelledNote);
        changed.tenant = 43;

        let refused: Result<Note, Error> = cipher
            .decrypt_stored(changed)
            .expect(any::<TenantId<u64>>())
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "the context of the tenant 43 should not open the note, got: {refused:?}"
        );
        assert_eq!(take_retrievals(&sent), 1, "the key should be requested");
    }

    #[tokio::test]
    async fn a_label_from_the_caller_does_not_open_under_another_tenant() {
        let (cipher, sent) = recording_cipher().await;
        let mut changed: StoredText = cipher
            .default_keyset()
            .encrypt_stored(String::from("the text"))
            .with_partition(TenantId(42u64))
            .await
            .expect("the stored call should seal the text");
        changed.tenant = TenantId(43);

        let refused: Result<String, Error> = cipher
            .decrypt_stored(changed)
            .expect(any::<TenantId<u64>>())
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "the context of the tenant 43 should not open the text, got: {refused:?}"
        );
        assert_eq!(take_retrievals(&sent), 1, "the key should be requested");
    }
}
