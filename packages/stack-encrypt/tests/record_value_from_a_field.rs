//! A stored record whose bind or partition reads its value from a
//! passthrough field of the plaintext: `bind(UniqueId<u64> = field(id))`.
//!
//! Encryption reads the value from the plaintext. Decryption reads it from
//! the passthrough field of the stored record. Each record of a batch has
//! the key context of its own value. A batch makes one request to generate
//! the keys, and one request to retrieve the keys.
//!
//! The records and calls that do not compile are in
//! `tests/ui/derive_record_field_value_*.rs`, `tests/ui/from_field_*.rs`,
//! and `tests/ui/stored_call_with_a_value_read_from_a_field.rs`.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{from_field, given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, passthrough, record, sequence, Declaration as _,
    EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::error::refusal::Reason;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::{EncryptedFrom, StoredLabels, TranscodeError};
use stack_encrypt::output::{
    self, DeserializeLabel, Entry, HCons, IntoOutput, Label, Map, Reader as _, UnderContext,
};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{
    segment, CipherText, Decrypt, Encrypt, Error, NonEmpty, SealedValue, StackCipher,
    StackCipherText,
};
use zeroize::Zeroize;

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

/// Each label as the JSON of its value, under its key.
#[derive(Debug, Default, Clone, PartialEq)]
struct Labels(std::collections::BTreeMap<&'static str, serde_json::Value>);

impl StoredLabels for Labels {
    type Error = TranscodeError;

    fn with_label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, TranscodeError> {
        let value = serde_json::to_value(label.value())
            .map_err(|_| TranscodeError::LabelNotStored { key: LABEL::KEY })?;
        match self.0.insert(LABEL::KEY, value) {
            Some(_) => Err(TranscodeError::LabelNotStored { key: LABEL::KEY }),
            None => Ok(self),
        }
    }

    fn label<LABEL: DeserializeLabel>(&self) -> Result<LABEL, TranscodeError> {
        let value = self
            .0
            .get(LABEL::KEY)
            .ok_or(TranscodeError::LabelMissing { key: LABEL::KEY })?;
        LABEL::deserialize_label(value)
            .map_err(|_| TranscodeError::LabelMissing { key: LABEL::KEY })
    }
}

/// The labels are their own encrypted component, for every plaintext.
impl<T> EncryptedFrom<T> for Labels {
    type Component = Labels;
    type Error = core::convert::Infallible;

    fn from_component(labels: Labels) -> Result<Self, Self::Error> {
        Ok(labels)
    }

    fn try_into_component(self) -> Result<Labels, Self::Error> {
        Ok(self)
    }
}

/// A text with no path and no label: its sealed value and its equality
/// term.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Token {
    sealed: SealedValue,
    hash: EqualityTerm,
}

/// A text with every label of its record: its sealed value, the labels,
/// and its equality term.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Text {
    sealed: SealedValue,
    labels: Labels,
    hash: EqualityTerm,
}

/// The descriptors of each key request so far, and no more after.
fn take_descriptors(sent: &Arc<Mutex<SentDescriptors>>) -> (Vec<String>, Vec<String>) {
    let mut sent = sent.lock().expect("the lock");
    let generated = sent.generated();
    let retrieved = sent.retrieved();
    sent.generate.clear();
    sent.retrieve.clear();
    (generated, retrieved)
}

/// The number of key requests of each kind so far: `(generate, retrieve)`.
fn key_requests(sent: &Arc<Mutex<SentDescriptors>>) -> (usize, usize) {
    let sent = sent.lock().expect("the lock");
    (sent.generate.len(), sent.retrieve.len())
}

/// The plaintext of one account.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Account {
    id: u64,
    email: String,
    phone: String,
}

/// The account `id`, with the email `email` and the phone `phone`.
fn account(id: u64, email: &str, phone: &str) -> Account {
    Account {
        id,
        email: email.to_owned(),
        phone: phone.to_owned(),
    }
}

/// The account 7 of Ada.
fn ada() -> Account {
    account(7, "ada@example.com", "+61 400 000 007")
}

/// The account 8 of Grace.
fn grace() -> Account {
    account(8, "grace@example.com", "+61 400 000 008")
}

/// One account as a stored record of `accounts`, bound to its own id. The
/// id is stored in the clear, beside the encrypted fields.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(UniqueId<u64> = field(id)))]
struct EncryptedAccount {
    #[stash(passthrough)]
    id: u64,
    email: Token,
    phone: Token,
}

/// The record of an account, written by hand, with the bind given by the
/// caller.
macro_rules! given_accounts {
    () => {
        record()
            .path(segment!("accounts"))
            .bind(given::<UniqueId<u64>>())
            .field("id", passthrough().of::<u64>())
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("email")),
            )
            .field(
                "phone",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("phone")),
            )
    };
}

/// The record of an account, written by hand, with the bind read from the
/// field `id`.
macro_rules! accounts {
    () => {
        record()
            .path(segment!("accounts"))
            .bind(from_field::<UniqueId<u64>>("id"))
            .field("id", passthrough().of::<u64>())
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("email")),
            )
            .field(
                "phone",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("phone")),
            )
    };
}

/// `account` sealed by the stored call.
async fn sealed(cipher: &Cipher, account: Account) -> EncryptedAccount {
    cipher
        .default_keyset()
        .encrypt_stored(account)
        .await
        .expect("the call should seal the record")
}

mod given_a_bind_read_from_a_field {
    use super::*;

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let stored = sealed(&cipher, ada()).await;

        assert_eq!(stored.id, 7, "the record should store the id in the clear");
        let opened: Account = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");
        assert_eq!(
            opened,
            ada(),
            "the record should open to the account that it sealed"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_bind_given_by_the_caller() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let stored = sealed(&cipher, ada()).await;
        let (derived_generated, _) = take_descriptors(&sent);
        let output = given_accounts!()
            .encrypt(ada(), &keyset)
            .typed()
            .with_bind(UniqueId(7u64))
            .await
            .expect("the record with a given bind should seal the account");
        let (given_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, given_generated,
            "the bind read from the field should send the key descriptors of the bind 7 given \
             by the caller"
        );
        // Each opens what the other sealed, so the AADs agree too.
        let opened: Account = given_accounts!()
            .decrypt_typed(
                stored
                    .into_output()
                    .expect("the record should give its output back"),
                &cipher,
            )
            .with_bind(UniqueId(7u64))
            .await
            .expect("the record with a given bind should open the record");
        assert_eq!(opened, ada(), "the given bind 7 should open the record");
        let stored: EncryptedAccount = output
            .transcode()
            .expect("the record should read the output");
        let opened: Account = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open what the record with a given bind sealed");
        assert_eq!(
            opened,
            ada(),
            "the record should open the output of the record with a given bind"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_record_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let stored = sealed(&cipher, ada()).await;
        let (derived_generated, _) = take_descriptors(&sent);
        let output = accounts!()
            .encrypt(ada(), &keyset)
            .typed()
            .await
            .expect("the record written by hand should seal the account");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the record and the record written by hand should send the same key descriptors"
        );
        let opened: Account = accounts!()
            .decrypt_typed(
                stored
                    .into_output()
                    .expect("the record should give its output back"),
                &cipher,
            )
            .await
            .expect("the record written by hand should open the record");
        assert_eq!(opened, ada(), "the record written by hand should open it");
        let stored: EncryptedAccount = output
            .transcode()
            .expect("the record should read the output");
        assert_eq!(stored.id, 7, "the record should read the id of the output");
    }

    #[tokio::test]
    async fn the_tree_route_seals_and_opens_the_record() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let encrypt = || accounts!().encrypt(ada(), &keyset);
        let encrypted = encrypt()
            .await
            .expect("the record should seal the account on the tree route");
        let (tree_generated, _) = take_descriptors(&sent);
        let _ = given_accounts!()
            .encrypt(ada(), &keyset)
            .with_bind(UniqueId(7u64))
            .await
            .expect("the record with a given bind should seal the account");
        let (given_generated, _) = take_descriptors(&sent);
        let opened: Account = accounts!()
            .decrypt(encrypted, &cipher)
            .await
            .expect("the record should open on the tree route");
        let opened_given: Account = given_accounts!()
            .decrypt(
                encrypt().await.expect("the record should seal the account"),
                &cipher,
            )
            .with_bind(UniqueId(7u64))
            .await
            .expect("the given bind 7 should open the record");

        assert_eq!(
            tree_generated, given_generated,
            "the tree route should send the key descriptors of the bind 7 given by the caller"
        );
        assert_eq!(
            (opened, opened_given),
            (ada(), ada()),
            "the record should open to the account that it sealed"
        );
    }

    #[tokio::test]
    async fn a_batch_binds_each_record_to_its_own_id() {
        let (cipher, sent) = recording_cipher().await;
        take_descriptors(&sent);

        let stored: Vec<EncryptedAccount> = cipher
            .default_keyset()
            .encrypt_stored(vec![ada(), grace()])
            .await
            .expect("the call should seal the batch");
        let (batch_generated, _) = take_descriptors(&sent);
        let _ = sealed(&cipher, ada()).await;
        let (ada_generated, _) = take_descriptors(&sent);
        let _ = sealed(&cipher, grace()).await;
        let (grace_generated, _) = take_descriptors(&sent);

        assert_eq!(
            batch_generated,
            [ada_generated, grace_generated].concat(),
            "each record of the batch should have the key context of its own id"
        );
        let opened: Vec<Account> = cipher
            .decrypt_stored(stored)
            .await
            .expect("the batch should open");
        assert_eq!(
            opened,
            vec![ada(), grace()],
            "the batch should open to the accounts that it sealed, in order"
        );
    }

    #[tokio::test]
    async fn the_tree_route_of_a_sequence_binds_each_record_to_its_own_id() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let encrypted = sequence()
            .each(accounts!())
            .encrypt(vec![ada(), grace()], &keyset)
            .await
            .expect("the sequence should seal the accounts on the tree route");
        let (sequence_generated, _) = take_descriptors(&sent);
        let _ = accounts!()
            .encrypt(ada(), &keyset)
            .await
            .expect("the record should seal the account of Ada");
        let (ada_generated, _) = take_descriptors(&sent);
        let _ = accounts!()
            .encrypt(grace(), &keyset)
            .await
            .expect("the record should seal the account of Grace");
        let (grace_generated, _) = take_descriptors(&sent);
        let opened: Vec<Account> = sequence()
            .each(accounts!())
            .decrypt(encrypted, &cipher)
            .await
            .expect("the sequence should open on the tree route");

        assert_eq!(
            sequence_generated,
            [ada_generated, grace_generated].concat(),
            "each record of the sequence should have the key context of its own id"
        );
        assert_eq!(
            opened,
            vec![ada(), grace()],
            "the sequence should open to the accounts that it sealed, in order"
        );
    }

    #[tokio::test]
    async fn a_batch_has_one_key_request_each_way() {
        let (cipher, sent) = recording_cipher().await;

        let stored: Vec<EncryptedAccount> = cipher
            .default_keyset()
            .encrypt_stored(vec![ada(), grace()])
            .await
            .expect("the call should seal the batch");
        let _: Vec<Account> = cipher
            .decrypt_stored(stored)
            .await
            .expect("the batch should open");

        assert_eq!(
            key_requests(&sent),
            (1, 1),
            "a batch should request its keys once to seal and once to open"
        );
    }
}

mod what_the_bind_protects {
    use super::*;

    #[tokio::test]
    async fn refuses_a_sealed_field_moved_to_a_record_with_another_id() {
        let (cipher, sent) = recording_cipher().await;
        let ada = sealed(&cipher, ada()).await;
        let mut grace = sealed(&cipher, grace()).await;
        grace.email = ada.email;
        take_descriptors(&sent);

        let refused: Result<Account, Error> = cipher.decrypt_stored(grace).await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "the email of the record 7 should not open in the record 8, got {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_changed_id() {
        let (cipher, _) = recording_cipher().await;
        let mut stored = sealed(&cipher, ada()).await;
        stored.id = 9;

        let refused: Result<Account, Error> = cipher.decrypt_stored(stored).await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "a record sealed under the id 7 should not open under the id 9, got {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_two_swapped_ids() {
        let (cipher, _) = recording_cipher().await;
        let mut ada = sealed(&cipher, ada()).await;
        let mut grace = sealed(&cipher, grace()).await;
        std::mem::swap(&mut ada.id, &mut grace.id);

        let refused: Result<Vec<Account>, Error> = cipher.decrypt_stored(vec![ada, grace]).await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "two records with their ids swapped should not open, got {refused:?}"
        );
    }

    #[tokio::test]
    async fn opens_a_whole_record_copied_over_another_as_the_record_it_copies() {
        let (cipher, _) = recording_cipher().await;
        let ada = sealed(&cipher, ada()).await;
        // Nothing binds the place of the record in the store. A whole record
        // copied over another has its own id in it.
        let grace = ada.clone();

        let opened: Account = cipher
            .decrypt_stored(grace)
            .await
            .expect("a whole record should open wherever it is stored");

        assert_eq!(
            opened,
            ada_account(),
            "a whole record copied over another should open as the record it copies"
        );
    }

    #[tokio::test]
    async fn two_records_with_one_id_share_a_key_context() {
        let (cipher, sent) = recording_cipher().await;
        take_descriptors(&sent);

        let ada = sealed(&cipher, ada_account()).await;
        let (ada_generated, _) = take_descriptors(&sent);
        let mut other = sealed(&cipher, account(7, "other@example.com", "+61 400 000 070")).await;
        let (other_generated, _) = take_descriptors(&sent);
        other.email = ada.email;

        assert_eq!(
            ada_generated, other_generated,
            "two records with the id 7 should have one key context"
        );
        let opened: Account = cipher
            .decrypt_stored(other)
            .await
            .expect("a field sealed under the id 7 should open in another record with the id 7");
        assert_eq!(
            opened.email, "ada@example.com",
            "the id binds a field to the id, not to the record"
        );
    }

    /// The account 7 of Ada, under another name for the tests that shadow
    /// `ada`.
    fn ada_account() -> Account {
        super::ada()
    }
}

/// One account as a stored record of `accounts`, bound to its own id. The
/// bind is a label, so each encrypted field stores the id too.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(label, UniqueId<u64> = field(id)))]
struct LabelledAccount {
    #[stash(passthrough)]
    id: u64,
    email: Text,
    phone: Text,
}

mod given_a_labelled_bind_read_from_a_field {
    use super::*;

    /// `account` sealed by the stored call.
    async fn sealed(cipher: &Cipher, account: Account) -> LabelledAccount {
        cipher
            .default_keyset()
            .encrypt_stored(account)
            .await
            .expect("the call should seal the record")
    }

    #[tokio::test]
    async fn each_field_stores_the_id_as_a_label() {
        let (cipher, _) = recording_cipher().await;
        let stored = sealed(&cipher, ada()).await;

        let id = Some(&serde_json::json!(7));
        assert_eq!(
            (
                stored.email.labels.0.get("unique_id"),
                stored.phone.labels.0.get("unique_id")
            ),
            (id, id),
            "each field should store the id of the record as a label"
        );
        let opened: Account = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open with no expectation");
        assert_eq!(opened, ada(), "the record should open to its account");
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_labelled_bind_given_by_the_caller() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let _ = sealed(&cipher, ada()).await;
        let (derived_generated, _) = take_descriptors(&sent);
        let _ = record()
            .path(segment!("accounts"))
            .bind(label(given::<UniqueId<u64>>()))
            .field("id", passthrough().of::<u64>())
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("email")),
            )
            .field(
                "phone",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("phone")),
            )
            .encrypt(ada(), &keyset)
            .typed()
            .with_bind(UniqueId(7u64))
            .await
            .expect("the record with a given bind should seal the account");
        let (given_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, given_generated,
            "the labelled bind read from the field should send the key descriptors of the \
             labelled bind 7 given by the caller"
        );
    }

    #[tokio::test]
    async fn refuses_an_id_that_differs_from_the_label_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let mut stored = sealed(&cipher, ada()).await;
        stored.id = 8;
        take_descriptors(&sent);

        let refused: Result<Account, Error> = cipher.decrypt_stored(stored).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "an id that differs from its label should be refused, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "an id that differs from its label should be refused before any key request"
        );
    }

    #[tokio::test]
    async fn refuses_a_label_that_differs_from_the_id_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let mut stored = sealed(&cipher, ada()).await;
        for labels in [&mut stored.email.labels, &mut stored.phone.labels] {
            labels.0.insert("unique_id", serde_json::json!(8));
        }
        take_descriptors(&sent);

        let refused: Result<Account, Error> = cipher.decrypt_stored(stored).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a label that differs from its id should be refused, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a label that differs from its id should be refused before any key request"
        );
    }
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
        body: "the body".to_owned(),
    }
}

/// One note as a stored record of `notes`, in the partition of its own
/// tenant. Each encrypted field stores the tenant as a label too.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Note, path = "notes", partition(label, TenantId<u64> = field(tenant)))]
struct EncryptedNote {
    #[stash(passthrough)]
    tenant: u64,
    body: Text,
}

/// The record of a note, written by hand, with the partition read from the
/// field `tenant`.
macro_rules! notes {
    () => {
        record()
            .path(segment!("notes"))
            .partition(label(from_field::<TenantId<u64>>("tenant")))
            .field("tenant", passthrough().of::<u64>())
            .field(
                "body",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("body")),
            )
    };
}

mod given_a_partition_read_from_a_field {
    use super::*;

    /// `note` sealed by the stored call.
    async fn sealed(cipher: &Cipher, note: Note) -> EncryptedNote {
        cipher
            .default_keyset()
            .encrypt_stored(note)
            .await
            .expect("the call should seal the record")
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record_of_the_tenant_expected() {
        let (cipher, _) = recording_cipher().await;
        let stored = sealed(&cipher, note(42)).await;

        assert_eq!(
            stored.body.labels.0.get("tenant_id"),
            Some(&serde_json::json!(42)),
            "the field should store the tenant as a label"
        );
        let opened: Note = cipher
            .decrypt_stored(stored)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open for its tenant");
        assert_eq!(opened, note(42), "the record should open to its note");
    }

    #[tokio::test]
    async fn refuses_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = sealed(&cipher, note(42)).await;
        take_descriptors(&sent);

        let refused: Result<Note, Error> =
            cipher.decrypt_stored(stored).expect(TenantId(43u64)).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a record of the tenant 42 should be refused for the tenant 43, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a tenant that differs should be refused before any key request"
        );
    }

    #[tokio::test]
    async fn refuses_a_changed_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let mut stored = sealed(&cipher, note(42)).await;
        stored.tenant = 43;
        take_descriptors(&sent);

        let refused: Result<Note, Error> =
            cipher.decrypt_stored(stored).expect(TenantId(43u64)).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a tenant field that differs from the label should be refused, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a tenant that differs from the label should be refused before any key request"
        );
    }

    #[tokio::test]
    async fn the_tree_route_seals_and_opens_the_record_of_the_tenant_expected() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let encrypted = || async {
            notes!()
                .encrypt(note(42), &keyset)
                .await
                .expect("the record should seal the note on the tree route")
        };

        let opened: Note = notes!()
            .decrypt(encrypted().await, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open for its tenant");
        let refused: Result<Note, Error> = notes!()
            .decrypt(encrypted().await, &cipher)
            .expect(TenantId(43u64))
            .await;
        let unexpected: Result<Note, Error> = notes!().decrypt(encrypted().await, &cipher).await;

        assert_eq!(opened, note(42), "the record should open to its note");
        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the tree route should refuse another tenant, got {refused:?}"
        );
        assert!(
            matches!(unexpected, Err(Error::ContextMismatch { .. })),
            "the tree route should refuse a call that expects no tenant, got {unexpected:?}"
        );
    }

    /// The tenant of a note: the columns that a query selected, with no
    /// encrypted field.
    #[derive(Debug, PartialEq, Decrypt, Zeroize)]
    struct TenantOnly {
        tenant: u64,
    }

    /// The note of the tenant `tenant`, sealed on the tree route, with
    /// only its passthrough field.
    async fn only_the_tenant(cipher: &Cipher, tenant: u64) -> StackCipherText {
        let encrypted = notes!()
            .encrypt(note(tenant), &cipher.default_keyset())
            .await
            .expect("the record should seal the note on the tree route");
        let CipherText::Map(mut fields) = encrypted else {
            panic!("a record should seal to a map of fields");
        };
        fields.retain(|(name, _)| name == "tenant");
        CipherText::Map(fields)
    }

    #[tokio::test]
    async fn the_tree_route_refuses_another_tenant_with_no_encrypted_field() {
        let (cipher, sent) = recording_cipher().await;
        let stored = || only_the_tenant(&cipher, 42);
        let (opened, refused, unexpected) = (stored().await, stored().await, stored().await);
        take_descriptors(&sent);

        let opened: TenantOnly = notes!()
            .decrypt(opened, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open for its tenant");
        let refused: Result<TenantOnly, Error> = notes!()
            .decrypt(refused, &cipher)
            .expect(TenantId(43u64))
            .await;
        let unexpected: Result<TenantOnly, Error> = notes!().decrypt(unexpected, &cipher).await;

        assert_eq!(
            opened,
            TenantOnly { tenant: 42 },
            "the record should open to its tenant"
        );
        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a record of the tenant 42 should be refused for the tenant 43, got {refused:?}"
        );
        assert!(
            matches!(unexpected, Err(Error::ContextMismatch { .. })),
            "a call that expects no tenant should be refused, got {unexpected:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a record with no encrypted field should need no key"
        );
    }
}

/// One note as a stored record of `notes`, in the partition of its own
/// tenant. The partition is not a label. So the passthrough field is the
/// only copy of the tenant. Before a key request, `expect` is the only
/// check of it.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Note, path = "notes", partition(TenantId<u64> = field(tenant)))]
struct UnlabelledNote {
    #[stash(passthrough)]
    tenant: u64,
    body: Token,
}

/// The record of a note, written by hand, with a partition read from the
/// field `tenant` that is not a label.
macro_rules! unlabelled_notes {
    () => {
        record()
            .path(segment!("notes"))
            .partition(from_field::<TenantId<u64>>("tenant"))
            .field("tenant", passthrough().of::<u64>())
            .field(
                "body",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("body")),
            )
    };
}

mod given_an_unlabelled_partition_read_from_a_field {
    use super::*;

    /// `note` sealed by the stored call.
    async fn sealed(cipher: &Cipher, note: Note) -> UnlabelledNote {
        cipher
            .default_keyset()
            .encrypt_stored(note)
            .await
            .expect("the call should seal the record")
    }

    #[tokio::test]
    async fn the_stored_calls_open_the_record_of_the_tenant_expected() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let stored = sealed(&cipher, note(42)).await;
        let (derived_generated, _) = take_descriptors(&sent);
        let _ = record()
            .path(segment!("notes"))
            .partition(given::<TenantId<u64>>())
            .field("tenant", passthrough().of::<u64>())
            .field(
                "body",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("body")),
            )
            .encrypt(note(42), &keyset)
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the record with a given partition should seal the note");
        let (given_generated, _) = take_descriptors(&sent);
        let opened: Note = cipher
            .decrypt_stored(stored)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open for its tenant");

        assert_eq!(
            derived_generated, given_generated,
            "the partition read from the field should send the key descriptors of the \
             partition 42 given by the caller"
        );
        assert_eq!(opened, note(42), "the record should open to its note");
    }

    #[tokio::test]
    async fn refuses_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = sealed(&cipher, note(42)).await;
        take_descriptors(&sent);

        let refused: Result<Note, Error> =
            cipher.decrypt_stored(stored).expect(TenantId(43u64)).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a record of the tenant 42 should be refused for the tenant 43, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a tenant that differs should be refused before any key request"
        );
    }

    #[tokio::test]
    async fn refuses_a_changed_tenant() {
        let (cipher, _) = recording_cipher().await;
        let mut stored = sealed(&cipher, note(42)).await;
        stored.tenant = 43;

        let refused: Result<Note, Error> =
            cipher.decrypt_stored(stored).expect(TenantId(43u64)).await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "a record sealed for the tenant 42 should not open as a record of the tenant 43, \
             got {refused:?}"
        );
    }

    #[tokio::test]
    async fn the_tree_route_refuses_another_tenant_and_no_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let encrypted = || async {
            unlabelled_notes!()
                .encrypt(note(42), &keyset)
                .await
                .expect("the record should seal the note on the tree route")
        };
        let (other, unexpected) = (encrypted().await, encrypted().await);
        take_descriptors(&sent);

        let refused: Result<Note, Error> = unlabelled_notes!()
            .decrypt(other, &cipher)
            .expect(TenantId(43u64))
            .await;
        let unexpected: Result<Note, Error> =
            unlabelled_notes!().decrypt(unexpected, &cipher).await;
        let requests = key_requests(&sent);
        let opened: Note = unlabelled_notes!()
            .decrypt(encrypted().await, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open for its tenant");

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the tree route should refuse another tenant, got {refused:?}"
        );
        assert!(
            matches!(unexpected, Err(Error::ContextMismatch { .. })),
            "the tree route should refuse a call that expects no tenant, got {unexpected:?}"
        );
        assert_eq!(
            requests,
            (0, 0),
            "both calls should be refused before any key request"
        );
        assert_eq!(opened, note(42), "the record should open to its note");
    }
}

mod given_a_record_written_by_hand_that_cannot_read_the_field {
    use super::*;

    /// The plaintext of one login: an id and an email.
    #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Login {
        id: u64,
        email: String,
    }

    /// The login 7 of Ada.
    fn login() -> Login {
        Login {
            id: 7,
            email: "ada@example.com".to_owned(),
        }
    }

    /// The reason of `refused`, when it is a refusal of the plan or of the
    /// record, with the field it names.
    fn reason<T>(refused: Result<T, Error>) -> Option<(Reason, Option<String>)> {
        match refused {
            Err(Error::Input(refusal)) => {
                Some((refusal.reason()?, refusal.field().map(str::to_owned)))
            }
            _ => None,
        }
    }

    #[tokio::test]
    async fn refuses_a_record_with_no_field_of_that_name() {
        let (cipher, sent) = recording_cipher().await;
        let refused = record()
            .path(segment!("accounts"))
            .bind(from_field::<UniqueId<u64>>("account_id"))
            .field("id", passthrough().of::<u64>())
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .encrypt(login(), &cipher.default_keyset())
            .await;

        assert_eq!(
            reason(refused),
            Some((Reason::FieldMissing, Some("account_id".to_owned()))),
            "a bind that reads a field the record does not have should be refused"
        );
        assert_eq!(key_requests(&sent), (0, 0), "with no key request");
    }

    #[tokio::test]
    async fn refuses_an_encrypted_field() {
        let (cipher, sent) = recording_cipher().await;
        let refused = record()
            .path(segment!("accounts"))
            .bind(from_field::<UniqueId<u64>>("id"))
            .field("id", ciphertext().of::<u64>().path(segment!("id")))
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .encrypt(login(), &cipher.default_keyset())
            .await;

        assert_eq!(
            reason(refused),
            Some((Reason::NotPassthrough, Some("id".to_owned()))),
            "a bind that reads an encrypted field should be refused"
        );
        assert_eq!(key_requests(&sent), (0, 0), "with no key request");
    }

    #[tokio::test]
    async fn refuses_a_field_of_another_type() {
        let (cipher, sent) = recording_cipher().await;
        let refused = record()
            .path(segment!("accounts"))
            .bind(from_field::<UniqueId<u32>>("id"))
            .field("id", passthrough().of::<u64>())
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .encrypt(login(), &cipher.default_keyset())
            .await;

        assert_eq!(
            reason(refused),
            Some((Reason::FieldType, Some("id".to_owned()))),
            "a bind of `u32` that reads a field of `u64` should be refused"
        );
        assert_eq!(key_requests(&sent), (0, 0), "with no key request");
    }

    #[tokio::test]
    async fn refuses_a_stored_record_with_no_id_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = accounts!()
            .encrypt(ada(), &cipher.default_keyset())
            .await
            .expect("the record should seal the account");
        let CipherText::Map(entries) = encrypted else {
            panic!("a record should seal to a map");
        };
        let without_id = CipherText::Map(
            entries
                .into_iter()
                .filter(|(key, _)| key.as_str() != "id")
                .collect(),
        );
        take_descriptors(&sent);

        let refused: Result<Account, Error> = accounts!().decrypt(without_id, &cipher).await;

        assert_eq!(
            reason(refused),
            Some((Reason::FieldMissing, Some("id".to_owned()))),
            "a stored record with no id should be refused"
        );
        assert_eq!(key_requests(&sent), (0, 0), "with no key request");
    }

    /// The reason that the tree route refuses the account of Ada with
    /// `id` as its stored `id` field, and the key requests of the call.
    async fn refused_with_the_id(
        id: StackCipherText,
    ) -> (Option<(Reason, Option<String>)>, (usize, usize)) {
        let (cipher, sent) = recording_cipher().await;
        let encrypted = accounts!()
            .encrypt(ada(), &cipher.default_keyset())
            .await
            .expect("the record should seal the account");
        let CipherText::Map(entries) = encrypted else {
            panic!("a record should seal to a map");
        };
        // The field `id` is the first field of the record.
        let with_the_id = CipherText::Map(
            std::iter::once((String::from("id"), id))
                .chain(entries.into_iter().filter(|(key, _)| key.as_str() != "id"))
                .collect(),
        );
        take_descriptors(&sent);

        let refused: Result<Account, Error> = accounts!().decrypt(with_the_id, &cipher).await;

        (reason(refused), key_requests(&sent))
    }

    /// The outputs of a passthrough field with `nodes` under its keys.
    fn outputs(nodes: Vec<(&str, StackCipherText)>) -> StackCipherText {
        CipherText::Map(
            nodes
                .into_iter()
                .map(|(key, node)| (key.to_owned(), node))
                .collect(),
        )
    }

    /// The node of the value `value` in the clear.
    fn in_the_clear<P: Encrypt>(value: P) -> StackCipherText {
        CipherText::Passthrough(common::passthrough(value))
    }

    #[tokio::test]
    async fn refuses_each_stored_id_that_is_not_one_frame_of_the_type_before_any_key_request() {
        let cases = [
            (
                "a sequence",
                CipherText::Sequence(Vec::new()),
                Reason::OutputsNotMap,
            ),
            (
                "a map with no node",
                outputs(Vec::new()),
                Reason::NoPassthroughNode,
            ),
            (
                "two passthrough nodes",
                outputs(vec![
                    ("passthrough", in_the_clear(7u64)),
                    ("passthrough", in_the_clear(7u64)),
                ]),
                Reason::RepeatedKey,
            ),
            (
                "a map under the passthrough key",
                outputs(vec![("passthrough", outputs(Vec::new()))]),
                Reason::NotPassthrough,
            ),
            (
                "bytes that are not a frame",
                outputs(vec![(
                    "passthrough",
                    CipherText::Passthrough(stack_encrypt::PassthroughFrame(vec![0xff])),
                )]),
                Reason::NotPassthrough,
            ),
            (
                "text",
                outputs(vec![("passthrough", in_the_clear(String::from("seven")))]),
                Reason::FieldType,
            ),
        ];

        for (stored, id, expected) in cases {
            assert_eq!(
                refused_with_the_id(id).await,
                (Some((expected, Some("id".to_owned()))), (0, 0)),
                "a stored id that is {stored} should be refused before any key request"
            );
        }
    }

    #[tokio::test]
    async fn reads_an_unstated_passthrough_field() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let encrypted = record()
            .path(segment!("accounts"))
            .bind(from_field::<UniqueId<u64>>("id"))
            .field("id", passthrough())
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .encrypt(login(), &keyset)
            .await
            .expect("the record should read the id from a passthrough field of no stated type");
        let (unstated, _) = take_descriptors(&sent);
        let _ = record()
            .path(segment!("accounts"))
            .bind(given::<UniqueId<u64>>())
            .field("id", passthrough())
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .encrypt(login(), &keyset)
            .with_bind(UniqueId(7u64))
            .await
            .expect("the record with a given bind should seal the account");
        let (given, _) = take_descriptors(&sent);

        assert_eq!(
            unstated, given,
            "the id read from the field should be the id 7 given by the caller"
        );
        assert!(
            matches!(encrypted, CipherText::Map(_)),
            "the record should seal to a map"
        );
    }
}

/// The ID of a record is text or bytes. The field states a `NonEmpty`, so a
/// row with an empty ID is refused.
mod given_an_id_that_is_not_an_integer {
    use super::*;

    /// The reason and the field of a refusal of the input.
    fn reason<T>(refused: Result<T, Error>) -> Option<(Reason, Option<String>)> {
        match refused {
            Err(Error::Input(refusal)) => {
                Some((refusal.reason()?, refusal.field().map(str::to_owned)))
            }
            _ => None,
        }
    }

    /// The record of a row with an id of the type `$id`, and the components in
    /// the list.
    macro_rules! rows {
        ($id:ty; $($component:ident($value:expr)),*) => {
            record()
                .path(segment!("rows"))
                $(.$component($value))*
                .field("id", passthrough().of::<$id>())
                .field("email", ciphertext().of::<String>().path(segment!("email")))
        };
    }

    /// The typed output `$output` of a row, with the id `$id` in the clear.
    macro_rules! with_id {
        ($output:expr, $id:expr) => {{
            let (path, labels, map) = $output.into_parts();
            let HCons(_, rest) = map.into_entries();
            let id = Entry::new("id", output::Passthrough::new($id));
            UnderContext::new(path, labels, Map::new(HCons(id, rest)))
        }};
    }

    /// The tests for an ID of the type `NonEmpty<$inside>`. `$id` and
    /// `$another` are two IDs.
    macro_rules! tests_of_an_id {
        ($module:ident, $inside:ty, $id:expr, $another:expr) => {
            mod $module {
                use super::*;

                type Id = NonEmpty<$inside>;

                /// A row. Its record keeps the id in the clear, so the id
                /// needs no wipe.
                #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
                struct Row {
                    #[zeroize(skip)]
                    id: Id,
                    email: String,
                }

                /// A row whose type does not say that the id is never empty.
                #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
                struct PlainRow {
                    id: $inside,
                    email: String,
                }

                /// A row as a stored record, bound to its own id.
                #[derive(Debug, Clone, EncryptTarget)]
                #[stash(record = Row, path = "rows", bind(UniqueId<Id> = field(id)))]
                struct StoredRow {
                    #[stash(passthrough)]
                    id: Id,
                    email: Token,
                }

                fn id() -> Id {
                    NonEmpty::new($id).expect("the id is not empty")
                }

                fn another() -> Id {
                    NonEmpty::new($another).expect("the id is not empty")
                }

                fn row() -> Row {
                    Row {
                        id: id(),
                        email: "ada@example.com".to_owned(),
                    }
                }

                #[tokio::test]
                async fn a_bind_has_the_key_context_of_the_id_given_by_the_caller() {
                    let (cipher, sent) = recording_cipher().await;
                    let keyset = cipher.default_keyset();
                    let bound = || rows!(Id; bind(from_field::<UniqueId<Id>>("id")));

                    let output = bound()
                        .encrypt(row(), &keyset)
                        .typed()
                        .await
                        .expect("the record has its id");
                    let (from_the_field, _) = take_descriptors(&sent);
                    let given = rows!(Id; bind(given::<UniqueId<Id>>()))
                        .encrypt(row(), &keyset)
                        .typed()
                        .with_bind(UniqueId(id()))
                        .await
                        .expect("the caller gives the id");
                    let (from_the_caller, _) = take_descriptors(&sent);
                    let opened: Result<Row, _> = bound().decrypt_typed(output, &cipher).await;
                    let opened_given: Result<Row, _> =
                        bound().decrypt_typed(given, &cipher).await;

                    assert_eq!(from_the_field, from_the_caller, "one key context");
                    assert_eq!(opened.ok(), Some(row()), "the record should open");
                    assert_eq!(
                        opened_given.ok(),
                        Some(row()),
                        "it should open the record with the id given by the caller"
                    );
                }

                #[tokio::test]
                async fn a_changed_id_does_not_open() {
                    let (cipher, sent) = recording_cipher().await;
                    let keyset = cipher.default_keyset();
                    let bound = || rows!(Id; bind(from_field::<UniqueId<Id>>("id")));
                    let labelled = || rows!(Id; bind(label(from_field::<UniqueId<Id>>("id"))));
                    let output = bound().encrypt(row(), &keyset).typed().await;
                    let with_a_label = labelled().encrypt(row(), &keyset).typed().await;
                    let output = with_id!(output.expect("it encrypts"), another());
                    let with_a_label = with_id!(with_a_label.expect("it encrypts"), another());
                    take_descriptors(&sent);

                    let refused: Result<Row, _> =
                        labelled().decrypt_typed(with_a_label, &cipher).await;
                    assert!(
                        matches!(refused, Err(Error::ContextMismatch { .. })),
                        "the label has the first id, got {refused:?}"
                    );
                    assert_eq!(key_requests(&sent), (0, 0), "with no key request");

                    let refused: Result<Row, _> = bound().decrypt_typed(output, &cipher).await;
                    assert!(
                        matches!(refused, Err(Error::Aead)),
                        "the email is sealed for the first id, got {refused:?}"
                    );
                }

                #[tokio::test]
                async fn a_partition_opens_for_the_tenant_expected() {
                    let (cipher, sent) = recording_cipher().await;
                    let keyset = cipher.default_keyset();
                    let plain = || rows!(Id; partition(from_field::<TenantId<Id>>("id")));
                    let labelled =
                        || rows!(Id; partition(label(from_field::<TenantId<Id>>("id"))));
                    let of_plain = || plain().encrypt(row(), &keyset).typed();
                    let of_labelled = || labelled().encrypt(row(), &keyset).typed();

                    let opened: [Result<Row, _>; 2] = [
                        plain()
                            .decrypt_typed(of_plain().await.expect("it encrypts"), &cipher)
                            .expect(TenantId(id()))
                            .await,
                        labelled()
                            .decrypt_typed(of_labelled().await.expect("it encrypts"), &cipher)
                            .expect(TenantId(id()))
                            .await,
                    ];
                    for opened in opened {
                        assert_eq!(opened.ok(), Some(row()), "the tenant is the expected one");
                    }

                    let of_plain = of_plain().await.expect("it encrypts");
                    let of_labelled = of_labelled().await.expect("it encrypts");
                    take_descriptors(&sent);
                    let refused: [Result<Row, _>; 2] = [
                        plain()
                            .decrypt_typed(of_plain, &cipher)
                            .expect(TenantId(another()))
                            .await,
                        labelled()
                            .decrypt_typed(of_labelled, &cipher)
                            .expect(TenantId(another()))
                            .await,
                    ];
                    for refused in refused {
                        assert!(
                            matches!(refused, Err(Error::ContextMismatch { .. })),
                            "the call expects another tenant, got {refused:?}"
                        );
                    }
                    assert_eq!(key_requests(&sent), (0, 0), "with no key request");
                }

                #[tokio::test]
                async fn an_empty_id_is_refused_before_any_key_request() {
                    let (cipher, sent) = recording_cipher().await;
                    let keyset = cipher.default_keyset();
                    let empty = || PlainRow {
                        id: <$inside>::new(),
                        email: "ada@example.com".to_owned(),
                    };

                    let bound = rows!(Id; bind(from_field::<UniqueId<Id>>("id")))
                        .encrypt(empty(), &keyset)
                        .typed()
                        .await;
                    let partitioned = rows!(Id; partition(from_field::<TenantId<Id>>("id")))
                        .encrypt(empty(), &keyset)
                        .typed()
                        .await;

                    let refused = Some((Reason::FieldType, Some("id".to_owned())));
                    assert_eq!(reason(bound), refused, "a bind");
                    assert_eq!(reason(partitioned), refused, "a partition");
                    assert_eq!(key_requests(&sent), (0, 0), "with no key request");
                }

                #[tokio::test]
                async fn the_stored_calls_seal_and_open_the_record() {
                    let (cipher, _) = recording_cipher().await;
                    let stored: StoredRow = cipher
                        .default_keyset()
                        .encrypt_stored(row())
                        .await
                        .expect("the call should seal the record");

                    assert_eq!(stored.id, id(), "the record stores the id in the clear");
                    let changed = StoredRow {
                        id: another(),
                        ..stored.clone()
                    };
                    let opened: Result<Row, _> = cipher.decrypt_stored(stored).await;
                    let refused: Result<Row, _> = cipher.decrypt_stored(changed).await;
                    assert_eq!(opened.ok(), Some(row()), "the record should open");
                    assert!(
                        matches!(refused, Err(Error::Aead)),
                        "a changed id should not open, got {refused:?}"
                    );
                }
            }
        };
    }

    tests_of_an_id!(of_text, String, "ada".to_owned(), "grace".to_owned());
    tests_of_an_id!(of_bytes, Vec<u8>, vec![0u8, 7], vec![0u8, 8]);
}
