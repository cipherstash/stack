//! The stored record: a struct with `#[stash(record = T)]`, and the two
//! calls that use it.
//!
//! Each encrypted field of a stored record stores the encrypted form of the
//! plaintext field of the same name. The type of a field is a stored
//! struct, such as `Text`. A field marked `#[stash(passthrough)]` stores
//! its value in the clear.
//!
//! The derive declares a record with the path of the struct. Each field
//! of the record is the declaration of its type, with one segment: the
//! `path` attribute of the field, or its name. The partition and the bind
//! of the struct are on the record. The reader of the record gives each
//! field the whole path: the segment of the record, then the segment of
//! the field.
//!
//! `keyset.encrypt_stored(user)` encrypts a plaintext struct into the
//! stored record that the `let` names. `cipher.decrypt_stored(record)`
//! opens the stored record back into the plaintext struct. Each derived
//! record has the key context of the same record written by hand.
//!
//! The stored records that do not compile are in
//! `tests/ui/derive_record_*.rs`.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, ore_block, passthrough, record, Declaration as _,
    EncryptionDeclaration as _, RecordDeclaration as _,
};
use stack_encrypt::index::{EqualityTerm, OreBlockTerm};
use stack_encrypt::output::stored::{EncryptedFrom, StoredLabels, TranscodeError};
use stack_encrypt::output::{self, DeserializeLabel, Entry, HCons, Label, Path, Reader as _};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{segment, Decrypt, Encrypt, Error, SealedValue, StackCipher};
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

/// Labels of the one tenant `tenant`.
fn tenant(tenant: u64) -> Labels {
    Labels(
        [("tenant_id", serde_json::json!(tenant))]
            .into_iter()
            .collect(),
    )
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

/// Each segment of `path`, as text.
fn texts(path: &Path) -> Vec<&str> {
    path.segments()
        .iter()
        .map(|segment| segment.as_str())
        .collect()
}

/// A text as a field of a record stores it. It has a version, the labelled
/// path, the sealed value, every label of its record, and an equality
/// term. The type stores a `String` and an `Option<String>`.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, plaintext = Option<String>, error = TranscodeError)]
struct Text {
    #[stash(default = Self::VERSION)]
    version: u8,
    path: Path,
    sealed: SealedValue,
    labels: Labels,
    hash: EqualityTerm,
}

impl Text {
    /// The version of each stored text.
    const VERSION: u8 = 1;
}

/// A number as a field of a record stores it. It has a version, the
/// labelled path, the sealed value, every label of its record, and an
/// order term.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = i32, error = TranscodeError)]
struct Number {
    #[stash(default = Self::VERSION)]
    version: u8,
    path: Path,
    sealed: SealedValue,
    labels: Labels,
    order: OreBlockTerm<i32>,
}

impl Number {
    /// The version of each stored number.
    const VERSION: u8 = 1;
}

/// A text with no path and no label: its sealed value and its equality
/// term. The path of a record of tokens is not a label.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Token {
    sealed: SealedValue,
    hash: EqualityTerm,
}

/// The plaintext of one user.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct User {
    email: String,
    age: i32,
}

/// Ada, who is 36.
fn ada() -> User {
    User {
        email: "ada@example.com".to_owned(),
        age: 36,
    }
}

/// One user as a stored record of `users`. The caller gives the tenant at
/// each call, and each field stores it.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = User, path = "users", partition(label, TenantId<u64>))]
struct EncryptedUser {
    email: Text,
    age: Number,
}

/// The record of a user, written by hand.
macro_rules! users {
    () => {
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
                "age",
                ciphertext()
                    .of::<i32>()
                    .index(ore_block::<i32>())
                    .path(label(segment!("age"))),
            )
    };
}

mod given_a_given_partition_that_is_a_label {
    use super::*;

    /// Ada, of the tenant 42, as a record.
    async fn sealed(cipher: &Cipher) -> EncryptedUser {
        cipher
            .default_keyset()
            .encrypt_stored(ada())
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the record")
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let stored = sealed(&cipher).await;

        let user: User = cipher
            .decrypt_stored(stored)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open");

        assert_eq!(
            user,
            ada(),
            "the record should open to the user that it sealed"
        );
    }

    #[tokio::test]
    async fn each_field_stores_the_whole_path_and_the_tenant() {
        let (cipher, _) = recording_cipher().await;
        let stored = sealed(&cipher).await;

        assert_eq!(
            (texts(&stored.email.path), texts(&stored.age.path)),
            (vec!["users", "email"], vec!["users", "age"]),
            "each field should store the path of the record, then its own name"
        );
        let tenant = tenant(42);
        assert_eq!(
            (&stored.email.labels, &stored.age.labels),
            (&tenant, &tenant),
            "each field should store the tenant of the record"
        );
        assert_eq!(
            (stored.email.version, stored.age.version),
            (Text::VERSION, Number::VERSION),
            "each field should store the version of its type"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_record_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let stored = sealed(&cipher).await;
        let (derived_generated, _) = take_descriptors(&sent);
        let output = users!()
            .encrypt(ada(), &keyset)
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the record written by hand should seal the user");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the record and the record written by hand should send the same key descriptors"
        );
        let opened: User = users!()
            .decrypt_typed(
                <EncryptedUser as stack_encrypt::output::IntoOutput<_>>::into_output(stored)
                    .expect("the record should give its output back"),
                &cipher,
            )
            .expect(TenantId(42u64))
            .await
            .expect("the record written by hand should open the record");
        assert_eq!(
            opened,
            ada(),
            "the record written by hand should open the record"
        );
        let stored: EncryptedUser = output
            .transcode()
            .expect("the record should read the output");
        let opened: User = cipher
            .decrypt_stored(stored)
            .expect(TenantId(42u64))
            .await
            .expect("the record should open what the record written by hand sealed");
        assert_eq!(
            opened,
            ada(),
            "the record should open the output of the record"
        );
    }

    #[tokio::test]
    async fn refuses_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = sealed(&cipher).await;
        take_descriptors(&sent);

        let refused: Result<User, Error> =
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
    async fn refuses_a_first_field_of_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let mut stored = sealed(&cipher).await;
        stored.email.labels = tenant(43);
        take_descriptors(&sent);

        let refused: Result<User, Error> =
            cipher.decrypt_stored(stored).expect(TenantId(42u64)).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the labels of the first field are the labels of the record, so the tenant 43 \
             should not match the tenant 42, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a first field of another tenant should be refused before any key request"
        );
    }

    #[tokio::test]
    async fn refuses_a_later_field_moved_from_another_tenant_at_the_aead() {
        let (cipher, sent) = recording_cipher().await;
        let mut stored = sealed(&cipher).await;
        let other: EncryptedUser = cipher
            .default_keyset()
            .encrypt_stored(ada())
            .with_partition(TenantId(43u64))
            .await
            .expect("the call should seal the record of the tenant 43");
        stored.age = other.age;
        take_descriptors(&sent);

        let refused: Result<User, Error> =
            cipher.decrypt_stored(stored).expect(TenantId(42u64)).await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "a field moved from the row of the tenant 43 should not open under the tenant 42, \
             got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 1),
            "the labels of a later field are not compared, so the keys should be requested"
        );
    }

    #[tokio::test]
    async fn refuses_labels_rewritten_to_another_tenant_at_the_aead() {
        let (cipher, _) = recording_cipher().await;
        let mut stored = sealed(&cipher).await;
        let other = tenant(43);
        stored.email.labels = other.clone();
        stored.age.labels = other;

        let refused: Result<User, Error> =
            cipher.decrypt_stored(stored).expect(TenantId(43u64)).await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "the labels agree and the expectation passes, so only the AEAD should refuse, got \
             {refused:?}"
        );
    }

    #[tokio::test]
    async fn a_batch_of_records_has_one_key_request_each_way() {
        let (cipher, sent) = recording_cipher().await;
        let grace = User {
            email: "grace@example.com".to_owned(),
            age: 45,
        };
        take_descriptors(&sent);

        let stored: Vec<EncryptedUser> = cipher
            .default_keyset()
            .encrypt_stored(vec![ada(), grace.clone()])
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the batch");
        let users: Vec<User> = cipher
            .decrypt_stored(stored)
            .expect(TenantId(42u64))
            .await
            .expect("the batch should open");

        assert_eq!(
            users,
            vec![ada(), grace],
            "the batch should open to the users that it sealed, in order"
        );
        assert_eq!(
            key_requests(&sent),
            (1, 1),
            "a batch of records should request its keys once to seal and once to open"
        );
    }
}

/// The plaintext of one contact.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Contact {
    email: String,
    phone: String,
}

/// One contact as a stored record of `contacts`: two fields of the stored
/// struct `Text`, and no partition.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Contact, path = "contacts")]
struct EncryptedContact {
    email: Text,
    phone: Text,
}

mod given_a_field_moved_to_the_place_of_another {
    use super::*;

    #[tokio::test]
    async fn the_record_is_refused_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored: EncryptedContact = cipher
            .default_keyset()
            .encrypt_stored(Contact {
                email: "ada@example.com".to_owned(),
                phone: "+61 400 000 000".to_owned(),
            })
            .await
            .expect("the call should seal the record");
        let moved = EncryptedContact {
            email: stored.phone,
            phone: stored.email,
        };
        take_descriptors(&sent);

        let refused: Result<Contact, Error> = cipher.decrypt_stored(moved).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a field stored at `contacts.phone` should be refused in the place of `email`, got \
             {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a field in the place of another should be refused before any key request"
        );
    }
}

/// One contact as a stored record of `contacts`: two fields of the stored
/// struct `Token`. `Token` has no path field, so neither field stores its
/// path.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Contact, path = "contacts")]
struct TokenContact {
    email: Token,
    phone: Token,
}

mod given_two_fields_with_no_stored_path_swapped {
    use super::*;

    #[tokio::test]
    async fn the_aead_refuses_the_record() {
        let (cipher, sent) = recording_cipher().await;
        let stored: TokenContact = cipher
            .default_keyset()
            .encrypt_stored(Contact {
                email: "ada@example.com".to_owned(),
                phone: "+61 400 000 000".to_owned(),
            })
            .await
            .expect("the call should seal the record");
        let swapped = TokenContact {
            email: stored.phone,
            phone: stored.email,
        };
        take_descriptors(&sent);

        let refused: Result<Contact, Error> = cipher.decrypt_stored(swapped).await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "no path is stored to compare, so the AEAD should refuse each field sealed at the \
             path of the other, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 1),
            "the swap should be found only after the keys are retrieved"
        );
    }
}

/// The plaintext of one note.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Note {
    title: String,
    token: String,
}

/// One note as a stored record of `notes`, with no partition. The path of
/// each field is a label.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Note, path = "notes")]
struct EncryptedNote {
    title: Text,
    token: Text,
}

mod given_no_partition {
    use super::*;

    /// The record of a note, written by hand.
    macro_rules! notes {
        () => {
            record()
                .path(label(segment!("notes")))
                .field(
                    "title",
                    ciphertext()
                        .of::<String>()
                        .index(equality())
                        .path(label(segment!("title"))),
                )
                .field(
                    "token",
                    ciphertext()
                        .of::<String>()
                        .index(equality())
                        .path(label(segment!("token"))),
                )
        };
    }

    /// A note about a call.
    fn call() -> Note {
        Note {
            title: "call Ada".to_owned(),
            token: "t-1".to_owned(),
        }
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let stored: EncryptedNote = cipher
            .default_keyset()
            .encrypt_stored(call())
            .await
            .expect("the call should seal the record");

        assert_eq!(
            (texts(&stored.title.path), stored.title.labels.clone()),
            (vec!["notes", "title"], Labels::default()),
            "the labelled field should store its whole path, and no label"
        );
        let note: Note = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");
        assert_eq!(
            note,
            call(),
            "the record should open to the note that it sealed"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_record_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let stored: EncryptedNote = keyset
            .encrypt_stored(call())
            .await
            .expect("the call should seal the record");
        let (derived_generated, _) = take_descriptors(&sent);
        let output = notes!()
            .encrypt(call(), &keyset)
            .typed()
            .await
            .expect("the record written by hand should seal the note");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the record and the record written by hand should send the same key descriptors"
        );
        let from_hand: EncryptedNote = output
            .transcode()
            .expect("the record should read the output");
        let opened: Note = cipher
            .decrypt_stored(from_hand)
            .await
            .expect("the record should open what the record written by hand sealed");
        assert_eq!(
            opened,
            call(),
            "the record should open the output of the record"
        );
        let opened: Note = notes!()
            .decrypt_typed(
                <EncryptedNote as stack_encrypt::output::IntoOutput<_>>::into_output(stored)
                    .expect("the record should give its output back"),
                &cipher,
            )
            .await
            .expect("the record written by hand should open the record");
        assert_eq!(
            opened,
            call(),
            "the record written by hand should open the record"
        );
    }
}

/// The plaintext of one session.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Session {
    token: String,
}

/// One session as a stored record of `sessions`, in the partition 7. The
/// partition is not a label, so a stored struct with no label field stores
/// the record.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Session, path = "sessions", partition(TenantId<u64> = 7))]
struct EncryptedSession {
    token: Token,
}

mod given_a_fixed_partition {
    use super::*;

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let session = Session {
            token: "t-1".to_owned(),
        };

        let stored: EncryptedSession = cipher
            .default_keyset()
            .encrypt_stored(session.clone())
            .await
            .expect("the call should seal the record");
        let opened: Session = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");

        assert_eq!(
            opened, session,
            "the record should open to the session that it sealed"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_record_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let session = Session {
            token: "t-1".to_owned(),
        };

        let _: EncryptedSession = keyset
            .encrypt_stored(session.clone())
            .await
            .expect("the call should seal the record");
        let (derived_generated, _) = take_descriptors(&sent);
        let _ = record()
            .path(segment!("sessions"))
            .partition(TenantId::<u64>(7))
            .field(
                "token",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("token")),
            )
            .encrypt(session, &keyset)
            .typed()
            .await
            .expect("the record written by hand should seal the session");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the record and the record written by hand should send the same key descriptors"
        );
    }
}

/// One session as a stored record of `sessions`, in the partition 7. The
/// partition is a label, so each field stores it.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Session, path = "sessions", partition(label, TenantId<u64> = 7))]
struct LabelledSession {
    token: Text,
}

mod given_a_fixed_partition_that_is_a_label {
    use super::*;

    /// The session `t-1`.
    fn session() -> Session {
        Session {
            token: "t-1".to_owned(),
        }
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;

        let stored: LabelledSession = cipher
            .default_keyset()
            .encrypt_stored(session())
            .await
            .expect("the call should seal the record");

        let tenant = tenant(7);
        assert_eq!(
            stored.token.labels, tenant,
            "the field should store the fixed tenant"
        );
        let opened: Session = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");
        assert_eq!(
            opened,
            session(),
            "the record should open to the session that it sealed"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_record_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let stored: LabelledSession = keyset
            .encrypt_stored(session())
            .await
            .expect("the call should seal the record");
        let (derived_generated, _) = take_descriptors(&sent);
        let output = record()
            .path(label(segment!("sessions")))
            .partition(label(TenantId::<u64>(7)))
            .field(
                "token",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(label(segment!("token"))),
            )
            .encrypt(session(), &keyset)
            .typed()
            .await
            .expect("the record written by hand should seal the session");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the record and the record written by hand should send the same key descriptors"
        );
        let from_hand: LabelledSession = output
            .transcode()
            .expect("the record should read the output");
        let opened: Session = cipher
            .decrypt_stored(from_hand)
            .await
            .expect("the record should open what the record written by hand sealed");
        assert_eq!(
            opened,
            session(),
            "the record should open the output of the record"
        );
        let refused: Result<Session, Error> = {
            let mut stored = stored;
            stored.token.labels = tenant(8);
            cipher.decrypt_stored(stored).await
        };
        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a stored tenant that is not the fixed tenant should be refused, got {refused:?}"
        );
    }
}

/// One user as a stored record of `users`, bound to the user's id. The
/// caller gives the id at each call, and each field stores it.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = User, path = "users", bind(label, UniqueId<u64>))]
struct BoundUser {
    email: Text,
    age: Number,
}

mod given_a_given_bind {
    use super::*;

    /// Ada, bound to the id 7, as a record.
    async fn sealed(cipher: &Cipher) -> BoundUser {
        cipher
            .default_keyset()
            .encrypt_stored(ada())
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the record")
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let stored = sealed(&cipher).await;

        let user: User = cipher
            .decrypt_stored(stored)
            .expect(UniqueId(7u64))
            .await
            .expect("the record should open");

        assert_eq!(
            user,
            ada(),
            "the record should open to the user that it sealed"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_record_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let _ = sealed(&cipher).await;
        let (derived_generated, _) = take_descriptors(&sent);
        let _ = record()
            .path(label(segment!("users")))
            .bind(label(given::<UniqueId<u64>>()))
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(label(segment!("email"))),
            )
            .field(
                "age",
                ciphertext()
                    .of::<i32>()
                    .index(ore_block::<i32>())
                    .path(label(segment!("age"))),
            )
            .encrypt(ada(), &keyset)
            .typed()
            .with_bind(UniqueId(7u64))
            .await
            .expect("the record written by hand should seal the user");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the record and the record written by hand should send the same key descriptors"
        );
    }

    #[tokio::test]
    async fn refuses_another_id_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = sealed(&cipher).await;
        take_descriptors(&sent);

        let refused: Result<User, Error> =
            cipher.decrypt_stored(stored).expect(UniqueId(8u64)).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a record bound to the id 7 should be refused for the id 8, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "an id that differs should be refused before any key request"
        );
    }
}

/// One session as a stored record of `sessions`, bound to an id that the
/// caller gives at each call. The bind is not a label, so no field stores
/// it.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Session, path = "sessions", bind(UniqueId<u64>))]
struct BoundSession {
    token: Token,
}

mod given_a_given_bind_that_is_not_a_label {
    use super::*;

    /// The session `t-1`.
    fn session() -> Session {
        Session {
            token: "t-1".to_owned(),
        }
    }

    /// The session `t-1`, bound to the id 7, as a record.
    async fn sealed(cipher: &Cipher) -> BoundSession {
        cipher
            .default_keyset()
            .encrypt_stored(session())
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the record")
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let stored = sealed(&cipher).await;

        let opened: Session = cipher
            .decrypt_stored(stored)
            .with_bind(UniqueId(7u64))
            .await
            .expect("the record should open");

        assert_eq!(
            opened,
            session(),
            "the record should open to the session that it sealed"
        );
    }

    #[tokio::test]
    async fn the_aead_refuses_another_id() {
        let (cipher, _) = recording_cipher().await;
        let stored = sealed(&cipher).await;

        let refused: Result<Session, Error> = cipher
            .decrypt_stored(stored)
            .with_bind(UniqueId(8u64))
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "the id is not stored, so the AEAD should refuse another id, got {refused:?}"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_record_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let _ = sealed(&cipher).await;
        let (derived_generated, _) = take_descriptors(&sent);
        let _ = record()
            .path(segment!("sessions"))
            .bind(given::<UniqueId<u64>>())
            .field(
                "token",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("token")),
            )
            .encrypt(session(), &keyset)
            .typed()
            .with_bind(UniqueId(7u64))
            .await
            .expect("the record written by hand should seal the session");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the record and the record written by hand should send the same key descriptors"
        );
    }
}

/// The plaintext of one item. The name of its field `r#type` is a raw
/// identifier, renamed `kind` in its map.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Item {
    #[aead(rename = "kind")]
    r#type: String,
}

/// One item as a stored record of `items`. The record names the field by the
/// name in the map of the plaintext.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Item, path = "items")]
struct EncryptedItem {
    kind: Token,
}

mod given_a_plaintext_field_with_a_raw_identifier {
    use super::*;

    #[tokio::test]
    async fn a_field_of_the_renamed_name_stores_it() {
        let (cipher, _) = recording_cipher().await;
        let item = Item {
            r#type: "book".to_owned(),
        };

        let stored: EncryptedItem = cipher
            .default_keyset()
            .encrypt_stored(item.clone())
            .await
            .expect("the call should seal the record");
        let opened: Item = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");

        assert_eq!(
            opened, item,
            "the record should open to the item that it sealed"
        );
    }
}

/// The plaintext of one account.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Account {
    id: u64,
    email: String,
}

/// One account as a stored record of `accounts`. The id is a passthrough
/// value.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Account, path = "accounts")]
struct EncryptedAccount {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

mod given_a_passthrough_field {
    use super::*;

    /// The account 7 of Ada.
    fn account() -> Account {
        Account {
            id: 7,
            email: "ada@example.com".to_owned(),
        }
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let stored: EncryptedAccount = cipher
            .default_keyset()
            .encrypt_stored(account())
            .await
            .expect("the call should seal the record");

        assert_eq!(
            stored.id, 7,
            "the record should store the id as a passthrough value"
        );
        let opened: Account = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");
        assert_eq!(
            opened,
            account(),
            "the record should open to the account that it sealed"
        );
    }

    #[tokio::test]
    async fn opens_the_id_that_is_in_the_record() {
        let (cipher, _) = recording_cipher().await;
        let mut stored: EncryptedAccount = cipher
            .default_keyset()
            .encrypt_stored(account())
            .await
            .expect("the call should seal the record");
        stored.id = 8;

        let opened: Account = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");

        assert_eq!(
            opened.id, 8,
            "nothing authenticates a passthrough field, so the record should open to the id in it"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_record_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let _: EncryptedAccount = keyset
            .encrypt_stored(account())
            .await
            .expect("the call should seal the record");
        let (derived_generated, _) = take_descriptors(&sent);
        let output = record()
            .path(segment!("accounts"))
            .field("id", passthrough().of::<u64>())
            .field(
                "email",
                ciphertext()
                    .of::<String>()
                    .index(equality())
                    .path(segment!("email")),
            )
            .encrypt(account(), &keyset)
            .typed()
            .await
            .expect("the record written by hand should seal the account");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the record and the record written by hand should send the same key descriptors"
        );
        let stored: EncryptedAccount = output
            .transcode()
            .expect("the record should read the output");
        assert_eq!(stored.id, 7, "the record should read the id of the record");
    }

    #[tokio::test]
    async fn the_typed_output_holds_the_id_as_a_u64() {
        let (cipher, _) = recording_cipher().await;
        let output = record()
            .path(segment!("accounts"))
            .field("id", passthrough().of::<u64>())
            .field("email", ciphertext().of::<String>().path(segment!("email")))
            .encrypt(account(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the record should seal the account");

        let (_, _, map) = output.into_parts();
        let HCons(id, _) = map.into_entries();
        let id: Entry<output::Passthrough<u64>> = id;
        let (key, id) = id.into_parts();
        assert_eq!(key, "id", "the first entry should be the id");
        assert_eq!(id.into_value(), 7, "the entry should hold the id as it is");
    }
}

/// The plaintext of one visit. The referrer may be absent.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Visit {
    referrer: Option<u64>,
    email: String,
}

/// One visit as a stored record of `visits`. The referrer is a passthrough
/// value that may be null.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Visit, path = "visits")]
struct EncryptedVisit {
    #[stash(passthrough)]
    referrer: Option<u64>,
    email: Token,
}

mod given_a_passthrough_field_that_may_be_null {
    use super::*;

    /// Ada's visit, with the referrer `referrer`.
    fn visit(referrer: Option<u64>) -> Visit {
        Visit {
            referrer,
            email: "ada@example.com".to_owned(),
        }
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_no_referrer() {
        let (cipher, _) = recording_cipher().await;
        let stored: EncryptedVisit = cipher
            .default_keyset()
            .encrypt_stored(visit(None))
            .await
            .expect("the call should seal the record");

        assert_eq!(stored.referrer, None, "the record should store the null");
        let opened: Visit = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");
        assert_eq!(opened, visit(None), "the record should open to no referrer");
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_a_referrer() {
        let (cipher, _) = recording_cipher().await;
        let stored: EncryptedVisit = cipher
            .default_keyset()
            .encrypt_stored(visit(Some(3)))
            .await
            .expect("the call should seal the record");

        assert_eq!(
            stored.referrer,
            Some(3),
            "the record should store the referrer"
        );
        let opened: Visit = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");
        assert_eq!(
            opened,
            visit(Some(3)),
            "the record should open to the referrer"
        );
    }
}

/// The type of the id of a stored record.
trait HasId {
    /// The type of the id.
    type Id;
}

/// One account as a stored record of `ledgers`. The type of the id names
/// the record through `Self`.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Account, path = "ledgers")]
struct EncryptedLedger {
    #[stash(passthrough)]
    id: <Self as HasId>::Id,
    email: Token,
}

impl HasId for EncryptedLedger {
    type Id = u64;
}

mod given_a_field_type_that_names_self {
    use super::*;

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let account = Account {
            id: 7,
            email: "ada@example.com".to_owned(),
        };

        let stored: EncryptedLedger = cipher
            .default_keyset()
            .encrypt_stored(account.clone())
            .await
            .expect("the call should seal the record");
        assert_eq!(
            stored.id, 7,
            "the record should store the id as a passthrough value"
        );
        let opened: Account = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");

        assert_eq!(
            opened, account,
            "the record should open to the account that it sealed"
        );
    }
}

/// One account as a stored record of `journals`, bound to its own id.
/// The kind of the bind names the record through `Self`.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Account, path = "journals")]
#[stash(bind(UniqueId<<Self as HasId>::Id> = field(id)))]
struct EncryptedJournal {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

impl HasId for EncryptedJournal {
    type Id = u64;
}

mod given_a_bind_read_from_a_field_whose_kind_names_self {
    use super::*;

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let account = Account {
            id: 11,
            email: "edith@example.com".to_owned(),
        };

        let stored: EncryptedJournal = cipher
            .default_keyset()
            .encrypt_stored(account.clone())
            .await
            .expect("the call should seal the record");
        let opened: Account = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");

        assert_eq!(
            opened, account,
            "the record should open to the account that it sealed"
        );
    }
}

/// The plaintext struct of a stored record.
trait HasRecord {
    /// The type of the plaintext struct.
    type Record;
}

/// One account as a stored record of `vaults`. The plaintext struct names
/// the record through `Self`.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = <Self as HasRecord>::Record, path = "vaults")]
struct EncryptedVault {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

impl HasRecord for EncryptedVault {
    type Record = Account;
}

mod given_a_record_type_that_names_self {
    use super::*;

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let account = Account {
            id: 9,
            email: "grace@example.com".to_owned(),
        };

        let stored: EncryptedVault = cipher
            .default_keyset()
            .encrypt_stored(account.clone())
            .await
            .expect("the call should seal the record");
        assert_eq!(
            stored.id, 9,
            "the record should store the id as a passthrough value"
        );
        let opened: Account = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");

        assert_eq!(
            opened, account,
            "the record should open to the account that it sealed"
        );
    }
}

/// The plaintext of one profile.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Profile {
    name: String,
    nickname: Option<String>,
}

/// One profile as a stored record of `profiles`. `Text` stores both a
/// `String` and an `Option<String>`, so it is the type of both fields.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Profile, path = "profiles")]
struct EncryptedProfile {
    name: Text,
    nickname: Text,
}

mod given_a_plaintext_field_that_may_be_null {
    use super::*;

    /// Ada's profile, with her nickname or with none.
    fn profile(nickname: Option<&str>) -> Profile {
        Profile {
            name: "Ada".to_owned(),
            nickname: nickname.map(str::to_owned),
        }
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_a_nickname() {
        let (cipher, _) = recording_cipher().await;
        let stored: EncryptedProfile = cipher
            .default_keyset()
            .encrypt_stored(profile(Some("Countess")))
            .await
            .expect("the call should seal the record");

        let opened: Profile = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");

        assert_eq!(
            opened,
            profile(Some("Countess")),
            "the record should open to the profile that it sealed"
        );
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_no_nickname() {
        let (cipher, _) = recording_cipher().await;
        let stored: EncryptedProfile = cipher
            .default_keyset()
            .encrypt_stored(profile(None))
            .await
            .expect("the call should seal the record");

        assert_eq!(
            texts(&stored.nickname.path),
            vec!["profiles", "nickname"],
            "the field should store the null that it seals, under its path"
        );
        let opened: Profile = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");
        assert_eq!(
            opened,
            profile(None),
            "the record should open to no nickname"
        );
    }
}

/// A note with a path of its own: `notes`. Alone, it is the value
/// `notes`. As the type of a field, it takes the segment of the field.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError, path = "notes")]
struct Notes {
    #[stash(default = Self::VERSION)]
    version: u8,
    path: Path,
    sealed: SealedValue,
    hash: EqualityTerm,
}

impl Notes {
    /// The version of each stored note.
    const VERSION: u8 = 1;
}

/// The plaintext of one member.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Member {
    email: String,
    user_note: String,
    notes: String,
}

/// Grace, with two notes.
fn grace() -> Member {
    Member {
        email: "grace@example.com".to_owned(),
        user_note: "prefers email".to_owned(),
        notes: "met at the conference".to_owned(),
    }
}

/// One member as a stored record of `members`. Each field shows one form
/// of the segment of a field:
///
/// - `email` has a type with no path, and the segment `mail` of its
///   attribute;
/// - `user_note` has a type with the path `notes`, and the segment
///   `user_note` of its attribute;
/// - `notes` has a type with the path `notes`. Its name is that path.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Member, path = "members")]
struct EncryptedMember {
    #[stash(path = "mail")]
    email: Text,
    #[stash(path = "user_note")]
    user_note: Notes,
    notes: Notes,
}

mod given_the_segment_of_each_field {
    use super::*;

    /// The record of a member, written by hand.
    macro_rules! members {
        () => {
            record()
                .path(label(segment!("members")))
                .field(
                    "email",
                    ciphertext()
                        .of::<String>()
                        .index(equality())
                        .path(label(segment!("mail"))),
                )
                .field(
                    "user_note",
                    ciphertext()
                        .of::<String>()
                        .index(equality())
                        .path(label(segment!("user_note"))),
                )
                .field(
                    "notes",
                    ciphertext()
                        .of::<String>()
                        .index(equality())
                        .path(label(segment!("notes"))),
                )
        };
    }

    #[tokio::test]
    async fn each_field_stores_the_path_of_the_record_then_its_segment() {
        let (cipher, _) = recording_cipher().await;
        let stored: EncryptedMember = cipher
            .default_keyset()
            .encrypt_stored(grace())
            .await
            .expect("the call should seal the record");

        assert_eq!(
            texts(&stored.email.path),
            vec!["members", "mail"],
            "a field with a `path` attribute and a type with no path should store the attribute"
        );
        assert_eq!(
            texts(&stored.user_note.path),
            vec!["members", "user_note"],
            "a field with a `path` attribute should store the attribute, not the path of its type"
        );
        assert_eq!(
            texts(&stored.notes.path),
            vec!["members", "notes"],
            "a field named as the path of its type should store its name"
        );
        assert_eq!(
            (stored.user_note.version, stored.notes.version),
            (Notes::VERSION, Notes::VERSION),
            "each note should store the version of its type"
        );
        let opened: Member = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");
        assert_eq!(
            opened,
            grace(),
            "the record should open to the member that it sealed"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_record_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let stored: EncryptedMember = keyset
            .encrypt_stored(grace())
            .await
            .expect("the call should seal the record");
        let (derived_generated, _) = take_descriptors(&sent);
        let output = members!()
            .encrypt(grace(), &keyset)
            .typed()
            .await
            .expect("the record written by hand should seal the member");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the record and the record written by hand should send the same key descriptors"
        );
        let from_hand: EncryptedMember = output
            .transcode()
            .expect("the record should read the output");
        let opened: Member = cipher
            .decrypt_stored(from_hand)
            .await
            .expect("the record should open what the record written by hand sealed");
        assert_eq!(
            opened,
            grace(),
            "the record should open the output of the record"
        );
        let opened: Member = members!()
            .decrypt_typed(
                <EncryptedMember as stack_encrypt::output::IntoOutput<_>>::into_output(stored)
                    .expect("the record should give its output back"),
                &cipher,
            )
            .await
            .expect("the record written by hand should open the record");
        assert_eq!(
            opened,
            grace(),
            "the record written by hand should open the record"
        );
    }

    #[tokio::test]
    async fn the_type_of_a_field_alone_has_its_own_path() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let alone: Notes = keyset
            .encrypt_stored("prefers email".to_owned())
            .await
            .expect("the call should seal the note");
        let (alone_generated, _) = take_descriptors(&sent);
        ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("notes")))
            .encrypt("prefers email".to_owned(), &keyset)
            .typed()
            .await
            .expect("the note written by hand should seal the text");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            texts(&alone.path),
            vec!["notes"],
            "a note alone should store its own path"
        );
        assert_eq!(
            alone_generated, by_hand_generated,
            "a note alone and the note written by hand should send the same key descriptors"
        );
        let opened: String = cipher
            .decrypt_stored(alone)
            .await
            .expect("the note should open");
        assert_eq!(opened, "prefers email", "the note should open to its text");
    }
}

mod given_an_output_that_does_not_fit_the_record {
    use super::*;
    use stack_encrypt::output::{HNil, Map};

    /// The entry `key` of a passthrough value `7`.
    fn seven(key: &'static str) -> Entry<output::Passthrough<u64>> {
        Entry::new(key, output::Passthrough::new(7u64))
    }

    #[test]
    fn refuses_one_value_in_the_clear_as_not_a_record() {
        let read = output::Passthrough::new(7u64).read(EncryptedAccountVisitor::new());

        assert!(
            matches!(read, Err(TranscodeError::NotARecord)),
            "a value in the clear should not be read as a record, got: {read:?}"
        );
    }

    #[test]
    fn refuses_a_sequence_as_not_a_record() {
        let read = Vec::<output::Passthrough<u64>>::new().read(EncryptedAccountVisitor::new());

        assert!(
            matches!(read, Err(TranscodeError::NotARecord)),
            "a sequence should not be read as a record, got: {read:?}"
        );
    }

    #[tokio::test]
    async fn refuses_an_encrypted_value_as_not_a_record() {
        let (cipher, _) = recording_cipher().await;
        let email = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("email"))
            .encrypt("ada@example.com".to_owned(), &cipher.default_keyset())
            .typed()
            .await
            .expect("the email should seal");

        let read = email.read(EncryptedAccountVisitor::new());

        assert!(
            matches!(read, Err(TranscodeError::NotARecord)),
            "one encrypted value should not be read as a record, got: {read:?}"
        );
    }

    #[test]
    fn refuses_a_record_with_no_entry_for_a_field() {
        let read = Map::new(HCons(seven("id"), HNil)).read(EncryptedAccountVisitor::new());

        assert!(
            matches!(read, Err(TranscodeError::FieldMissing { field: "email" })),
            "a record with no entry for `email` should be refused, got: {read:?}"
        );
    }

    #[test]
    fn refuses_an_entry_that_no_field_takes() {
        let read = Map::new(HCons(seven("id"), HCons(seven("phone"), HNil)))
            .read(EncryptedAccountVisitor::new());

        assert!(
            matches!(&read, Err(TranscodeError::EntryNotAField { key }) if key == "phone"),
            "an entry of no field should be refused with its key, got: {read:?}"
        );
    }

    #[test]
    fn refuses_a_second_entry_for_one_field() {
        let read = Map::new(HCons(seven("id"), HCons(seven("id"), HNil)))
            .read(EncryptedAccountVisitor::new());

        assert!(
            matches!(read, Err(TranscodeError::EntryRepeated { field: "id" })),
            "a second entry for `id` should be refused as a repeated entry, got: {read:?}"
        );
    }
}

/// A stored record that a `macro_rules!` macro writes. The macro names the
/// plaintext and the type of a field through `$crate`. The macro is in one
/// module. The record is in another.
mod written_by_a_macro {
    /// Writes the stored record `$name` of an account.
    macro_rules! account_record {
        ($name:ident) => {
            #[derive(Debug, Clone, stack_encrypt::target::EncryptTarget)]
            #[stash(record = $crate::Account, path = "macro_accounts")]
            pub(crate) struct $name {
                #[stash(passthrough)]
                pub(crate) id: u64,
                pub(crate) email: $crate::Token,
            }
        };
    }

    pub(crate) use account_record;
}

mod records_of_a_macro {
    super::written_by_a_macro::account_record!(MacroAccount);
}

mod given_a_record_that_a_macro_writes {
    use super::*;

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let account = Account {
            id: 7,
            email: "ada@example.com".to_owned(),
        };

        let stored: records_of_a_macro::MacroAccount = cipher
            .default_keyset()
            .encrypt_stored(account.clone())
            .await
            .expect("the call should seal the record");
        assert_eq!(stored.id, 7, "the record should store the id");
        let opened: Account = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");

        assert_eq!(
            opened, account,
            "the record should open to the account that it sealed"
        );
    }
}

/// `stack_encrypt` under another path, for `#[stash(crate = "..")]`.
mod encryption {
    pub use stack_encrypt::*;
}

/// One account as a stored record that names `stack_encrypt` through
/// `crate = ".."`.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(crate = "crate::encryption", record = Account, path = "renamed_accounts")]
struct RenamedAccount {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

mod given_the_path_of_the_crate {
    use super::*;

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_record() {
        let (cipher, _) = recording_cipher().await;
        let account = Account {
            id: 7,
            email: "ada@example.com".to_owned(),
        };

        let stored: RenamedAccount = cipher
            .default_keyset()
            .encrypt_stored(account.clone())
            .await
            .expect("the call should seal the record");
        let opened: Account = cipher
            .decrypt_stored(stored)
            .await
            .expect("the record should open");

        assert_eq!(
            opened, account,
            "the record should open to the account that it sealed"
        );
    }
}
