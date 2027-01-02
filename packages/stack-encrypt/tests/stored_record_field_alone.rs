//! One field of a stored record, encrypted, decrypted, or queried alone.
//!
//! The derive of a stored record writes a field reference for each
//! encrypted field, such as `EncryptedUser::EMAIL`.
//! `keyset.encrypt_with(EncryptedUser::EMAIL, email)` encrypts the field
//! alone. `cipher.decrypt_with(EncryptedUser::EMAIL, stored)` opens it
//! alone. `EncryptedUser::EMAIL.query::<op::Eq>()` is the query of the
//! field.
//!
//! A field alone has the context of the same field of the whole record.
//! Each test shows that in two ways. The key descriptor of the field alone
//! is the descriptor of the same field of the whole record. And a value
//! sealed one way opens the other way.
//!
//! A record can read its bind from a field. The tests show the same for
//! such a record. Its field reference states that bind as one that the
//! caller gives.
//!
//! The calls that do not compile are in `tests/ui/only_*.rs`.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{label, TenantId, UniqueId};
use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::index::{EqualityTerm, OreBlockTerm};
use stack_encrypt::output::stored::{EncryptedFrom, StoredLabels, TranscodeError};
use stack_encrypt::output::{DeserializeLabel, EncryptedQuery, HList, Label, Path};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{
    op, segment, CipherText, Decrypt, Encrypt, Error, SealedValue, StackCipher, StackCipherText,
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

/// The bytes of the term under `key` of a query.
fn query_term(query: &StackCipherText, key: &str) -> Vec<u8> {
    let CipherText::Map(outputs) = query else {
        panic!("expected a map of outputs, got: {query:?}");
    };
    outputs
        .iter()
        .find_map(|(name, node)| match node {
            CipherText::Term(term) if name.as_str() == key => Some(term.as_bytes().to_vec()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected a term node under `{key}`, got: {query:?}"))
}

/// The outputs of the field `email` of a record that the tree route
/// stored.
fn email_of(stored: StackCipherText) -> StackCipherText {
    let CipherText::Map(fields) = stored else {
        panic!("a record should store a map");
    };
    fields
        .into_iter()
        .find_map(|(name, outputs)| (name == "email").then_some(outputs))
        .expect("the record should store the field `email`")
}

/// `stored` with the outputs of its field `email` replaced by `email`.
fn with_email(stored: StackCipherText, email: StackCipherText) -> StackCipherText {
    let CipherText::Map(mut fields) = stored else {
        panic!("a record should store a map");
    };
    let (_, outputs) = fields
        .iter_mut()
        .find(|(name, _)| name == "email")
        .expect("the record should store the field `email`");
    *outputs = email;
    CipherText::Map(fields)
}

/// A text as a field of a record stores it: the labelled path, the sealed
/// value, every label of its record, and an equality term.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Text {
    path: Path,
    sealed: SealedValue,
    labels: Labels,
    hash: EqualityTerm,
}

/// A number as a field of a record stores it: the labelled path, the
/// sealed value, every label of its record, and an order term.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = i32, error = TranscodeError)]
struct Number {
    path: Path,
    sealed: SealedValue,
    labels: Labels,
    order: OreBlockTerm<i32>,
}

/// A text with no path and no label: its sealed value and its equality
/// term.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Token {
    sealed: SealedValue,
    hash: EqualityTerm,
}

/// The plaintext of one user.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct User {
    id: u64,
    email: String,
    age: i32,
}

/// Ada, the user 7, who is 36.
fn ada() -> User {
    User {
        id: 7,
        email: "ada@example.com".to_owned(),
        age: 36,
    }
}

/// One user as a stored record of `users`. The caller gives the tenant,
/// and each field stores it as a label.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = User, path = "users", partition(label, TenantId<u64>))]
struct EncryptedUser {
    #[stash(passthrough)]
    id: u64,
    pub email: Text,
    pub age: Number,
}

/// Ada as a stored record of the tenant 42, and the key descriptors of the
/// call.
async fn sealed_user(
    cipher: &Cipher,
    sent: &Arc<Mutex<SentDescriptors>>,
) -> (EncryptedUser, Vec<String>) {
    let user: EncryptedUser = cipher
        .default_keyset()
        .encrypt_stored(ada())
        .with_partition(TenantId(42u64))
        .await
        .expect("the call should seal the user");
    let (generated, _) = take_descriptors(sent);
    (user, generated)
}

/// The email of Ada alone, of the tenant 42, and the key descriptors of
/// the call.
async fn sealed_email(cipher: &Cipher, sent: &Arc<Mutex<SentDescriptors>>) -> (Text, Vec<String>) {
    let email: Text = cipher
        .default_keyset()
        .encrypt_with(EncryptedUser::EMAIL, String::from("ada@example.com"))
        .with_partition(TenantId(42u64))
        .await
        .expect("the call should seal the email alone");
    let (generated, _) = take_descriptors(sent);
    (email, generated)
}

mod given_a_labelled_partition {
    use super::*;

    #[tokio::test]
    async fn has_the_key_descriptor_of_the_field_of_the_whole_record() {
        let (cipher, sent) = recording_cipher().await;
        let (_, whole) = sealed_user(&cipher, &sent).await;
        let (_, alone) = sealed_email(&cipher, &sent).await;

        assert_eq!(alone.len(), 1, "the email alone should need one key");
        assert_eq!(
            alone.first(),
            whole.first(),
            "the email alone should have the key descriptor of the email of the whole record"
        );
    }

    #[tokio::test]
    async fn stores_the_whole_path_the_labels_and_the_term_of_the_field() {
        let (cipher, sent) = recording_cipher().await;
        let (user, _) = sealed_user(&cipher, &sent).await;
        let (email, _) = sealed_email(&cipher, &sent).await;

        assert_eq!(
            texts(&email.path),
            ["users", "email"],
            "the path should start with the record"
        );
        assert_eq!(
            email.path, user.email.path,
            "the path should be the path of the field"
        );
        assert_eq!(
            email.labels, user.email.labels,
            "the labels should be the labels of the field"
        );
        assert_eq!(
            email.hash, user.email.hash,
            "the term should be the term of the field"
        );
    }

    #[tokio::test]
    async fn opens_the_field_of_the_whole_record_alone() {
        let (cipher, sent) = recording_cipher().await;
        let (user, _) = sealed_user(&cipher, &sent).await;
        let whole: User = cipher
            .decrypt_stored(user.clone())
            .expect(TenantId(42u64))
            .await
            .expect("the whole record should open");
        let (_, whole_retrieved) = take_descriptors(&sent);

        let email: String = cipher
            .decrypt_with(EncryptedUser::EMAIL, user.email)
            .expect(TenantId(42u64))
            .await
            .expect("the email of the whole record should open alone");
        let (_, alone_retrieved) = take_descriptors(&sent);

        assert_eq!(
            email, whole.email,
            "the email should open to the email of Ada"
        );
        assert_eq!(
            alone_retrieved.first(),
            whole_retrieved.first(),
            "the email alone should open with the key descriptor of the email of the whole record"
        );
    }

    #[tokio::test]
    async fn opens_as_the_field_of_the_whole_record() {
        let (cipher, sent) = recording_cipher().await;
        let (user, _) = sealed_user(&cipher, &sent).await;
        let (email, _) = sealed_email(&cipher, &sent).await;
        let with_the_email = EncryptedUser { email, ..user };

        let opened: User = cipher
            .decrypt_stored(with_the_email)
            .expect(TenantId(42u64))
            .await
            .expect("the email sealed alone should open in the whole record");

        assert_eq!(opened, ada(), "the record should open to Ada");
    }

    #[tokio::test]
    async fn opens_alone_under_its_keyset() {
        let (cipher, sent) = recording_cipher().await;
        let (email, _) = sealed_email(&cipher, &sent).await;

        let opened: String = cipher
            .default_keyset()
            .decrypt_with(EncryptedUser::EMAIL, email)
            .expect(TenantId(42u64))
            .await
            .expect("the email should open alone");

        assert_eq!(
            opened, "ada@example.com",
            "the email should open to its text"
        );
    }

    #[tokio::test]
    async fn refuses_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let (email, _) = sealed_email(&cipher, &sent).await;

        let refused: Result<String, Error> = cipher
            .decrypt_with(EncryptedUser::EMAIL, email)
            .expect(TenantId(43u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "an email of the tenant 42 should be refused for the tenant 43, got {refused:?}"
        );
        assert_eq!(key_requests(&sent), (0, 0), "with no key request");
    }

    #[tokio::test]
    async fn refuses_the_value_of_another_field_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let (user, _) = sealed_user(&cipher, &sent).await;
        let mut age = user.age;
        age.path = user.email.path;

        let refused: Result<i32, Error> = cipher
            .decrypt_with(EncryptedUser::AGE, age)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "an age stored under the path of the email should be refused, got {refused:?}"
        );
        assert_eq!(key_requests(&sent), (0, 0), "with no key request");
    }

    #[tokio::test]
    async fn queries_the_term_that_the_whole_record_stores() {
        let (cipher, sent) = recording_cipher().await;
        let (user, _) = sealed_user(&cipher, &sent).await;

        let query = EncryptedUser::EMAIL
            .query::<op::Eq>()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .with_partition(TenantId(42u64))
            .await
            .expect("the query should be derived");

        assert_eq!(
            query_term(&query, "eq"),
            user.email.hash.as_bytes().to_vec(),
            "the query should send the term that the whole record stores"
        );
    }

    #[tokio::test]
    async fn a_typed_query_has_the_path_and_the_term_of_the_field() {
        let (cipher, sent) = recording_cipher().await;
        let (user, _) = sealed_user(&cipher, &sent).await;

        let query: EncryptedQuery<HList![EqualityTerm]> = EncryptedUser::EMAIL
            .query::<op::Eq>()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the typed query should be derived");

        let term: &EqualityTerm = query.term();
        assert_eq!(
            term, &user.email.hash,
            "the typed query should have the term that the whole record stores"
        );
        assert_eq!(
            query.path(),
            &user.email.path,
            "the typed query should have the path of the field"
        );
    }

    /// A block ORE term has a random nonce, so its bytes differ from the
    /// stored term. The comparator says how the two values compare.
    #[tokio::test]
    async fn queries_an_order_index() {
        let (cipher, sent) = recording_cipher().await;
        let (user, _) = sealed_user(&cipher, &sent).await;
        let keyset = cipher.default_keyset();
        let query_of = |age| {
            EncryptedUser::AGE
                .query::<op::Gt>()
                .encrypt(age, &keyset)
                .with_partition(TenantId(42u64))
        };

        let same = query_of(36)
            .await
            .expect("the age should have a query of `op::Gt`");
        let younger = query_of(30)
            .await
            .expect("the age should have a query of `op::Gt`");

        let term_of = |query: &StackCipherText| {
            OreBlockTerm::<i32>::from_bytes(query_term(query, "ore_block"))
                .expect("a block ORE term")
        };
        assert_eq!(
            term_of(&same).compare(&user.age.order),
            Some(std::cmp::Ordering::Equal),
            "a query of 36 should compare equal to the age of Ada"
        );
        assert_eq!(
            term_of(&younger).compare(&user.age.order),
            Some(std::cmp::Ordering::Less),
            "a query of 30 should compare less than the age of Ada"
        );
    }

    #[test]
    fn names_its_field() {
        assert_eq!(
            EncryptedUser::EMAIL.name(),
            "email",
            "the reference should name the field"
        );
    }
}

/// The plaintext of one account.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Account {
    id: u64,
    email: String,
}

/// The account 7 of Ada.
fn account() -> Account {
    Account {
        id: 7,
        email: "ada@example.com".to_owned(),
    }
}

/// One account as a stored record of `accounts`, bound to its own id.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(UniqueId<u64> = field(id)))]
struct EncryptedAccount {
    #[stash(passthrough)]
    id: u64,
    email: Token,
}

/// One account bound to its own id, stored as a label beside each field.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(label, UniqueId<u64> = field(id)))]
struct LabelledAccount {
    #[stash(passthrough)]
    id: u64,
    email: Text,
}

mod given_a_bind_read_from_a_field {
    use super::*;

    #[tokio::test]
    async fn takes_the_bind_from_the_caller_with_the_key_descriptor_of_the_whole_record() {
        let (cipher, sent) = recording_cipher().await;
        let whole: EncryptedAccount = cipher
            .default_keyset()
            .encrypt_stored(account())
            .await
            .expect("the call should seal the account");
        let (whole_generated, _) = take_descriptors(&sent);

        let email: Token = cipher
            .default_keyset()
            .encrypt_with(EncryptedAccount::EMAIL, String::from("ada@example.com"))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the email alone");
        let (alone_generated, _) = take_descriptors(&sent);

        assert_eq!(
            alone_generated, whole_generated,
            "the email alone, bound to 7, should have the key descriptor of the email of the account 7"
        );
        assert_eq!(
            email.hash, whole.email.hash,
            "the term should be the term of the field"
        );
    }

    #[tokio::test]
    async fn opens_each_way() {
        let (cipher, _) = recording_cipher().await;
        let whole: EncryptedAccount = cipher
            .default_keyset()
            .encrypt_stored(account())
            .await
            .expect("the call should seal the account");
        let email: Token = cipher
            .default_keyset()
            .encrypt_with(EncryptedAccount::EMAIL, String::from("grace@example.com"))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the email alone");

        let alone: String = cipher
            .decrypt_with(EncryptedAccount::EMAIL, whole.email.clone())
            .with_bind(UniqueId(7u64))
            .await
            .expect("the email of the account should open alone");
        let in_the_record: Account = cipher
            .decrypt_stored(EncryptedAccount { email, ..whole })
            .await
            .expect("the email sealed alone should open in the account 7");

        assert_eq!(
            alone, "ada@example.com",
            "the email should open to its text"
        );
        assert_eq!(
            in_the_record.email, "grace@example.com",
            "the account should open to the email sealed alone"
        );
    }

    #[tokio::test]
    async fn does_not_open_under_another_bind() {
        let (cipher, _) = recording_cipher().await;
        let whole: EncryptedAccount = cipher
            .default_keyset()
            .encrypt_stored(account())
            .await
            .expect("the call should seal the account");

        let refused: Result<String, Error> = cipher
            .decrypt_with(EncryptedAccount::EMAIL, whole.email)
            .with_bind(UniqueId(8u64))
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "an email of the account 7 should not open as the account 8, got {refused:?}"
        );
    }

    #[tokio::test]
    async fn a_labelled_bind_takes_expect_and_opens_each_way() {
        let (cipher, sent) = recording_cipher().await;
        let whole: LabelledAccount = cipher
            .default_keyset()
            .encrypt_stored(account())
            .await
            .expect("the call should seal the account");
        let (whole_generated, _) = take_descriptors(&sent);
        let email: Text = cipher
            .default_keyset()
            .encrypt_with(LabelledAccount::EMAIL, String::from("ada@example.com"))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the email alone");
        let (alone_generated, _) = take_descriptors(&sent);

        assert_eq!(
            alone_generated, whole_generated,
            "the email alone should have the key descriptor of the email of the account 7"
        );
        assert_eq!(
            email.labels, whole.email.labels,
            "the email should store the id as a label"
        );
        let alone: String = cipher
            .decrypt_with(LabelledAccount::EMAIL, whole.email.clone())
            .expect(UniqueId(7u64))
            .await
            .expect("the email of the account should open alone");
        let in_the_record: Account = cipher
            .decrypt_stored(LabelledAccount { email, ..whole })
            .await
            .expect("the email sealed alone should open in the account 7");
        assert_eq!(
            alone, "ada@example.com",
            "the email should open to its text"
        );
        assert_eq!(in_the_record, account(), "the account should open to Ada");
    }

    #[tokio::test]
    async fn a_labelled_bind_refuses_another_id_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let whole: LabelledAccount = cipher
            .default_keyset()
            .encrypt_stored(account())
            .await
            .expect("the call should seal the account");
        take_descriptors(&sent);

        let refused: Result<String, Error> = cipher
            .decrypt_with(LabelledAccount::EMAIL, whole.email)
            .expect(UniqueId(8u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "an email of the account 7 should be refused for the account 8, got {refused:?}"
        );
        assert_eq!(key_requests(&sent), (0, 0), "with no key request");
    }

    #[tokio::test]
    async fn queries_with_no_bind() {
        let (cipher, _) = recording_cipher().await;
        let whole: EncryptedAccount = cipher
            .default_keyset()
            .encrypt_stored(account())
            .await
            .expect("the call should seal the account");

        let query = EncryptedAccount::EMAIL
            .query::<op::Eq>()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .await
            .expect("the query should be derived");

        assert_eq!(
            query_term(&query, "eq"),
            whole.email.hash.as_bytes().to_vec(),
            "the query should send the term that the account stores"
        );
    }
}

/// The plaintext of one contact.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Contact {
    email: String,
}

/// One contact of a tenant and an ID that the caller gives. Neither is a
/// label.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Contact, path = "contacts", partition(TenantId<u64>), bind(UniqueId<u64>))]
struct EncryptedContact {
    email: Token,
}

/// One contact of the tenant 7, whose value the declaration has.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Contact, path = "sessions", partition(TenantId<u64> = 7))]
struct FixedContact {
    email: Token,
}

mod given_values_that_are_not_labels {
    use super::*;

    #[tokio::test]
    async fn takes_the_partition_and_the_bind_each_way() {
        let (cipher, sent) = recording_cipher().await;
        let whole: EncryptedContact = cipher
            .default_keyset()
            .encrypt_stored(Contact {
                email: "ada@example.com".to_owned(),
            })
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the contact");
        let (whole_generated, _) = take_descriptors(&sent);
        let email: Token = cipher
            .default_keyset()
            .encrypt_with(EncryptedContact::EMAIL, String::from("ada@example.com"))
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the email alone");
        let (alone_generated, _) = take_descriptors(&sent);

        assert_eq!(
            alone_generated, whole_generated,
            "the email alone should have the key descriptor of the email of the contact"
        );
        let opened: String = cipher
            .decrypt_with(EncryptedContact::EMAIL, whole.email)
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the email of the contact should open alone");
        let in_the_record: Contact = cipher
            .decrypt_stored(EncryptedContact { email })
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the email sealed alone should open in the contact");
        assert_eq!(
            opened, "ada@example.com",
            "the email should open to its text"
        );
        assert_eq!(
            in_the_record.email, "ada@example.com",
            "the contact should open"
        );
    }

    /// The tenant is not a label. So a call of another tenant asks for
    /// the key, and the key does not open the value.
    #[tokio::test]
    async fn another_tenant_fails_after_the_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let email: Token = cipher
            .default_keyset()
            .encrypt_with(EncryptedContact::EMAIL, String::from("ada@example.com"))
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the email alone");
        take_descriptors(&sent);

        let refused: Result<String, Error> = cipher
            .decrypt_with(EncryptedContact::EMAIL, email)
            .with_partition(TenantId(43u64))
            .with_bind(UniqueId(7u64))
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "an email of the tenant 42 should not open for the tenant 43, got {refused:?}"
        );
        assert_eq!(key_requests(&sent), (0, 1), "after one key request");
    }

    #[tokio::test]
    async fn a_fixed_partition_takes_nothing() {
        let (cipher, sent) = recording_cipher().await;
        let whole: FixedContact = cipher
            .default_keyset()
            .encrypt_stored(Contact {
                email: "ada@example.com".to_owned(),
            })
            .await
            .expect("the call should seal the contact");
        let (whole_generated, _) = take_descriptors(&sent);
        let email: Token = cipher
            .default_keyset()
            .encrypt_with(FixedContact::EMAIL, String::from("ada@example.com"))
            .await
            .expect("the call should seal the email alone");
        let (alone_generated, _) = take_descriptors(&sent);

        assert_eq!(
            alone_generated, whole_generated,
            "the email alone should have the key descriptor of the email of the contact"
        );
        let opened: String = cipher
            .decrypt_with(FixedContact::EMAIL, whole.email)
            .await
            .expect("the email of the contact should open alone");
        let in_the_record: Contact = cipher
            .decrypt_stored(FixedContact { email })
            .await
            .expect("the email sealed alone should open in the contact");
        assert_eq!(
            opened, "ada@example.com",
            "the email should open to its text"
        );
        assert_eq!(
            in_the_record.email, "ada@example.com",
            "the contact should open"
        );
    }
}

/// A stored record that names the type of its ID.
trait Keyed {
    /// The type of the ID.
    type Id;
}

/// One account bound to its own id, of a type that the struct names with
/// `Self`.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(
    record = Account,
    path = "accounts",
    bind(label, UniqueId<<Self as Keyed>::Id> = field(id))
)]
struct OwnAccount {
    #[stash(passthrough)]
    id: u64,
    email: Text,
}

impl Keyed for OwnAccount {
    type Id = u64;
}

mod given_a_record_that_names_itself {
    use super::*;

    #[tokio::test]
    async fn the_field_alone_has_the_context_of_the_field_of_the_whole_record() {
        let (cipher, sent) = recording_cipher().await;
        let whole: OwnAccount = cipher
            .default_keyset()
            .encrypt_stored(account())
            .await
            .expect("the call should seal the account");
        let (whole_generated, _) = take_descriptors(&sent);
        let email: Text = cipher
            .default_keyset()
            .encrypt_with(OwnAccount::EMAIL, String::from("ada@example.com"))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the email alone");
        let (alone_generated, _) = take_descriptors(&sent);

        assert_eq!(
            alone_generated, whole_generated,
            "the email alone should have the key descriptor of the email of the account 7"
        );
        assert_eq!(
            email.labels, whole.email.labels,
            "the email should store the id 7"
        );
        let opened: String = cipher
            .decrypt_with(OwnAccount::EMAIL, whole.email.clone())
            .expect(UniqueId(7u64))
            .await
            .expect("the email of the account should open alone");
        let in_the_record: Account = cipher
            .decrypt_stored(OwnAccount { email, ..whole })
            .await
            .expect("the email sealed alone should open in the account 7");
        assert_eq!(
            opened, "ada@example.com",
            "the email should open to its text"
        );
        assert_eq!(in_the_record, account(), "the account should open to Ada");
    }
}

/// A note that stores its path.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
#[stash(path = "notes")]
struct Note {
    path: Path,
    sealed: SealedValue,
}

/// A memo that does not store its path.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
#[stash(path = "memos")]
struct Memo {
    sealed: SealedValue,
}

/// `encrypt_with` takes any declaration that the stored type is built
/// from. A stored struct sealed under a declaration other than its own is
/// refused when it is opened.
mod given_a_declaration_other_than_the_one_the_struct_states {
    use super::*;

    #[tokio::test]
    async fn a_stored_path_is_refused_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let note: Note = cipher
            .default_keyset()
            .encrypt_with(
                ciphertext().of::<String>().path(label(segment!("memos"))),
                String::from("call Ada"),
            )
            .await
            .expect("the call should seal the note under another path");
        take_descriptors(&sent);

        let refused: Result<String, Error> = cipher.decrypt_stored(note).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a note under the path `memos` should be refused, got {refused:?}"
        );
        assert_eq!(key_requests(&sent), (0, 0), "with no key request");
    }

    #[tokio::test]
    async fn a_path_that_is_not_stored_fails_to_open() {
        let (cipher, _) = recording_cipher().await;
        let memo: Memo = cipher
            .default_keyset()
            .encrypt_with(
                ciphertext().of::<String>().path(segment!("notes")),
                String::from("call Ada"),
            )
            .await
            .expect("the call should seal the memo under another path");

        let refused: Result<String, Error> = cipher.decrypt_stored(memo).await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "a memo under the path `notes` should not open, got {refused:?}"
        );
    }
}

/// A field may state a labelled partition of its own, in a record that
/// states none. The output of the field then has that label, in the whole
/// record and alone. A field of a record never has a `given` value of its
/// own. `tests/ui/record_field_misuse.rs` shows the refusal.
mod given_a_field_with_a_labelled_partition_of_its_own {
    use super::*;
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{record, RecordDeclaration as _};
    use stack_encrypt::output::{Encrypted, Entry, HList, HNil, Map, UnderContext};

    /// The email of the tenant 7.
    type Email = Encrypted<String, HNil, HList![TenantId<u64>]>;

    /// The typed output of the record `users`, with the one field `email`.
    type User = UnderContext<HNil, Map<HList![Entry<Email>]>>;

    /// The plaintext of the record `users`.
    #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Person {
        email: String,
    }

    /// The field `email` of the tenant 7.
    macro_rules! email_of_the_tenant_7 {
        () => {
            ciphertext()
                .of::<String>()
                .path(segment!("email"))
                .partition(label(TenantId(7u64)))
        };
    }

    #[tokio::test]
    async fn a_fixed_partition_has_the_key_descriptor_of_the_whole_record() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let whole: User = record()
            .path(segment!("users"))
            .field("email", email_of_the_tenant_7!())
            .encrypt(
                Person {
                    email: "ada@example.com".to_owned(),
                },
                &keyset,
            )
            .typed()
            .await
            .expect("the call should seal the record");
        let (whole_generated, _) = take_descriptors(&sent);
        let email: Email = record()
            .path(segment!("users"))
            .only(email_of_the_tenant_7!())
            .encrypt(String::from("ada@example.com"), &keyset)
            .typed()
            .await
            .expect("the call should seal the email alone");
        let (alone_generated, _) = take_descriptors(&sent);

        assert_eq!(
            alone_generated, whole_generated,
            "the email alone should have the key descriptor of the email of the record"
        );
        let tenant: &TenantId<u64> = email.label();
        assert_eq!(
            tenant,
            &TenantId(7),
            "the email alone should have the tenant 7"
        );
        let opened: String = record()
            .path(segment!("users"))
            .only(email_of_the_tenant_7!())
            .decrypt_typed(email, &cipher)
            .await
            .expect("the email alone should open");
        let in_the_record: Person = record()
            .path(segment!("users"))
            .field("email", email_of_the_tenant_7!())
            .decrypt_typed(whole, &cipher)
            .await
            .expect("the record should open");
        assert_eq!(
            opened, "ada@example.com",
            "the email should open to its text"
        );
        assert_eq!(
            in_the_record.email, "ada@example.com",
            "the record should open"
        );
    }
}

/// A record with a labelled bind, and a field with a labelled partition of
/// its own. The output of the field alone has the label of the record,
/// then the label of the field.
mod given_a_label_on_the_record_and_a_label_on_the_field {
    use super::*;
    use stack_encrypt::context::given;
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{record, RecordDeclaration as _};
    use stack_encrypt::output::{Encrypted, Entry, HCons, HList, HNil, Map, UnderContext};

    /// The email alone: the ID of the record, then the tenant of the field.
    type EmailAlone = Encrypted<String, HNil, HList![UniqueId<u64>, TenantId<u64>]>;

    /// The email as a field of the whole record: the tenant of the field.
    type Email = Encrypted<String, HNil, HList![TenantId<u64>]>;

    /// The typed output of the whole record: the ID of the record, around
    /// the map of its one field.
    type User = UnderContext<HList![UniqueId<u64>], Map<HList![Entry<Email>]>>;

    /// The plaintext of the record `users`.
    #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Person {
        email: String,
    }

    /// The record `users`, bound to an ID that the caller gives.
    macro_rules! users {
        () => {
            record()
                .path(segment!("users"))
                .bind(label(given::<UniqueId<u64>>()))
        };
    }

    /// The field `email` of the tenant 7.
    macro_rules! email {
        () => {
            ciphertext()
                .of::<String>()
                .path(segment!("email"))
                .partition(label(TenantId(7u64)))
        };
    }

    /// The email alone, as the field of the whole record of the ID 7.
    fn in_the_record(email: EmailAlone) -> User {
        let (ciphertext, path, terms, HCons(id, HCons(tenant, HNil))) = email.into_parts();
        let email = Encrypted::from_parts(ciphertext, path, terms, HCons(tenant, HNil));
        UnderContext::new(
            Path::default(),
            HCons(id, HNil),
            Map::new(HCons(Entry::new("email", email), HNil)),
        )
    }

    /// The email of the whole record, alone.
    fn alone(user: User) -> EmailAlone {
        let (_, HCons(id, HNil), fields) = user.into_parts();
        let HCons(email, HNil) = fields.into_entries();
        let (ciphertext, path, terms, HCons(tenant, HNil)) = email.into_parts().1.into_parts();
        Encrypted::from_parts(ciphertext, path, terms, HCons(id, HCons(tenant, HNil)))
    }

    #[tokio::test]
    async fn a_value_sealed_alone_opens_in_the_whole_record() {
        let (cipher, sent) = recording_cipher().await;
        let email: EmailAlone = users!()
            .only(email!())
            .encrypt(String::from("ada@example.com"), &cipher.default_keyset())
            .typed()
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the email alone");
        let (alone_generated, _) = take_descriptors(&sent);
        let whole: User = users!()
            .field("email", email!())
            .encrypt(
                Person {
                    email: "grace@example.com".to_owned(),
                },
                &cipher.default_keyset(),
            )
            .typed()
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the record");
        let (whole_generated, _) = take_descriptors(&sent);

        assert_eq!(
            alone_generated, whole_generated,
            "the email alone should have the key descriptor of the email of the record"
        );
        let id: &UniqueId<u64> = email.label();
        let tenant: &TenantId<u64> = email.label();
        assert_eq!(
            (id, tenant),
            (&UniqueId(7), &TenantId(7)),
            "the email alone should have the ID 7 and the tenant 7"
        );
        let opened: Person = users!()
            .field("email", email!())
            .decrypt_typed(in_the_record(email), &cipher)
            .expect(UniqueId(7u64))
            .await
            .expect("the record should open the email sealed alone");
        assert_eq!(
            opened.email, "ada@example.com",
            "the record should open the email sealed alone"
        );
        let opened: String = users!()
            .only(email!())
            .decrypt_typed(alone(whole), &cipher)
            .expect(UniqueId(7u64))
            .await
            .expect("the email of the record should open alone");
        assert_eq!(
            opened, "grace@example.com",
            "the email of the record should open alone"
        );
    }
}

/// The tree route of a field alone, in a record with a path, a partition,
/// and a bind that the caller gives. Neither is a label.
mod given_the_tree_route {
    use super::*;
    use stack_encrypt::context::given;
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{record, RecordDeclaration as _};

    /// The plaintext of the record `users`.
    #[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
    struct Person {
        email: String,
    }

    /// The record `users` of a tenant and an ID that the caller gives.
    macro_rules! users {
        () => {
            record()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u64>>())
        };
    }

    /// The field `email`.
    macro_rules! email {
        () => {
            ciphertext().of::<String>().path(segment!("email"))
        };
    }

    /// The record of Grace, the tenant 42, and the ID 7.
    async fn grace(keyset: &stack_encrypt::KeysetCipher<'_, RecordingSource>) -> StackCipherText {
        users!()
            .field("email", email!())
            .encrypt(
                Person {
                    email: "grace@example.com".to_owned(),
                },
                keyset,
            )
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the record")
    }

    #[tokio::test]
    async fn seals_and_opens_each_way() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let email: StackCipherText = users!()
            .only(email!())
            .encrypt(String::from("ada@example.com"), &keyset)
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the email alone");
        let (alone_generated, _) = take_descriptors(&sent);
        let whole = grace(&keyset).await;
        let (whole_generated, _) = take_descriptors(&sent);

        assert_eq!(
            alone_generated, whole_generated,
            "the email alone should have the key descriptor of the email of the record"
        );
        let opened: Person = users!()
            .field("email", email!())
            .decrypt(with_email(whole, email), &cipher)
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the record should open the email sealed alone");
        assert_eq!(
            opened.email, "ada@example.com",
            "the record should open the email sealed alone"
        );
        let opened: String = users!()
            .only(email!())
            .decrypt(email_of(grace(&keyset).await), &cipher)
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the email of the record should open alone");
        assert_eq!(
            opened, "grace@example.com",
            "the email of the record should open alone"
        );
    }

    #[tokio::test]
    async fn another_bind_does_not_open() {
        let (cipher, sent) = recording_cipher().await;
        let email: StackCipherText = users!()
            .only(email!())
            .encrypt(String::from("ada@example.com"), &cipher.default_keyset())
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the email alone");
        take_descriptors(&sent);

        let refused: Result<String, Error> = users!()
            .only(email!())
            .decrypt(email, &cipher)
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(8u64))
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "an email bound to the ID 7 should not open for the ID 8, got {refused:?}"
        );
    }
}

/// A JSON tree has no field reference: a `JsonDocument` is not a
/// component of a stored struct that the derive writes. A JSON tree with
/// no `of` has no typed output. So
/// `encrypt_with` and `decrypt_with` refuse it. Written by hand, it has a
/// field alone. The tree route seals and opens it. It has a query too.
mod given_a_json_tree {
    use super::*;
    use serde_json::{json, Value};
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{json_tree, record, RecordDeclaration as _};

    /// The field `profile` of the record `customers`, of the tenant 42.
    macro_rules! profile {
        () => {
            record()
                .path(segment!("customers"))
                .partition(TenantId(42u64))
                .only(json_tree().path(segment!("profile")))
        };
    }

    #[tokio::test]
    async fn seals_opens_and_queries_by_hand() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let document = json!({"name": "Ada", "age": 36});

        let stored: StackCipherText = profile!()
            .encrypt(document.clone(), &keyset)
            .await
            .expect("the call should seal the profile alone");
        let opened: Value = profile!()
            .decrypt(stored, &cipher)
            .await
            .expect("the profile should open alone");
        let query = profile!()
            .query::<op::Contains>()
            .encrypt(json!({"name": "Ada"}), &keyset)
            .await;

        assert_eq!(opened, document, "the profile should open to its document");
        assert!(
            query.is_ok(),
            "the profile alone should have a query of `op::Contains`, got {query:?}"
        );
    }
}

/// A text with no path: its sealed value, every label of its record, and
/// an equality term.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct LabelledToken {
    sealed: SealedValue,
    labels: Labels,
    hash: EqualityTerm,
}

/// One account bound to its own id, stored as a label beside each field.
/// The field stores no path.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(label, UniqueId<u64> = field(id)))]
struct TaggedAccount {
    #[stash(passthrough)]
    id: u64,
    email: LabelledToken,
}

/// The plaintext of one member of a tenant.
#[derive(Debug, Clone, PartialEq, Encrypt, Decrypt, Zeroize)]
struct Member {
    tenant: u64,
    email: String,
}

/// Ada, a member of the tenant 42.
fn member() -> Member {
    Member {
        tenant: 42,
        email: "ada@example.com".to_owned(),
    }
}

/// One member as a stored record of `members`, in the partition of its own
/// tenant.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Member, path = "members", partition(TenantId<u64> = field(tenant)))]
struct EncryptedMember {
    #[stash(passthrough)]
    tenant: u64,
    email: Token,
}

/// One member in the partition of its own tenant, stored as a label beside
/// each field.
#[derive(Debug, Clone, EncryptTarget)]
#[stash(record = Member, path = "members", partition(label, TenantId<u64> = field(tenant)))]
struct LabelledMember {
    #[stash(passthrough)]
    tenant: u64,
    email: LabelledToken,
}

/// A record by hand that reads its bind or its partition from a field. One
/// record value and one field value give the whole record and the field
/// alone. In the field alone, the caller gives the value that the whole
/// record reads from the field.
///
/// Each module has one form: a bind or a partition, with a label or not.
/// The forms share the setup and the assertions here. The tests of a
/// refusal stay in each module, because the forms fail in different ways.
mod given_a_record_by_hand_that_reads_a_field {
    use super::*;
    use stack_encrypt::context::from_field;
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{equality, passthrough, record, RecordDeclaration as _};

    /// The field `email`, with an equality index.
    macro_rules! email {
        () => {
            ciphertext()
                .of::<String>()
                .index(equality())
                .path(segment!("email"))
        };
    }

    /// The text of the email of the whole record.
    const IN_THE_RECORD: &str = "ada@example.com";

    /// The text of an email that is not the email of the whole record.
    const SEALED_ALONE: &str = "grace@example.com";

    /// A whole record and an email alone, each sealed on the typed route,
    /// with the key descriptors of each call.
    struct Scenario<RECORD, EMAIL> {
        cipher: Cipher,
        sent: Arc<Mutex<SentDescriptors>>,
        /// The whole record, with the email `IN_THE_RECORD`.
        record: RECORD,
        /// The email alone.
        email: EMAIL,
        /// The key descriptors of the call that sealed the whole record.
        whole_generated: Vec<String>,
        /// The key descriptors of the call that sealed the email alone.
        alone_generated: Vec<String>,
    }

    /// The assertions that every form makes.
    mod assertions {
        use super::*;

        /// The email alone has the key descriptor of the email of the
        /// whole record.
        pub(super) fn same_key_descriptor(alone: &[String], whole: &[String]) {
            assert_eq!(
                alone, whole,
                "the email alone should have the key descriptor of the email of the whole record"
            );
        }

        /// The email of the whole record opens alone to its text, and the
        /// email sealed alone opens in the whole record.
        pub(super) fn opens_each_way(opened_alone: &str, in_the_record: &str) {
            assert_eq!(
                opened_alone, IN_THE_RECORD,
                "the email should open to its text"
            );
            assert_eq!(
                in_the_record, SEALED_ALONE,
                "the record should open to the email sealed alone"
            );
        }

        /// The email alone has the term of the email of the whole record.
        pub(super) fn same_term(alone: &EqualityTerm, whole: &EqualityTerm) {
            assert_eq!(alone, whole, "the term should be the term of the field");
        }

        /// The query sends the term that the whole record stores.
        pub(super) fn sends_the_stored_term(query: &StackCipherText, stored: &EqualityTerm) {
            assert_eq!(
                query_term(query, "eq"),
                stored.as_bytes().to_vec(),
                "the query should send the term that the whole record stores"
            );
        }
    }

    mod given_a_bind_read_from_a_field {
        use super::*;

        /// The whole record of an account and its email alone, from one
        /// record value and one field value.
        macro_rules! declarations {
            () => {{
                let accounts = record()
                    .path(segment!("accounts"))
                    .bind(from_field::<UniqueId<u64>>("id"));
                let email = email!();
                (
                    accounts
                        .field("id", passthrough().of::<u64>())
                        .field("email", email),
                    accounts.only(email),
                )
            }};
        }

        /// The account 7 sealed whole, and `text` sealed alone with the
        /// bind `id`.
        async fn scenario(text: &str, id: u64) -> Scenario<EncryptedAccount, Token> {
            let (cipher, sent) = recording_cipher().await;
            let (whole, alone) = declarations!();
            let record = cipher
                .default_keyset()
                .encrypt_with(whole, account())
                .await
                .expect("the call should seal the account");
            let (whole_generated, _) = take_descriptors(&sent);
            let email = cipher
                .default_keyset()
                .encrypt_with(alone, String::from(text))
                .with_bind(UniqueId(id))
                .await
                .expect("the call should seal the email alone");
            let (alone_generated, _) = take_descriptors(&sent);
            Scenario {
                cipher,
                sent,
                record,
                email,
                whole_generated,
                alone_generated,
            }
        }

        #[tokio::test]
        async fn seals_alone_with_the_context_of_the_whole_record() {
            let scenario = scenario(IN_THE_RECORD, 7).await;

            assertions::same_key_descriptor(&scenario.alone_generated, &scenario.whole_generated);
            assertions::same_term(&scenario.email.hash, &scenario.record.email.hash);
        }

        #[tokio::test]
        async fn opens_each_way() {
            let Scenario {
                cipher,
                record,
                email,
                ..
            } = scenario(SEALED_ALONE, 7).await;
            let (whole, alone) = declarations!();

            let opened_alone: String = cipher
                .decrypt_with(alone, record.email.clone())
                .with_bind(UniqueId(7u64))
                .await
                .expect("the email of the account should open alone");
            let in_the_record: Account = cipher
                .decrypt_with(whole, EncryptedAccount { email, ..record })
                .await
                .expect("the email sealed alone should open in the account 7");

            assertions::opens_each_way(&opened_alone, &in_the_record.email);
        }

        /// The bind is not a label. So a call of another ID asks for the
        /// key, and the key does not open the value.
        #[tokio::test]
        async fn does_not_open_under_another_bind_after_the_key_request() {
            let Scenario {
                cipher,
                sent,
                record,
                email,
                ..
            } = scenario(IN_THE_RECORD, 8).await;
            let (whole, alone) = declarations!();

            let alone_refused: Result<String, Error> = cipher
                .decrypt_with(alone, record.email.clone())
                .with_bind(UniqueId(8u64))
                .await;
            assert!(
                matches!(alone_refused, Err(Error::Aead)),
                "an email of the account 7 should not open as the account 8, got {alone_refused:?}"
            );
            assert_eq!(key_requests(&sent), (0, 1), "after one key request");

            let whole_refused: Result<Account, Error> = cipher
                .decrypt_with(whole, EncryptedAccount { email, ..record })
                .await;
            assert!(
                matches!(whole_refused, Err(Error::Aead)),
                "an email bound to 8 should not open in the account 7, got {whole_refused:?}"
            );
            assert_eq!(key_requests(&sent), (0, 2), "after one more key request");
        }

        #[tokio::test]
        async fn seals_and_opens_each_way_on_the_tree_route() {
            let (cipher, sent) = recording_cipher().await;
            let keyset = cipher.default_keyset();
            let (whole, alone) = declarations!();
            let email: StackCipherText = alone
                .encrypt(String::from(SEALED_ALONE), &keyset)
                .with_bind(UniqueId(7u64))
                .await
                .expect("the call should seal the email alone");
            let (alone_generated, _) = take_descriptors(&sent);
            let stored: StackCipherText = whole
                .encrypt(account(), &keyset)
                .await
                .expect("the call should seal the account");
            let (whole_generated, _) = take_descriptors(&sent);

            let opened_alone: String = alone
                .decrypt(
                    email_of(
                        whole
                            .encrypt(account(), &keyset)
                            .await
                            .expect("the call should seal the account"),
                    ),
                    &cipher,
                )
                .with_bind(UniqueId(7u64))
                .await
                .expect("the email of the account should open alone");
            let in_the_record: Account = whole
                .decrypt(with_email(stored, email), &cipher)
                .await
                .expect("the email sealed alone should open in the account 7");

            assertions::same_key_descriptor(&alone_generated, &whole_generated);
            assertions::opens_each_way(&opened_alone, &in_the_record.email);
        }

        #[tokio::test]
        async fn queries_the_term_that_the_whole_record_stores() {
            let Scenario { cipher, record, .. } = scenario(IN_THE_RECORD, 7).await;
            let (_, alone) = declarations!();

            let query = alone
                .query::<op::Eq>()
                .encrypt(IN_THE_RECORD, &cipher.default_keyset())
                .await
                .expect("the query should be derived with no bind");

            assertions::sends_the_stored_term(&query, &record.email.hash);
        }
    }

    mod given_a_labelled_bind_read_from_a_field {
        use super::*;

        /// The whole record of an account and its email alone, from one
        /// record value and one field value.
        macro_rules! declarations {
            () => {{
                let accounts = record()
                    .path(segment!("accounts"))
                    .bind(label(from_field::<UniqueId<u64>>("id")));
                let email = email!();
                (
                    accounts
                        .field("id", passthrough().of::<u64>())
                        .field("email", email),
                    accounts.only(email),
                )
            }};
        }

        /// The account 7 sealed whole, and `text` sealed alone with the
        /// bind `id`.
        async fn scenario(text: &str, id: u64) -> Scenario<TaggedAccount, LabelledToken> {
            let (cipher, sent) = recording_cipher().await;
            let (whole, alone) = declarations!();
            let record = cipher
                .default_keyset()
                .encrypt_with(whole, account())
                .await
                .expect("the call should seal the account");
            let (whole_generated, _) = take_descriptors(&sent);
            let email = cipher
                .default_keyset()
                .encrypt_with(alone, String::from(text))
                .with_bind(UniqueId(id))
                .await
                .expect("the call should seal the email alone");
            let (alone_generated, _) = take_descriptors(&sent);
            Scenario {
                cipher,
                sent,
                record,
                email,
                whole_generated,
                alone_generated,
            }
        }

        #[tokio::test]
        async fn seals_alone_with_the_context_of_the_whole_record() {
            let scenario = scenario(IN_THE_RECORD, 7).await;

            assertions::same_key_descriptor(&scenario.alone_generated, &scenario.whole_generated);
            assert_eq!(
                scenario.email.labels, scenario.record.email.labels,
                "the email alone should store the id 7 as a label"
            );
            assertions::same_term(&scenario.email.hash, &scenario.record.email.hash);
        }

        #[tokio::test]
        async fn opens_each_way() {
            let Scenario {
                cipher,
                record,
                email,
                ..
            } = scenario(SEALED_ALONE, 7).await;
            let (whole, alone) = declarations!();

            let opened_alone: String = cipher
                .decrypt_with(alone, record.email.clone())
                .expect(UniqueId(7u64))
                .await
                .expect("the email of the account should open alone");
            let in_the_record: Account = cipher
                .decrypt_with(whole, TaggedAccount { email, ..record })
                .await
                .expect("the email sealed alone should open in the account 7");

            assertions::opens_each_way(&opened_alone, &in_the_record.email);
        }

        /// The bind is a label. So a call that expects another ID is
        /// refused before any key request. So is the whole record, when
        /// the label of the field differs from its `id`.
        #[tokio::test]
        async fn refuses_another_bind_before_any_key_request() {
            let Scenario {
                cipher,
                sent,
                record,
                email,
                ..
            } = scenario(IN_THE_RECORD, 8).await;
            let (whole, alone) = declarations!();

            let alone_refused: Result<String, Error> = cipher
                .decrypt_with(alone, record.email.clone())
                .expect(UniqueId(8u64))
                .await;
            let whole_refused: Result<Account, Error> = cipher
                .decrypt_with(whole, TaggedAccount { email, ..record })
                .await;

            assert!(
                matches!(alone_refused, Err(Error::ContextMismatch { .. })),
                "an email of the account 7 should be refused for the account 8, got {alone_refused:?}"
            );
            assert!(
                matches!(whole_refused, Err(Error::ContextMismatch { .. })),
                "an email bound to 8 should be refused in the account 7, got {whole_refused:?}"
            );
            assert_eq!(key_requests(&sent), (0, 0), "with no key request");
        }

        /// The field alone has no field `id` to compare the label with. So
        /// the tree route refuses a call that expects no ID, before any key
        /// request, as the whole record refuses a label that is not its
        /// `id`.
        #[tokio::test]
        async fn refuses_a_call_that_expects_no_id_before_any_key_request() {
            let (cipher, sent) = recording_cipher().await;
            let (whole, alone) = declarations!();
            let stored: StackCipherText = whole
                .encrypt(account(), &cipher.default_keyset())
                .await
                .expect("the call should seal the account");
            take_descriptors(&sent);

            let refused: Result<String, Error> = alone.decrypt(email_of(stored), &cipher).await;

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "an email alone should be refused when the call expects no ID, got {refused:?}"
            );
            assert_eq!(key_requests(&sent), (0, 0), "with no key request");
        }

        #[tokio::test]
        async fn seals_and_opens_each_way_on_the_tree_route() {
            let (cipher, sent) = recording_cipher().await;
            let keyset = cipher.default_keyset();
            let (whole, alone) = declarations!();
            let email: StackCipherText = alone
                .encrypt(String::from(SEALED_ALONE), &keyset)
                .with_bind(UniqueId(7u64))
                .await
                .expect("the call should seal the email alone");
            let (alone_generated, _) = take_descriptors(&sent);
            let stored: StackCipherText = whole
                .encrypt(account(), &keyset)
                .await
                .expect("the call should seal the account");
            let (whole_generated, _) = take_descriptors(&sent);

            let opened_alone: String = alone
                .decrypt(
                    email_of(
                        whole
                            .encrypt(account(), &keyset)
                            .await
                            .expect("the call should seal the account"),
                    ),
                    &cipher,
                )
                .expect(UniqueId(7u64))
                .await
                .expect("the email of the account should open alone");
            let in_the_record: Account = whole
                .decrypt(with_email(stored, email), &cipher)
                .await
                .expect("the email sealed alone should open in the account 7");

            assertions::same_key_descriptor(&alone_generated, &whole_generated);
            assertions::opens_each_way(&opened_alone, &in_the_record.email);
        }

        #[tokio::test]
        async fn queries_the_term_that_the_whole_record_stores() {
            let Scenario { cipher, record, .. } = scenario(IN_THE_RECORD, 7).await;
            let (_, alone) = declarations!();

            let query = alone
                .query::<op::Eq>()
                .encrypt(IN_THE_RECORD, &cipher.default_keyset())
                .await
                .expect("the query should be derived with no bind");

            assertions::sends_the_stored_term(&query, &record.email.hash);
        }
    }

    mod given_a_partition_read_from_a_field {
        use super::*;

        /// The whole record of a member and its email alone, from one
        /// record value and one field value.
        macro_rules! declarations {
            () => {{
                let members = record()
                    .path(segment!("members"))
                    .partition(from_field::<TenantId<u64>>("tenant"));
                let email = email!();
                (
                    members
                        .field("tenant", passthrough().of::<u64>())
                        .field("email", email),
                    members.only(email),
                )
            }};
        }

        /// A member of the tenant 42 sealed whole, and `text` sealed alone
        /// for the tenant `tenant`.
        async fn scenario(text: &str, tenant: u64) -> Scenario<EncryptedMember, Token> {
            let (cipher, sent) = recording_cipher().await;
            let (whole, alone) = declarations!();
            let record = cipher
                .default_keyset()
                .encrypt_with(whole, member())
                .await
                .expect("the call should seal the member");
            let (whole_generated, _) = take_descriptors(&sent);
            let email = cipher
                .default_keyset()
                .encrypt_with(alone, String::from(text))
                .with_partition(TenantId(tenant))
                .await
                .expect("the call should seal the email alone");
            let (alone_generated, _) = take_descriptors(&sent);
            Scenario {
                cipher,
                sent,
                record,
                email,
                whole_generated,
                alone_generated,
            }
        }

        #[tokio::test]
        async fn seals_alone_with_the_context_of_the_whole_record() {
            let scenario = scenario(IN_THE_RECORD, 42).await;

            assertions::same_key_descriptor(&scenario.alone_generated, &scenario.whole_generated);
            assertions::same_term(&scenario.email.hash, &scenario.record.email.hash);
        }

        #[tokio::test]
        async fn opens_each_way() {
            let Scenario {
                cipher,
                record,
                email,
                ..
            } = scenario(SEALED_ALONE, 42).await;
            let (whole, alone) = declarations!();

            let opened_alone: String = cipher
                .decrypt_with(alone, record.email.clone())
                .with_partition(TenantId(42u64))
                .await
                .expect("the email of the member should open alone");
            let in_the_record: Member = cipher
                .decrypt_with(whole, EncryptedMember { email, ..record })
                .expect(TenantId(42u64))
                .await
                .expect("the email sealed alone should open in a member of 42");

            assertions::opens_each_way(&opened_alone, &in_the_record.email);
        }

        /// The partition is not a label. So a call of another tenant asks
        /// for the key, and the key does not open the value.
        #[tokio::test]
        async fn does_not_open_for_another_tenant_after_the_key_request() {
            let Scenario {
                cipher,
                sent,
                record,
                email,
                ..
            } = scenario(IN_THE_RECORD, 43).await;
            let (whole, alone) = declarations!();

            let alone_refused: Result<String, Error> = cipher
                .decrypt_with(alone, record.email.clone())
                .with_partition(TenantId(43u64))
                .await;
            assert!(
                matches!(alone_refused, Err(Error::Aead)),
                "an email of the tenant 42 should not open for the tenant 43, got {alone_refused:?}"
            );
            assert_eq!(key_requests(&sent), (0, 1), "after one key request");

            let whole_refused: Result<Member, Error> = cipher
                .decrypt_with(whole, EncryptedMember { email, ..record })
                .expect(TenantId(42u64))
                .await;
            assert!(
                matches!(whole_refused, Err(Error::Aead)),
                "an email of the tenant 43 should not open in a member of 42, got {whole_refused:?}"
            );
            assert_eq!(key_requests(&sent), (0, 2), "after one more key request");
        }

        #[tokio::test]
        async fn seals_and_opens_each_way_on_the_tree_route() {
            let (cipher, sent) = recording_cipher().await;
            let keyset = cipher.default_keyset();
            let (whole, alone) = declarations!();
            let email: StackCipherText = alone
                .encrypt(String::from(SEALED_ALONE), &keyset)
                .with_partition(TenantId(42u64))
                .await
                .expect("the call should seal the email alone");
            let (alone_generated, _) = take_descriptors(&sent);
            let stored: StackCipherText = whole
                .encrypt(member(), &keyset)
                .await
                .expect("the call should seal the member");
            let (whole_generated, _) = take_descriptors(&sent);

            let opened_alone: String = alone
                .decrypt(
                    email_of(
                        whole
                            .encrypt(member(), &keyset)
                            .await
                            .expect("the call should seal the member"),
                    ),
                    &cipher,
                )
                .with_partition(TenantId(42u64))
                .await
                .expect("the email of the member should open alone");
            let in_the_record: Member = whole
                .decrypt(with_email(stored, email), &cipher)
                .expect(TenantId(42u64))
                .await
                .expect("the email sealed alone should open in a member of 42");

            assertions::same_key_descriptor(&alone_generated, &whole_generated);
            assertions::opens_each_way(&opened_alone, &in_the_record.email);
        }

        #[tokio::test]
        async fn queries_the_term_that_the_whole_record_stores() {
            let Scenario { cipher, record, .. } = scenario(IN_THE_RECORD, 42).await;
            let (_, alone) = declarations!();

            let query = alone
                .query::<op::Eq>()
                .encrypt(IN_THE_RECORD, &cipher.default_keyset())
                .with_partition(TenantId(42u64))
                .await
                .expect("the query should be derived");

            assertions::sends_the_stored_term(&query, &record.email.hash);
        }
    }

    mod given_a_labelled_partition_read_from_a_field {
        use super::*;

        /// The whole record of a member and its email alone, from one
        /// record value and one field value.
        macro_rules! declarations {
            () => {{
                let members = record()
                    .path(segment!("members"))
                    .partition(label(from_field::<TenantId<u64>>("tenant")));
                let email = email!();
                (
                    members
                        .field("tenant", passthrough().of::<u64>())
                        .field("email", email),
                    members.only(email),
                )
            }};
        }

        /// A member of the tenant 42 sealed whole, and `text` sealed alone
        /// for the tenant `tenant`.
        async fn scenario(text: &str, tenant: u64) -> Scenario<LabelledMember, LabelledToken> {
            let (cipher, sent) = recording_cipher().await;
            let (whole, alone) = declarations!();
            let record = cipher
                .default_keyset()
                .encrypt_with(whole, member())
                .await
                .expect("the call should seal the member");
            let (whole_generated, _) = take_descriptors(&sent);
            let email = cipher
                .default_keyset()
                .encrypt_with(alone, String::from(text))
                .with_partition(TenantId(tenant))
                .await
                .expect("the call should seal the email alone");
            let (alone_generated, _) = take_descriptors(&sent);
            Scenario {
                cipher,
                sent,
                record,
                email,
                whole_generated,
                alone_generated,
            }
        }

        #[tokio::test]
        async fn seals_alone_with_the_context_of_the_whole_record() {
            let scenario = scenario(IN_THE_RECORD, 42).await;

            assertions::same_key_descriptor(&scenario.alone_generated, &scenario.whole_generated);
            assert_eq!(
                scenario.email.labels, scenario.record.email.labels,
                "the email alone should store the tenant 42 as a label"
            );
            assertions::same_term(&scenario.email.hash, &scenario.record.email.hash);
        }

        #[tokio::test]
        async fn opens_each_way() {
            let Scenario {
                cipher,
                record,
                email,
                ..
            } = scenario(SEALED_ALONE, 42).await;
            let (whole, alone) = declarations!();

            let opened_alone: String = cipher
                .decrypt_with(alone, record.email.clone())
                .expect(TenantId(42u64))
                .await
                .expect("the email of the member should open alone");
            let in_the_record: Member = cipher
                .decrypt_with(whole, LabelledMember { email, ..record })
                .expect(TenantId(42u64))
                .await
                .expect("the email sealed alone should open in a member of 42");

            assertions::opens_each_way(&opened_alone, &in_the_record.email);
        }

        /// The partition is a label. So a call that expects another tenant
        /// is refused before any key request. So is the whole record, when
        /// the label of the field differs from its `tenant`.
        #[tokio::test]
        async fn refuses_another_tenant_before_any_key_request() {
            let Scenario {
                cipher,
                sent,
                record,
                email,
                ..
            } = scenario(IN_THE_RECORD, 43).await;
            let (whole, alone) = declarations!();

            let alone_refused: Result<String, Error> = cipher
                .decrypt_with(alone, record.email.clone())
                .expect(TenantId(43u64))
                .await;
            let whole_refused: Result<Member, Error> = cipher
                .decrypt_with(whole, LabelledMember { email, ..record })
                .expect(TenantId(42u64))
                .await;

            assert!(
                matches!(alone_refused, Err(Error::ContextMismatch { .. })),
                "an email of the tenant 42 should be refused for the tenant 43, got {alone_refused:?}"
            );
            assert!(
                matches!(whole_refused, Err(Error::ContextMismatch { .. })),
                "an email of the tenant 43 should be refused in a member of 42, got {whole_refused:?}"
            );
            assert_eq!(key_requests(&sent), (0, 0), "with no key request");
        }

        /// The field alone has no field `tenant` to read the tenant from.
        /// So the tree route refuses a call that expects no tenant, before
        /// any key request, as the whole record refuses it.
        #[tokio::test]
        async fn refuses_a_call_that_expects_no_tenant_before_any_key_request() {
            let (cipher, sent) = recording_cipher().await;
            let (whole, alone) = declarations!();
            let stored: StackCipherText = whole
                .encrypt(member(), &cipher.default_keyset())
                .await
                .expect("the call should seal the member");
            take_descriptors(&sent);

            let refused: Result<String, Error> = alone.decrypt(email_of(stored), &cipher).await;

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "an email alone should be refused when the call expects no tenant, got {refused:?}"
            );
            assert_eq!(key_requests(&sent), (0, 0), "with no key request");
        }

        #[tokio::test]
        async fn seals_and_opens_each_way_on_the_tree_route() {
            let (cipher, sent) = recording_cipher().await;
            let keyset = cipher.default_keyset();
            let (whole, alone) = declarations!();
            let email: StackCipherText = alone
                .encrypt(String::from(SEALED_ALONE), &keyset)
                .with_partition(TenantId(42u64))
                .await
                .expect("the call should seal the email alone");
            let (alone_generated, _) = take_descriptors(&sent);
            let stored: StackCipherText = whole
                .encrypt(member(), &keyset)
                .await
                .expect("the call should seal the member");
            let (whole_generated, _) = take_descriptors(&sent);

            let opened_alone: String = alone
                .decrypt(
                    email_of(
                        whole
                            .encrypt(member(), &keyset)
                            .await
                            .expect("the call should seal the member"),
                    ),
                    &cipher,
                )
                .expect(TenantId(42u64))
                .await
                .expect("the email of the member should open alone");
            let in_the_record: Member = whole
                .decrypt(with_email(stored, email), &cipher)
                .expect(TenantId(42u64))
                .await
                .expect("the email sealed alone should open in a member of 42");

            assertions::same_key_descriptor(&alone_generated, &whole_generated);
            assertions::opens_each_way(&opened_alone, &in_the_record.email);
        }

        #[tokio::test]
        async fn queries_the_term_that_the_whole_record_stores() {
            let Scenario { cipher, record, .. } = scenario(IN_THE_RECORD, 42).await;
            let (_, alone) = declarations!();

            let query = alone
                .query::<op::Eq>()
                .encrypt(IN_THE_RECORD, &cipher.default_keyset())
                .with_partition(TenantId(42u64))
                .await
                .expect("the query should be derived");

            assertions::sends_the_stored_term(&query, &record.email.hash);
        }
    }
}
