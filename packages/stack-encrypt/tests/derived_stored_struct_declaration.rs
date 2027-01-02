//! The declaration that the derive writes for a stored struct, and the two
//! calls that use it.
//!
//! A stored struct with `#[stash(path = ..)]` gets one `Declared<T>` impl
//! for each plaintext. `<Note as Declared<String>>::declaration()` is the
//! declaration that the attributes and the types of the fields state.
//! Most of these tests run it on the typed route: `encrypt(..).typed()`,
//! then `transcode()`, then `into_output()` and `decrypt_typed(..)`.
//!
//! Each derived declaration has the key context of the same declaration
//! written by hand. So a value sealed by one opens through the other, and
//! the two send the same key descriptors and derive the same terms.
//!
//! `keyset.encrypt_stored(plaintext)` encrypts on the typed route under the
//! derived declaration, and builds the struct. `cipher.decrypt_stored(stored)`
//! reads the typed output back, and opens it. The tests of the two calls
//! cover each kind of partition and bind that a caller gives, and a batch.
//!
//! A field of the type `MatchTerms<C>` adds `matching().under::<C>()` to the
//! declaration.
//!
//! The refusals are in `tests/ui/derive_declared_*.rs` and
//! `tests/ui/stored_call_*.rs`.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, matching, ore_block, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::index::{
    EqualityTerm, MatchConfig, MatchOptions, MatchTerms, OreBlockTerm, Tokenizer,
};
use stack_encrypt::output::stored::{
    Declared, EncryptedFrom, LabelValueError, StoredLabels, TranscodeError, VisitorError,
};
use stack_encrypt::output::{
    DeserializeLabel, Encrypted, HList, IntoOutput as _, Label, Path, Reader as _, UnsupportedShape,
};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{segment, Error, SealedValue, SealedValueError, StackCipher};

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

/// Why a stored struct of these tests is not built, or not read back.
///
/// The error is public, because a public stored struct names it in an
/// impl of a public trait.
#[derive(Debug, PartialEq)]
pub enum StoredError {
    Missing(&'static str),
    NotStored(&'static str),
    Refused(String),
}

impl std::fmt::Display for StoredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(component) => write!(f, "the output has no `{component}`"),
            Self::NotStored(component) => write!(f, "the struct stores no `{component}`"),
            Self::Refused(reason) => write!(f, "refused: {reason}"),
        }
    }
}

impl std::error::Error for StoredError {}

impl VisitorError for StoredError {
    fn path_missing() -> Self {
        Self::Missing("path")
    }
    fn path_not_stored() -> Self {
        Self::NotStored("path")
    }
    fn ciphertext_missing() -> Self {
        Self::Missing("ciphertext")
    }
    fn term_missing(field: &'static str) -> Self {
        Self::Missing(field)
    }
    fn term_not_stored(term: &'static str) -> Self {
        Self::NotStored(term)
    }
    fn label_missing(key: &'static str) -> Self {
        Self::Missing(key)
    }
    fn label_not_stored(key: &'static str) -> Self {
        Self::NotStored(key)
    }
}

impl From<UnsupportedShape> for StoredError {
    fn from(error: UnsupportedShape) -> Self {
        Self::Refused(error.to_string())
    }
}

impl From<core::convert::Infallible> for StoredError {
    fn from(never: core::convert::Infallible) -> Self {
        match never {}
    }
}

impl From<LabelValueError> for StoredError {
    fn from(error: LabelValueError) -> Self {
        Self::Refused(error.to_string())
    }
}

impl From<SealedValueError> for StoredError {
    fn from(error: SealedValueError) -> Self {
        Self::Refused(error.to_string())
    }
}

/// Each label as the JSON of its value, under its key.
#[derive(Debug, Default, PartialEq)]
struct Labels(std::collections::BTreeMap<&'static str, serde_json::Value>);

impl StoredLabels for Labels {
    type Error = StoredError;

    fn with_label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, StoredError> {
        let value = serde_json::to_value(label.value())
            .map_err(|_| StoredError::Refused(LABEL::KEY.to_owned()))?;
        match self.0.insert(LABEL::KEY, value) {
            Some(_) => Err(StoredError::NotStored(LABEL::KEY)),
            None => Ok(self),
        }
    }

    fn label<LABEL: DeserializeLabel>(&self) -> Result<LABEL, StoredError> {
        let value = self
            .0
            .get(LABEL::KEY)
            .ok_or(StoredError::Missing(LABEL::KEY))?;
        LABEL::deserialize_label(value).map_err(|_| StoredError::Refused(LABEL::KEY.to_owned()))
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

/// A note. The caller gives the tenant at each call, and the note stores
/// it as a label. The caller gives the ID of the row at each call too, and
/// the note does not store it. No field stores the path, so the path is
/// not a label. The version stores no encrypted component, so it adds
/// nothing to the declaration.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "notes")]
#[stash(partition(label, TenantId<u64>), bind(UniqueId<u64>))]
struct Note {
    #[stash(default = Self::VERSION)]
    version: u8,
    body: SealedValue,
    tenant: TenantId<u64>,
    hash: EqualityTerm,
}

impl Note {
    /// The version of each stored note.
    const VERSION: u8 = 1;
}

/// The declaration of a note, written by hand.
macro_rules! note {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("notes"))
            .partition(label(given::<TenantId<u64>>()))
            .bind(given::<UniqueId<u64>>())
    };
}

mod given_a_given_partition_and_bind {
    use super::*;

    #[test]
    fn has_the_type_of_the_declaration_written_by_hand() {
        let _declaration: <Note as Declared<String>>::Declaration = note!();
    }

    /// The note "call Ada" of the tenant 42 and the row 7, through the
    /// derived declaration.
    async fn sealed(cipher: &Cipher) -> Note {
        <Note as Declared<String>>::declaration()
            .encrypt("call Ada", &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the derived declaration should seal the note")
            .transcode()
            .expect("the output should build the note")
    }

    #[tokio::test]
    async fn opens_the_note_that_it_sealed() {
        let (cipher, _) = recording_cipher().await;
        let note = sealed(&cipher).await;
        assert_eq!(
            note.tenant,
            TenantId(42),
            "the note should store the tenant"
        );
        assert_eq!(
            note.version,
            Note::VERSION,
            "the note should have its version"
        );

        let text: String = <Note as Declared<String>>::declaration()
            .decrypt_typed(
                note.into_output()
                    .expect("the note should give back its output"),
                &cipher,
            )
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the note should open");

        assert_eq!(text, "call Ada", "the note should open to its text");
    }

    #[tokio::test]
    async fn does_not_open_under_another_bind() {
        let (cipher, _) = recording_cipher().await;
        let note = sealed(&cipher).await;

        let refused: Result<String, Error> = <Note as Declared<String>>::declaration()
            .decrypt_typed(
                note.into_output()
                    .expect("the note should give back its output"),
                &cipher,
            )
            .expect(TenantId(42u64))
            .with_bind(UniqueId(8u64))
            .await;

        assert!(
            refused.is_err(),
            "a note of the row 7 should not open as the row 8"
        );
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_declaration_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let derived = sealed(&cipher).await;
        let (derived_generated, _) = take_descriptors(&sent);
        let by_hand: Note = note!()
            .encrypt("call Ada", &keyset)
            .typed()
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the declaration written by hand should seal the note")
            .transcode()
            .expect("the output should build the note");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert!(
            !derived_generated.is_empty(),
            "the derived declaration should send a key descriptor"
        );
        assert_eq!(
            derived_generated, by_hand_generated,
            "the two declarations should send the same key descriptors"
        );
        assert_eq!(
            derived.hash, by_hand.hash,
            "the two declarations should derive the same equality term"
        );

        // Each one opens what the other sealed.
        let opened_by_hand: String = note!()
            .decrypt_typed(
                derived
                    .into_output()
                    .expect("the note should give back its output"),
                &cipher,
            )
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the declaration written by hand should open the derived note");
        let opened_derived: String = <Note as Declared<String>>::declaration()
            .decrypt_typed(
                by_hand
                    .into_output()
                    .expect("the note should give back its output"),
                &cipher,
            )
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the derived declaration should open the note written by hand");

        assert_eq!(
            (opened_by_hand.as_str(), opened_derived.as_str()),
            ("call Ada", "call Ada"),
            "each declaration should open what the other sealed"
        );
    }

    /// The note "call Ada" of the tenant 42 and the row 7, through
    /// `encrypt_stored`.
    async fn sealed_by_the_call(cipher: &Cipher) -> Note {
        cipher
            .default_keyset()
            .encrypt_stored(String::from("call Ada"))
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the note")
    }

    #[tokio::test]
    async fn the_stored_calls_seal_and_open_the_note() {
        let (cipher, _) = recording_cipher().await;
        let note = sealed_by_the_call(&cipher).await;
        assert_eq!(
            note.tenant,
            TenantId(42),
            "the note should store the tenant"
        );

        let text: String = cipher
            .decrypt_stored(note)
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the note should open");

        assert_eq!(text, "call Ada", "the note should open to its text");
    }

    #[tokio::test]
    async fn gives_the_bind_before_the_partition_too() {
        let (cipher, _) = recording_cipher().await;
        let note: Note = cipher
            .default_keyset()
            .encrypt_stored(String::from("call Ada"))
            .with_bind(UniqueId(7u64))
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the note");

        let text: String = cipher
            .default_keyset()
            .decrypt_stored(note)
            .with_bind(UniqueId(7u64))
            .expect(TenantId(42u64))
            .await
            .expect("the note should open under its keyset");

        assert_eq!(text, "call Ada", "the note should open to its text");
    }

    #[tokio::test]
    async fn the_stored_call_does_not_open_under_another_bind() {
        let (cipher, _) = recording_cipher().await;
        let note = sealed_by_the_call(&cipher).await;

        let refused: Result<String, Error> = cipher
            .decrypt_stored(note)
            .expect(TenantId(42u64))
            .with_bind(UniqueId(8u64))
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "a note of the row 7 should not open as the row 8, got {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let note = sealed_by_the_call(&cipher).await;
        take_descriptors(&sent);

        let refused: Result<String, Error> = cipher
            .decrypt_stored(note)
            .expect(TenantId(43u64))
            .with_bind(UniqueId(7u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a note of the tenant 42 should be refused for the tenant 43, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a label that differs should be refused before any key request"
        );
    }

    #[tokio::test]
    async fn the_stored_calls_have_the_key_context_of_the_declaration_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let derived = sealed_by_the_call(&cipher).await;
        let (derived_generated, _) = take_descriptors(&sent);
        let by_hand: Note = note!()
            .encrypt("call Ada", &keyset)
            .typed()
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the declaration written by hand should seal the note")
            .transcode()
            .expect("the output should build the note");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the call and the declaration written by hand should send the same key descriptors"
        );
        assert_eq!(
            derived.hash, by_hand.hash,
            "the call and the declaration written by hand should derive the same equality term"
        );

        // Each route opens what the other sealed.
        let opened_by_hand: String = note!()
            .decrypt_typed(
                derived
                    .into_output()
                    .expect("the note should give back its output"),
                &cipher,
            )
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the declaration written by hand should open the note of the call");
        let (_, by_hand_retrieved) = take_descriptors(&sent);
        let opened_by_the_call: String = cipher
            .decrypt_stored(by_hand)
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should open the note written by hand");
        let (_, call_retrieved) = take_descriptors(&sent);

        assert_eq!(
            (opened_by_hand.as_str(), opened_by_the_call.as_str()),
            ("call Ada", "call Ada"),
            "each route should open what the other sealed"
        );
        assert_eq!(
            by_hand_retrieved, call_retrieved,
            "the two routes should retrieve the key under the same descriptor"
        );
    }

    #[tokio::test]
    async fn the_stored_call_seals_as_the_named_declaration() {
        let (cipher, sent) = recording_cipher().await;

        let by_name: Note = <Note as Declared<String>>::declaration()
            .encrypt("call Ada", &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the derived declaration should seal the note")
            .transcode()
            .expect("the output should build the note");
        let (by_name_generated, _) = take_descriptors(&sent);
        let by_call = sealed_by_the_call(&cipher).await;
        let (by_call_generated, _) = take_descriptors(&sent);

        assert_eq!(
            by_name_generated, by_call_generated,
            "the named declaration and the call should send the same key descriptors"
        );
        assert_eq!(
            by_name.hash, by_call.hash,
            "the named declaration and the call should derive the same equality term"
        );
        let opened: String = cipher
            .decrypt_stored(by_name)
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should open the note of the named declaration");
        assert_eq!(opened, "call Ada", "the note should open to its text");
    }
}

/// A setting of the tenant 7, fixed in the struct and stored as a label.
/// A field stores the path, so the segment of the path is a label. The
/// field of every label stores the tenant.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, plaintext = Option<String>, error = StoredError)]
#[stash(path = "settings", partition(label, TenantId<u64> = 7))]
struct Setting {
    path: Path,
    sealed: SealedValue,
    labels: Labels,
    hm: EqualityTerm,
}

/// The output of the declaration of a setting.
type SettingOutput = Encrypted<String, HList![EqualityTerm], HList![TenantId<u64>]>;

/// The declaration of a setting, written by hand.
macro_rules! setting {
    ($plaintext:ty) => {
        ciphertext()
            .of::<$plaintext>()
            .index(equality())
            .path(label(segment!("settings")))
            .partition(label(TenantId(7u64)))
    };
}

mod given_a_fixed_partition_and_a_labelled_path {
    use super::*;

    #[test]
    fn has_the_type_of_the_declaration_written_by_hand() {
        let _string: <Setting as Declared<String>>::Declaration = setting!(String);
        let _null: <Setting as Declared<Option<String>>>::Declaration = setting!(Option<String>);
    }

    #[tokio::test]
    async fn stores_the_path_and_the_tenant_and_opens() {
        let (cipher, _) = recording_cipher().await;

        let setting: Setting = <Setting as Declared<String>>::declaration()
            .encrypt("dark", &cipher.default_keyset())
            .typed()
            .await
            .expect("the derived declaration should seal the setting")
            .transcode()
            .expect("the output should build the setting");

        assert_eq!(
            setting.path,
            Path::from_texts(["settings"]).expect("the text should be a segment"),
            "the setting should store its labelled path"
        );
        assert_eq!(
            setting.labels.0.get("tenant_id"),
            Some(&serde_json::json!(7)),
            "the setting should store the fixed tenant"
        );
        let text: String = <Setting as Declared<String>>::declaration()
            .decrypt_typed(
                setting
                    .into_output()
                    .expect("the setting should give back its output"),
                &cipher,
            )
            .await
            .expect("the setting should open");
        assert_eq!(text, "dark", "the setting should open to its text");
    }

    #[tokio::test]
    async fn has_one_declaration_for_each_plaintext() {
        let (cipher, _) = recording_cipher().await;
        for plaintext in [Some("dark".to_owned()), None] {
            let setting: Setting = <Setting as Declared<Option<String>>>::declaration()
                .encrypt(plaintext.clone(), &cipher.default_keyset())
                .typed()
                .await
                .expect("the derived declaration should seal the setting")
                .transcode()
                .expect("the output should build the setting");

            let opened: Option<String> = setting!(Option<String>)
                .decrypt_typed(
                    setting
                        .into_output()
                        .expect("the setting should give back its output"),
                    &cipher,
                )
                .await
                .expect("the declaration written by hand should open the setting");

            assert_eq!(
                opened, plaintext,
                "the setting should open to its text or its null"
            );
        }
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_declaration_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let derived: SettingOutput = <Setting as Declared<String>>::declaration()
            .encrypt("dark", &keyset)
            .typed()
            .await
            .expect("the derived declaration should seal the setting");
        let (derived_generated, _) = take_descriptors(&sent);
        let by_hand: SettingOutput = setting!(String)
            .encrypt("dark", &keyset)
            .typed()
            .await
            .expect("the declaration written by hand should seal the setting");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert!(
            !derived_generated.is_empty(),
            "the derived declaration should send a key descriptor"
        );
        assert_eq!(
            derived_generated, by_hand_generated,
            "the two declarations should send the same key descriptors"
        );
        assert_eq!(
            derived.term::<EqualityTerm, _>(),
            by_hand.term::<EqualityTerm, _>(),
            "the two declarations should derive the same equality term"
        );
        // Each one opens what the other sealed.
        let opened_by_hand: String = setting!(String)
            .decrypt_typed(derived, &cipher)
            .await
            .expect("the declaration written by hand should open the derived setting");
        let opened_derived: String = <Setting as Declared<String>>::declaration()
            .decrypt_typed(by_hand, &cipher)
            .await
            .expect("the derived declaration should open the setting written by hand");

        assert_eq!(
            (opened_by_hand.as_str(), opened_derived.as_str()),
            ("dark", "dark"),
            "each declaration should open what the other sealed"
        );
    }

    #[tokio::test]
    async fn the_stored_calls_store_the_path_and_the_tenant_and_open() {
        let (cipher, _) = recording_cipher().await;

        let setting: Setting = cipher
            .default_keyset()
            .encrypt_stored(String::from("dark"))
            .await
            .expect("the call should seal the setting");

        assert_eq!(
            setting.path,
            Path::from_texts(["settings"]).expect("the text should be a segment"),
            "the setting should store its labelled path"
        );
        assert_eq!(
            setting.labels.0.get("tenant_id"),
            Some(&serde_json::json!(7)),
            "the setting should store the fixed tenant"
        );
        let text: String = cipher
            .decrypt_stored(setting)
            .await
            .expect("the setting should open");
        assert_eq!(text, "dark", "the setting should open to its text");
    }

    #[tokio::test]
    async fn the_stored_call_seals_each_plaintext() {
        let (cipher, _) = recording_cipher().await;
        for plaintext in [Some("dark".to_owned()), None] {
            let setting: Setting = cipher
                .default_keyset()
                .encrypt_stored(plaintext.clone())
                .await
                .expect("the call should seal the setting");

            let opened: Option<String> = setting!(Option<String>)
                .decrypt_typed(
                    setting
                        .into_output()
                        .expect("the setting should give back its output"),
                    &cipher,
                )
                .await
                .expect("the declaration written by hand should open the setting");

            assert_eq!(
                opened, plaintext,
                "the setting should open to its text or its null"
            );
        }
    }

    #[tokio::test]
    async fn opens_as_the_plaintext_that_the_let_names() {
        let (cipher, _) = recording_cipher().await;
        let setting: Setting = cipher
            .default_keyset()
            .encrypt_stored(Some(String::from("dark")))
            .await
            .expect("the call should seal the setting");

        let opened: Option<String> = cipher
            .decrypt_stored(setting)
            .await
            .expect("the setting should open as an optional text");

        assert_eq!(
            opened.as_deref(),
            Some("dark"),
            "the setting should open to its text"
        );
    }

    #[tokio::test]
    async fn the_stored_call_has_the_key_context_of_the_declaration_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let derived: Setting = keyset
            .encrypt_stored(String::from("dark"))
            .await
            .expect("the call should seal the setting");
        let (derived_generated, _) = take_descriptors(&sent);
        let by_hand: SettingOutput = setting!(String)
            .encrypt("dark", &keyset)
            .typed()
            .await
            .expect("the declaration written by hand should seal the setting");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the two declarations should send the same key descriptors"
        );
        assert_eq!(
            derived.hm,
            *by_hand.term::<EqualityTerm, _>(),
            "the two declarations should derive the same equality term"
        );
        let opened: String = setting!(String)
            .decrypt_typed(
                derived
                    .into_output()
                    .expect("the setting should give back its output"),
                &cipher,
            )
            .await
            .expect("the declaration written by hand should open the derived setting");
        assert_eq!(opened, "dark", "the derived setting should open by hand");
    }
}

/// A name with an equality term and an order term. Its tenant is fixed.
/// The tenant is not a label. Its bind of the row is a label.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "names")]
#[stash(partition(TenantId<u64> = 3), bind(label, UniqueId<u64>))]
struct Name {
    sealed: SealedValue,
    row: UniqueId<u64>,
    hm: EqualityTerm,
    ob: OreBlockTerm<String>,
}

/// The declaration of a name, written by hand.
macro_rules! name {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .index(ore_block::<String>())
            .path(segment!("names"))
            .partition(TenantId(3u64))
            .bind(label(given::<UniqueId<u64>>()))
    };
}

mod given_two_terms_a_fixed_partition_and_a_labelled_bind {
    use super::*;

    #[test]
    fn has_the_type_of_the_declaration_written_by_hand() {
        let _declaration: <Name as Declared<String>>::Declaration = name!();
    }

    #[tokio::test]
    async fn adds_one_index_for_each_term_field_in_order() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let derived: Name = <Name as Declared<String>>::declaration()
            .encrypt("Ada", &keyset)
            .typed()
            .with_bind(UniqueId(7u64))
            .await
            .expect("the derived declaration should seal the name")
            .transcode()
            .expect("the output should build the name");
        let (derived_generated, _) = take_descriptors(&sent);
        let by_hand: Name = name!()
            .encrypt("Ada", &keyset)
            .typed()
            .with_bind(UniqueId(7u64))
            .await
            .expect("the declaration written by hand should seal the name")
            .transcode()
            .expect("the output should build the name");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(derived.row, UniqueId(7), "the name should store the row");
        assert!(
            !derived_generated.is_empty(),
            "the derived declaration should send a key descriptor"
        );
        assert_eq!(
            derived_generated, by_hand_generated,
            "the two declarations should send the same key descriptors"
        );
        // A block ORE term has a random part, so only the equality terms
        // are compared.
        assert_eq!(
            derived.hm, by_hand.hm,
            "the two declarations should derive the same equality term"
        );

        // Each one opens what the other sealed.
        let opened_by_hand: String = name!()
            .decrypt_typed(
                derived
                    .into_output()
                    .expect("the name should give back its output"),
                &cipher,
            )
            .expect(UniqueId(7u64))
            .await
            .expect("the declaration written by hand should open the derived name");
        let opened_derived: String = <Name as Declared<String>>::declaration()
            .decrypt_typed(
                by_hand
                    .into_output()
                    .expect("the name should give back its output"),
                &cipher,
            )
            .expect(UniqueId(7u64))
            .await
            .expect("the derived declaration should open the name written by hand");

        assert_eq!(
            (opened_by_hand.as_str(), opened_derived.as_str()),
            ("Ada", "Ada"),
            "each declaration should open what the other sealed"
        );
    }

    #[tokio::test]
    async fn the_stored_call_adds_one_index_for_each_term_field_in_order() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let derived: Name = keyset
            .encrypt_stored(String::from("Ada"))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the name");
        let (derived_generated, _) = take_descriptors(&sent);
        let by_hand: Name = name!()
            .encrypt("Ada", &keyset)
            .typed()
            .with_bind(UniqueId(7u64))
            .await
            .expect("the declaration written by hand should seal the name")
            .transcode()
            .expect("the output should build the name");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(derived.row, UniqueId(7), "the name should store the row");
        assert_eq!(
            derived_generated, by_hand_generated,
            "the two declarations should send the same key descriptors"
        );
        // A block ORE term has a random part, so only the equality terms
        // are compared.
        assert_eq!(
            derived.hm, by_hand.hm,
            "the two declarations should derive the same equality term"
        );

        let text: String = name!()
            .decrypt_typed(
                derived
                    .into_output()
                    .expect("the name should give back its output"),
                &cipher,
            )
            .expect(UniqueId(7u64))
            .await
            .expect("the declaration written by hand should open the derived name");
        assert_eq!(text, "Ada", "the name should open to its text");
    }

    #[tokio::test]
    async fn opens_with_the_expected_row() {
        let (cipher, _) = recording_cipher().await;
        let name: Name = cipher
            .default_keyset()
            .encrypt_stored(String::from("Ada"))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the name");

        let text: String = cipher
            .decrypt_stored(name)
            .expect(UniqueId(7u64))
            .await
            .expect("the name should open as the row 7");

        assert_eq!(text, "Ada", "the name should open to its text");
    }

    #[tokio::test]
    async fn refuses_another_row_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let name: Name = cipher
            .default_keyset()
            .encrypt_stored(String::from("Ada"))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the name");
        take_descriptors(&sent);

        let refused: Result<String, Error> =
            cipher.decrypt_stored(name).expect(UniqueId(8u64)).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a name of the row 7 should be refused as the row 8, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a label that differs should be refused before any key request"
        );
    }
}

/// The kind of the tenant of a badge, under a name of the program.
type Tenant = TenantId<u64>;

/// The kind of the row of a badge, under a generic name of the program.
type Row<T> = UniqueId<T>;

/// A badge of the tenant 7 and the row 9. Each kind is a type alias. The
/// tenant is fixed and stored as a label. The row is fixed and not stored.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "badges", partition(label, Tenant = 7), bind(Row<u64> = 9))]
struct Badge {
    sealed: SealedValue,
    tenant: Tenant,
    hm: EqualityTerm,
}

/// The declaration of a badge, written by hand with the kinds by their own
/// names.
macro_rules! badge {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("badges"))
            .partition(label(TenantId(7u64)))
            .bind(UniqueId(9u64))
    };
}

mod given_a_fixed_partition_and_bind_of_kinds_named_by_a_type_alias {
    use super::*;

    #[test]
    fn has_the_type_of_the_declaration_written_by_hand() {
        let _declaration: <Badge as Declared<String>>::Declaration = badge!();
    }

    #[tokio::test]
    async fn stores_the_tenant_and_opens_like_the_declaration_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let derived: Badge = <Badge as Declared<String>>::declaration()
            .encrypt("Ada", &keyset)
            .typed()
            .await
            .expect("the derived declaration should seal the badge")
            .transcode()
            .expect("the output should build the badge");
        let (derived_generated, _) = take_descriptors(&sent);
        let by_hand: Badge = badge!()
            .encrypt("Ada", &keyset)
            .typed()
            .await
            .expect("the declaration written by hand should seal the badge")
            .transcode()
            .expect("the output should build the badge");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived.tenant,
            TenantId(7),
            "the badge should store the fixed tenant"
        );
        assert!(
            !derived_generated.is_empty(),
            "the derived declaration should send a key descriptor"
        );
        assert_eq!(
            derived_generated, by_hand_generated,
            "the two declarations should send the same key descriptors"
        );
        assert_eq!(
            derived.hm, by_hand.hm,
            "the two declarations should derive the same equality term"
        );

        // Each one opens what the other sealed.
        let opened_by_hand: String = badge!()
            .decrypt_typed(
                derived
                    .into_output()
                    .expect("the badge should give back its output"),
                &cipher,
            )
            .await
            .expect("the declaration written by hand should open the derived badge");
        let opened_derived: String = <Badge as Declared<String>>::declaration()
            .decrypt_typed(
                by_hand
                    .into_output()
                    .expect("the badge should give back its output"),
                &cipher,
            )
            .await
            .expect("the derived declaration should open the badge written by hand");

        assert_eq!(
            (opened_by_hand.as_str(), opened_derived.as_str()),
            ("Ada", "Ada"),
            "each declaration should open what the other sealed"
        );
    }
}

mod given_a_public_struct_with_a_term_field_type_in_a_private_module {
    use super::*;

    /// A field type of a private module. The type is public, so a public
    /// stored struct can name it in its `StoredStruct` impl.
    mod terms {
        use core::convert::Infallible;

        use stack_encrypt::index::EqualityTerm;
        use stack_encrypt::output::stored::EncryptedFrom;

        /// An equality term in a field type of the program.
        #[derive(Debug, PartialEq)]
        pub struct ReceiptTerm(EqualityTerm);

        /// The encrypted component of a receipt term is an equality term,
        /// so the field adds the equality index to the declaration.
        impl<T> EncryptedFrom<T> for ReceiptTerm {
            type Component = EqualityTerm;
            type Error = Infallible;

            fn from_component(term: EqualityTerm) -> Result<Self, Infallible> {
                Ok(ReceiptTerm(term))
            }

            fn try_into_component(self) -> Result<EqualityTerm, Infallible> {
                Ok(self.0)
            }
        }
    }

    /// A public receipt with a term field of the private module.
    #[derive(Debug, EncryptTarget)]
    #[stash(plaintext = String, error = StoredError)]
    #[stash(path = "receipts")]
    pub struct Receipt {
        sealed: SealedValue,
        hm: terms::ReceiptTerm,
    }

    #[tokio::test]
    async fn the_derived_declaration_seals_and_opens() {
        let (cipher, _) = recording_cipher().await;
        let receipt: Receipt = <Receipt as Declared<String>>::declaration()
            .encrypt("paid", &cipher.default_keyset())
            .typed()
            .await
            .expect("the derived declaration should seal the receipt")
            .transcode()
            .expect("the output should build the receipt");

        let text: String = <Receipt as Declared<String>>::declaration()
            .decrypt_typed(
                receipt
                    .into_output()
                    .expect("the receipt should give back its output"),
                &cipher,
            )
            .await
            .expect("the receipt should open");

        assert_eq!(text, "paid", "the receipt should open to its text");
    }
}

/// A token with no index, no partition, and no bind: a path alone. It
/// names the ready-made error of a stored struct.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
#[stash(path = "tokens")]
struct Token {
    sealed: SealedValue,
}

/// The declaration of a token, written by hand.
macro_rules! token {
    () => {
        ciphertext().of::<String>().path(segment!("tokens"))
    };
}

mod given_a_path_alone {
    use super::*;

    #[test]
    fn has_the_type_of_the_declaration_written_by_hand() {
        let _declaration: <Token as Declared<String>>::Declaration = token!();
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_declaration_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let derived: Token = <Token as Declared<String>>::declaration()
            .encrypt("secret", &keyset)
            .typed()
            .await
            .expect("the derived declaration should seal the token")
            .transcode()
            .expect("the output should build the token");
        let (derived_generated, _) = take_descriptors(&sent);
        let by_hand: Token = token!()
            .encrypt("secret", &keyset)
            .typed()
            .await
            .expect("the declaration written by hand should seal the token")
            .transcode()
            .expect("the output should build the token");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert!(
            !derived_generated.is_empty(),
            "the derived declaration should send a key descriptor"
        );
        assert_eq!(
            derived_generated, by_hand_generated,
            "the two declarations should send the same key descriptors"
        );

        // Each one opens what the other sealed.
        let opened_by_hand: String = token!()
            .decrypt_typed(
                derived
                    .into_output()
                    .expect("the token should give back its output"),
                &cipher,
            )
            .await
            .expect("the declaration written by hand should open the derived token");
        let opened_derived: String = <Token as Declared<String>>::declaration()
            .decrypt_typed(
                by_hand
                    .into_output()
                    .expect("the token should give back its output"),
                &cipher,
            )
            .await
            .expect("the derived declaration should open the token written by hand");

        assert_eq!(
            (opened_by_hand.as_str(), opened_derived.as_str()),
            ("secret", "secret"),
            "each declaration should open what the other sealed"
        );
    }

    #[tokio::test]
    async fn the_stored_call_opens_a_token_sealed_by_the_declaration_written_by_hand() {
        let (cipher, _) = recording_cipher().await;
        let token: Token = ciphertext()
            .of::<String>()
            .path(segment!("tokens"))
            .encrypt("secret", &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration written by hand should seal the token")
            .transcode()
            .expect("the output should build the token");

        let text: String = cipher
            .decrypt_stored(token)
            .await
            .expect("the call should open the token");

        assert_eq!(text, "secret", "the token should open to its text");
    }
}

/// A stored struct that a `macro_rules!` macro writes. The macro passes the
/// segment, the kind of the partition, and the two fixed values as
/// fragments. The compiler wraps each fragment in a group with no
/// delimiter: around `-4`, and around the `2` of `-$row`.
macro_rules! stored_struct {
    ($name:ident, $segment:expr, $kind:ty, $partition:expr, $row:expr) => {
        /// A ticket of the tenant -4, bound to the row -2. The field of
        /// every label stores both.
        #[derive(Debug, EncryptTarget)]
        #[stash(plaintext = String, error = StoredError)]
        #[stash(path = $segment, partition(label, $kind = $partition))]
        #[stash(bind(label, UniqueId<i64> = -$row))]
        struct $name {
            sealed: SealedValue,
            labels: Labels,
        }
    };
}

stored_struct!(Ticket, "tickets", TenantId<i64>, -4, 2);

/// The declaration of a ticket, written by hand.
macro_rules! ticket {
    () => {
        ciphertext()
            .of::<String>()
            .path(segment!("tickets"))
            .partition(label(TenantId(-4i64)))
            .bind(label(UniqueId(-2i64)))
    };
}

mod given_a_stored_struct_that_a_macro_writes {
    use super::*;

    #[test]
    fn has_the_type_of_the_declaration_written_by_hand() {
        let _declaration: <Ticket as Declared<String>>::Declaration = ticket!();
    }

    #[tokio::test]
    async fn stores_the_fixed_values_and_opens_through_the_declaration_written_by_hand() {
        let (cipher, _) = recording_cipher().await;

        let ticket: Ticket = <Ticket as Declared<String>>::declaration()
            .encrypt("seat 4", &cipher.default_keyset())
            .typed()
            .await
            .expect("the derived declaration should seal the ticket")
            .transcode()
            .expect("the output should build the ticket");

        assert_eq!(
            (
                ticket.labels.0.get("tenant_id"),
                ticket.labels.0.get("unique_id")
            ),
            (Some(&serde_json::json!(-4)), Some(&serde_json::json!(-2))),
            "the ticket should store the two negative values that the macro passed"
        );
        let text: String = ticket!()
            .decrypt_typed(
                ticket
                    .into_output()
                    .expect("the ticket should give back its output"),
                &cipher,
            )
            .await
            .expect("the declaration written by hand should open the ticket");
        assert_eq!(text, "seat 4", "the ticket should open to its text");
    }
}

mod given_a_trait_in_scope_with_the_names_of_the_declaration_methods {
    use super::*;

    /// A trait of a program with a method for each name that a declaration
    /// uses: `of`, `index`, `path`, `partition`, and `bind`. Every type
    /// implements it, so a method call with one of these names is
    /// ambiguous in this module.
    #[allow(dead_code)]
    trait Builder: Sized {
        fn of<T>(self) -> Self {
            self
        }
        fn index<I>(self, _: I) -> Self {
            self
        }
        fn path<P>(self, _: P) -> Self {
            self
        }
        fn partition<P>(self, _: P) -> Self {
            self
        }
        fn bind<B>(self, _: B) -> Self {
            self
        }
    }

    impl<T> Builder for T {}

    /// A memo: a note with an equality term, declared beside the trait.
    #[derive(Debug, EncryptTarget)]
    #[stash(plaintext = String, error = StoredError)]
    #[stash(path = "notes")]
    #[stash(partition(label, TenantId<u64>), bind(UniqueId<u64>))]
    struct Memo {
        body: SealedValue,
        tenant: TenantId<u64>,
        hash: EqualityTerm,
    }

    #[tokio::test]
    async fn the_derived_declaration_seals_and_opens() {
        let (cipher, _) = recording_cipher().await;
        let memo: Memo = <Memo as Declared<String>>::declaration()
            .encrypt("call Ada", &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the derived declaration should seal the memo")
            .transcode()
            .expect("the output should build the memo");

        let text: String = <Memo as Declared<String>>::declaration()
            .decrypt_typed(
                memo.into_output()
                    .expect("the memo should give back its output"),
                &cipher,
            )
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the memo should open");

        assert_eq!(text, "call Ada", "the memo should open to its text");
    }
}

/// A draft. The caller gives the tenant at each call, and the draft does
/// not store it. So the tenant is given again at decryption.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "drafts", partition(TenantId<u64>))]
struct Draft {
    sealed: SealedValue,
}

mod given_a_partition_that_is_not_a_label {
    use super::*;

    #[tokio::test]
    async fn opens_with_the_same_tenant() {
        let (cipher, _) = recording_cipher().await;
        let draft: Draft = cipher
            .default_keyset()
            .encrypt_stored(String::from("hello"))
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the draft");

        let text: String = cipher
            .decrypt_stored(draft)
            .with_partition(TenantId(42u64))
            .await
            .expect("the draft should open for the tenant 42");

        assert_eq!(text, "hello", "the draft should open to its text");
    }

    #[tokio::test]
    async fn does_not_open_for_another_tenant() {
        let (cipher, _) = recording_cipher().await;
        let draft: Draft = cipher
            .default_keyset()
            .encrypt_stored(String::from("hello"))
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the draft");

        let refused: Result<String, Error> = cipher
            .decrypt_stored(draft)
            .with_partition(TenantId(43u64))
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "a draft of the tenant 42 should not open for the tenant 43, got {refused:?}"
        );
    }
}

/// A pair: a tenant and a row that the caller gives, both stored as
/// labels.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "pairs", partition(label, TenantId<u64>), bind(label, UniqueId<u64>))]
struct Pair {
    sealed: SealedValue,
    tenant: TenantId<u64>,
    row: UniqueId<u64>,
}

mod given_a_labelled_partition_and_a_labelled_bind {
    use super::*;

    #[tokio::test]
    async fn opens_when_both_labels_are_expected_in_either_order() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let first: Pair = keyset
            .encrypt_stored(String::from("one"))
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the pair");
        let second: Pair = keyset
            .encrypt_stored(String::from("two"))
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(8u64))
            .await
            .expect("the call should seal the pair");
        assert_eq!(
            (first.tenant, first.row),
            (TenantId(42), UniqueId(7)),
            "the pair should store both labels"
        );

        let one: String = cipher
            .decrypt_stored(first)
            .expect(TenantId(42u64))
            .expect(UniqueId(7u64))
            .await
            .expect("the first pair should open");
        let two: String = cipher
            .decrypt_stored(second)
            .expect(UniqueId(8u64))
            .expect(TenantId(42u64))
            .await
            .expect("the second pair should open");

        assert_eq!(
            (one.as_str(), two.as_str()),
            ("one", "two"),
            "each pair should open to its text"
        );
    }
}

/// A memo of a tenant that the caller gives, stored as a label. A batch
/// of memos gives the tenant to every memo.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "memos", partition(label, TenantId<u64>))]
struct Memo {
    sealed: SealedValue,
    tenant: TenantId<u64>,
    hash: EqualityTerm,
}

mod given_a_batch {
    use stack_encrypt::kms::IdentifiedBy;

    use super::*;

    /// Three memos of the tenant 42, in one call.
    async fn sealed(cipher: &Cipher) -> Vec<Memo> {
        cipher
            .default_keyset()
            .encrypt_stored(vec![
                String::from("one"),
                String::from("two"),
                String::from("three"),
            ])
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal the batch")
    }

    #[tokio::test]
    async fn seals_the_batch_with_one_key_request() {
        let (cipher, sent) = recording_cipher().await;
        take_descriptors(&sent);

        let memos = sealed(&cipher).await;

        assert_eq!(
            memos.len(),
            3,
            "the batch should have one memo for each text"
        );
        assert!(
            memos.iter().all(|memo| memo.tenant == TenantId(42)),
            "each memo should store the tenant"
        );
        let sent = sent.lock().expect("the lock");
        assert_eq!(
            sent.generate.len(),
            1,
            "the batch should make one key request"
        );
        assert_eq!(
            sent.generate[0].len(),
            3,
            "the one key request should have one key for each memo"
        );
    }

    #[tokio::test]
    async fn seals_each_memo_as_one_memo_alone() {
        let (cipher, sent) = recording_cipher().await;
        let memos = sealed(&cipher).await;
        let (batch_generated, _) = take_descriptors(&sent);
        let one: Memo = cipher
            .default_keyset()
            .encrypt_stored(String::from("one"))
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal one memo");
        let (one_generated, _) = take_descriptors(&sent);

        assert_eq!(
            batch_generated.first(),
            one_generated.first(),
            "an element of the batch should have the key descriptor of one memo"
        );
        assert_eq!(
            memos[0].hash, one.hash,
            "an element of the batch should have the equality term of one memo"
        );
        let opened: String = cipher
            .decrypt_stored(
                memos
                    .into_iter()
                    .next()
                    .expect("the batch should have a memo"),
            )
            .expect(TenantId(42u64))
            .await
            .expect("an element of the batch should open alone");
        assert_eq!(opened, "one", "the memo should open to its text");
    }

    #[tokio::test]
    async fn opens_the_batch_with_one_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let memos = sealed(&cipher).await;
        take_descriptors(&sent);

        let texts: Vec<String> = cipher
            .decrypt_stored(memos)
            .expect(TenantId(42u64))
            .await
            .expect("the batch should open");

        assert_eq!(
            texts,
            ["one", "two", "three"],
            "the batch should open to its texts in order"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 1),
            "the batch should open with one key request"
        );
    }

    #[tokio::test]
    async fn opens_a_batch_of_two_keysets_with_one_key_request_for_each_keyset() {
        let (cipher, sent) = recording_cipher().await;
        let acme = cipher.keyset(IdentifiedBy::Name("acme".to_string().into()));
        let globex = cipher.keyset(IdentifiedBy::Name("globex".to_string().into()));
        let mut memos: Vec<Memo> = acme
            .encrypt_stored(vec![String::from("one"), String::from("two")])
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal two memos under acme");
        let of_globex: Vec<Memo> = globex
            .encrypt_stored(vec![String::from("three")])
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal one memo under globex");
        memos.extend(of_globex);
        take_descriptors(&sent);

        let texts: Vec<String> = cipher
            .decrypt_stored(memos)
            .expect(TenantId(42u64))
            .await
            .expect("a batch of two keysets should open");

        assert_eq!(
            texts,
            ["one", "two", "three"],
            "the batch should open to its texts in order"
        );
        let sent = sent.lock().expect("the lock");
        assert!(
            sent.generate.is_empty(),
            "the batch should open with no request to generate a key"
        );
        assert_eq!(
            sent.retrieve.iter().map(Vec::len).collect::<Vec<_>>(),
            [2, 1],
            "the batch should open with one key request for each keyset, with one key for each of its memos"
        );
    }

    #[tokio::test]
    async fn refuses_a_batch_of_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let memos = sealed(&cipher).await;
        take_descriptors(&sent);

        let refused: Result<Vec<String>, Error> =
            cipher.decrypt_stored(memos).expect(TenantId(43u64)).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "a batch of the tenant 42 should be refused for the tenant 43, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a label that differs should be refused before any key request"
        );
    }

    #[tokio::test]
    async fn seals_and_opens_an_empty_batch_with_no_key_request() {
        let (cipher, sent) = recording_cipher().await;
        take_descriptors(&sent);

        let memos: Vec<Memo> = cipher
            .default_keyset()
            .encrypt_stored(Vec::<String>::new())
            .with_partition(TenantId(42u64))
            .await
            .expect("the call should seal an empty batch");
        let texts: Vec<String> = cipher
            .decrypt_stored(memos)
            .expect(TenantId(42u64))
            .await
            .expect("an empty batch should open");

        assert!(texts.is_empty(), "an empty batch should open to no text");
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "an empty batch should make no key request"
        );
    }
}

/// A batch of notes with one bind that the caller gives. The bind is
/// given to every note of the batch.
mod given_a_batch_with_a_bind_that_the_caller_gives {
    use super::*;

    /// Two notes of the tenant 42, each bound to the ID 7.
    async fn sealed(cipher: &Cipher) -> Vec<Note> {
        cipher
            .default_keyset()
            .encrypt_stored(vec![String::from("call Ada"), String::from("call Grace")])
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the batch")
    }

    #[tokio::test]
    async fn binds_every_note_to_the_one_value() {
        let (cipher, sent) = recording_cipher().await;
        let notes = sealed(&cipher).await;
        let (batch_generated, _) = take_descriptors(&sent);
        let one = sealed_alone(&cipher, "call Grace").await;
        let (one_generated, _) = take_descriptors(&sent);

        assert_eq!(
            batch_generated.len(),
            2,
            "the batch should request one key for each note"
        );
        assert_eq!(one_generated.len(), 1, "one note should request one key");
        assert!(
            batch_generated
                .iter()
                .all(|descriptor| descriptor == &one_generated[0]),
            "each note of the batch should have the key descriptor of one note bound to the ID 7: \
             {batch_generated:?} against {one_generated:?}"
        );
        let texts: Vec<String> = cipher
            .decrypt_stored(notes)
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the batch should open with the one bind");
        assert_eq!(
            texts,
            ["call Ada", "call Grace"],
            "the batch should open to its texts in order"
        );
        let opened: String = cipher
            .decrypt_stored(one)
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the note alone should open");
        assert_eq!(opened, "call Grace", "the note should open to its text");
    }

    #[tokio::test]
    async fn does_not_open_under_another_bind() {
        let (cipher, _) = recording_cipher().await;
        let notes = sealed(&cipher).await;

        let refused: Result<Vec<String>, Error> = cipher
            .decrypt_stored(notes)
            .expect(TenantId(42u64))
            .with_bind(UniqueId(8u64))
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "a batch bound to the ID 7 should not open as the ID 8, got {refused:?}"
        );
    }

    /// One note of the tenant 42 and the ID 7.
    async fn sealed_alone(cipher: &Cipher, text: &str) -> Note {
        cipher
            .default_keyset()
            .encrypt_stored(String::from(text))
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the note")
    }
}

/// A setting whose stored labels lack the tenant, as a damaged row has.
mod given_a_stored_struct_that_does_not_give_back_its_output {
    use super::*;

    /// The two settings "dark" and "light", the second with no tenant in
    /// its labels.
    async fn damaged_batch(cipher: &Cipher) -> Vec<Setting> {
        let mut settings: Vec<Setting> = cipher
            .default_keyset()
            .encrypt_stored(vec![String::from("dark"), String::from("light")])
            .await
            .expect("the call should seal the batch");
        settings[1].labels.0.remove("tenant_id");
        settings
    }

    #[tokio::test]
    async fn refuses_it_with_the_error_of_the_struct_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let mut setting: Setting = cipher
            .default_keyset()
            .encrypt_stored(String::from("dark"))
            .await
            .expect("the call should seal the setting");
        setting.labels.0.remove("tenant_id");
        take_descriptors(&sent);

        let refused: Result<String, Error> = cipher.decrypt_stored(setting).await;

        // A caller reads the error of the struct from the box of
        // `Error::Other`. The variant is transparent, so `source()` does
        // not return it.
        let Err(Error::Other(boxed)) = refused else {
            panic!("a setting with no tenant should be refused as `Other`, got {refused:?}");
        };
        assert_eq!(
            boxed.downcast_ref::<StoredError>(),
            Some(&StoredError::Missing("tenant_id")),
            "the box should contain the error of the struct"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a damaged row should be refused before any key request"
        );
    }

    #[tokio::test]
    async fn refuses_a_batch_with_one_damaged_row_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let settings = damaged_batch(&cipher).await;
        take_descriptors(&sent);

        let refused: Result<Vec<String>, Error> = cipher.decrypt_stored(settings).await;

        let Err(Error::Other(boxed)) = refused else {
            panic!("a batch with a damaged row should be refused as `Other`, got {refused:?}");
        };
        assert_eq!(
            boxed.downcast_ref::<StoredError>(),
            Some(&StoredError::Missing("tenant_id")),
            "the box should contain the error of the damaged row"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a batch with a damaged row should be refused before any key request"
        );
    }
}

/// A key of the row 7. The bind is fixed in the struct. The bind is not a
/// label. A struct with a fixed bind takes no bind from the caller. So a
/// batch of them is one call.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "keys", bind(UniqueId<u64> = 7))]
struct RowKey {
    sealed: SealedValue,
}

mod given_a_fixed_bind {
    use super::*;

    #[tokio::test]
    async fn opens_the_key_that_it_sealed() {
        let (cipher, _) = recording_cipher().await;
        let key: RowKey = cipher
            .default_keyset()
            .encrypt_stored(String::from("sk_live_1234"))
            .await
            .expect("the call should seal the key");

        let text: String = cipher
            .decrypt_stored(key)
            .await
            .expect("the key should open");

        assert_eq!(text, "sk_live_1234", "the key should open to its text");
    }

    #[tokio::test]
    async fn has_the_key_context_of_the_declaration_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let key: RowKey = keyset
            .encrypt_stored(String::from("sk_live_1234"))
            .await
            .expect("the call should seal the key");
        let (call_generated, _) = take_descriptors(&sent);
        let _: Encrypted<String> = ciphertext()
            .of::<String>()
            .path(segment!("keys"))
            .bind(UniqueId(7u64))
            .encrypt("sk_live_1234", &keyset)
            .typed()
            .await
            .expect("the declaration written by hand should seal the key");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert!(
            !call_generated.is_empty(),
            "the call should send a key descriptor"
        );
        assert_eq!(
            call_generated, by_hand_generated,
            "the call and the declaration written by hand should send the same key descriptors"
        );
        let text: String = cipher
            .decrypt_stored(key)
            .await
            .expect("the key should open");
        assert_eq!(text, "sk_live_1234", "the key should open to its text");
    }

    #[tokio::test]
    async fn seals_and_opens_a_batch_with_one_key_request_each_way() {
        let (cipher, sent) = recording_cipher().await;
        take_descriptors(&sent);

        let keys: Vec<RowKey> = cipher
            .default_keyset()
            .encrypt_stored(vec![String::from("one"), String::from("two")])
            .await
            .expect("the call should seal the batch");
        let texts: Vec<String> = cipher
            .decrypt_stored(keys)
            .await
            .expect("the batch should open");

        assert_eq!(
            texts,
            ["one", "two"],
            "the batch should open to its texts in order"
        );
        assert_eq!(
            key_requests(&sent),
            (1, 1),
            "the batch should make one key request to seal and one to open"
        );
    }
}

/// A secret of a tenant and a row. The caller gives both at each call,
/// and the secret stores neither. So decryption takes both again.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "secrets", partition(TenantId<u64>), bind(UniqueId<u64>))]
struct Secret {
    sealed: SealedValue,
}

mod given_a_partition_and_a_bind_that_are_not_labels {
    use super::*;

    /// The secret "hello" of the tenant 42 and the row 7.
    async fn sealed(cipher: &Cipher) -> Secret {
        cipher
            .default_keyset()
            .encrypt_stored(String::from("hello"))
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the secret")
    }

    #[tokio::test]
    async fn opens_with_both_values_on_one_call() {
        let (cipher, _) = recording_cipher().await;
        let secret = sealed(&cipher).await;

        let text: String = cipher
            .decrypt_stored(secret)
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the secret should open for the tenant 42 and the row 7");

        assert_eq!(text, "hello", "the secret should open to its text");
    }

    #[tokio::test]
    async fn does_not_open_for_another_row() {
        let (cipher, _) = recording_cipher().await;
        let secret = sealed(&cipher).await;

        let refused: Result<String, Error> = cipher
            .decrypt_stored(secret)
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(8u64))
            .await;

        assert!(
            matches!(refused, Err(Error::Aead)),
            "a secret of the row 7 should not open as the row 8, got {refused:?}"
        );
    }
}

mod given_a_value_of_another_keyset {
    use stack_encrypt::kms::IdentifiedBy;

    use super::*;

    #[tokio::test]
    async fn a_keyset_refuses_it_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let acme = cipher.keyset(IdentifiedBy::Name("acme".to_string().into()));
        let globex = cipher.keyset(IdentifiedBy::Name("globex".to_string().into()));
        let note: Note = acme
            .encrypt_stored(String::from("call Ada"))
            .with_partition(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await
            .expect("the call should seal the note under acme");
        take_descriptors(&sent);

        let refused: Result<String, Error> = globex
            .decrypt_stored(note)
            .expect(TenantId(42u64))
            .with_bind(UniqueId(7u64))
            .await;

        assert!(
            matches!(refused, Err(Error::ForeignKeyset { .. })),
            "a note of acme should be refused by globex, got {refused:?}"
        );
        assert_eq!(
            key_requests(&sent),
            (0, 0),
            "a value of another keyset should be refused before any key request"
        );
    }
}

/// The options of the words of a bio: the standard tokenizer, with the case
/// folded.
struct Words;

impl MatchConfig for Words {
    fn options() -> MatchOptions {
        MatchOptions {
            tokenizer: Tokenizer::Standard,
            ..MatchOptions::default()
        }
    }
}

/// A bio, with its equality term and the match terms of its words. The type
/// of `words` names the options of its match index.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "bios")]
struct Bio {
    sealed: SealedValue,
    hm: EqualityTerm,
    words: MatchTerms<Words>,
}

/// The declaration of a bio, written by hand.
macro_rules! bio {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .index(matching().under::<Words>())
            .path(segment!("bios"))
    };
}

mod given_a_match_term {
    use super::*;
    use stack_encrypt::{op, CipherText, StackCipherText};

    /// The match terms that the query `sent` sends.
    fn query_terms(sent: &StackCipherText) -> MatchTerms<Words> {
        let CipherText::Map(outputs) = sent else {
            panic!("a query should send a map, got: {sent:?}");
        };
        let bytes = outputs
            .iter()
            .find_map(|(key, node)| match node {
                CipherText::Term(term) if key == "match" => Some(term.as_bytes().to_vec()),
                _ => None,
            })
            .expect("a query of `op::Matches` should send match terms");
        MatchTerms::from_bytes(&bytes).expect("the bytes should be match terms")
    }

    #[test]
    fn has_the_type_of_the_declaration_written_by_hand() {
        let _declaration: <Bio as Declared<String>>::Declaration = bio!();
    }

    #[tokio::test]
    async fn the_stored_call_derives_the_terms_of_the_declaration_written_by_hand() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let derived: Bio = keyset
            .encrypt_stored(String::from("Ada Lovelace"))
            .await
            .expect("the call should seal the bio");
        let (derived_generated, _) = take_descriptors(&sent);
        let by_hand: Bio = bio!()
            .encrypt("Ada Lovelace", &keyset)
            .typed()
            .await
            .expect("the declaration written by hand should seal the bio")
            .transcode()
            .expect("the output should build the bio");
        let (by_hand_generated, _) = take_descriptors(&sent);

        assert_eq!(
            derived_generated, by_hand_generated,
            "the two declarations should send the same key descriptors"
        );
        assert_eq!(
            (&derived.hm, &derived.words),
            (&by_hand.hm, &by_hand.words),
            "the two declarations should derive the same terms"
        );

        let text: String = cipher
            .decrypt_stored(derived)
            .await
            .expect("the call should open the bio");
        assert_eq!(text, "Ada Lovelace", "the bio should open to its text");
    }

    #[tokio::test]
    async fn a_query_of_the_declaration_written_by_hand_finds_the_stored_terms() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let bio: Bio = keyset
            .encrypt_stored(String::from("Ada Lovelace"))
            .await
            .expect("the call should seal the bio");

        let found = bio!()
            .query::<op::Matches>()
            .encrypt("LOVELACE", &keyset)
            .await
            .expect("the query should be derived");
        let missed = bio!()
            .query::<op::Matches>()
            .encrypt("Hopper", &keyset)
            .await
            .expect("the query should be derived");

        assert!(
            bio.words.contains(&query_terms(&found)),
            "the stored terms should contain the query of a word of the bio"
        );
        assert!(
            !bio.words.contains(&query_terms(&missed)),
            "the stored terms should not contain the query of another word"
        );
    }
}
