//! The declaration that the derive writes for a stored struct.
//!
//! A stored struct with `#[stash(path = ..)]` gets one `Declared<T>` impl
//! for each plaintext. `<Note as Declared<String>>::declaration()` is the
//! declaration that the attributes and the types of the fields state. These tests run
//! it on the typed route: `encrypt(..).typed()`, then `transcode()`, then
//! `into_output()` and `decrypt_typed(..)`.
//!
//! Each derived declaration has the key context of the same declaration
//! written by hand. So a value sealed by one opens through the other, and
//! the two send the same key descriptors and derive the same terms.
//!
//! The refusals are in `tests/ui/derive_declared_*.rs`.

mod common;

use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, ore_block, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::index::{EqualityTerm, OreBlockTerm};
use stack_encrypt::output::stored::{
    Declared, LabelValueError, StoredLabels, Stores, TranscodeError, VisitorError,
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
    fn term_not_stored(key: &'static str) -> Self {
        Self::NotStored(key)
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
impl<T> Stores<T> for Labels {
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
        use stack_encrypt::output::stored::Stores;

        /// An equality term in a field type of the program.
        #[derive(Debug, PartialEq)]
        pub struct ReceiptTerm(EqualityTerm);

        /// The encrypted component of a receipt term is an equality term,
        /// so the field adds the equality index to the declaration.
        impl<T> Stores<T> for ReceiptTerm {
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
