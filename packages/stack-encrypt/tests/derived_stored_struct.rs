//! A stored struct with its derive: a struct with
//! `#[stash(error = StoredError)]`, an error of the tests' own, or with the
//! ready-made `#[stash(error = TranscodeError)]`. The type of each field
//! says which encrypted component the field stores.
//!
//! `#[derive(EncryptTarget)]` alone writes both ways of the struct. The
//! derive writes the visitor of the struct, and one `Transcode` impl for
//! each plaintext. So `output.transcode::<Email>()` builds the struct from
//! a typed output. The derive also writes one `IntoOutput` impl for each
//! plaintext. So `email.into_output()` gives the typed output back, for
//! `decrypt_typed`.
//!
//! A struct that also derives `DecryptSource` does not compile.
//! `tests/ui/derive_stored_decrypt_source.rs` has that struct.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, ope, ore_block, Declaration as _, EncryptionDeclaration as _,
};
use stack_encrypt::index::{EqualityTerm, OpeTerm, OreBlockTerm};
use stack_encrypt::output::stored::{
    EncryptedFrom, LabelValueError, StoredLabels, TranscodeError, VisitorError,
};
use stack_encrypt::output::{
    list, DeserializeLabel, Encrypted, HCons, HList, HNil, IntoLeaf as _, IntoOutput as _, Label,
    Path, Reader as _, UnsupportedShape,
};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{segment, SealedValue, SealedValueError, StackCipher};

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

/// The number of requests for the keys of a decryption.
fn retrieve_calls(sent: &Arc<Mutex<SentDescriptors>>) -> usize {
    sent.lock().expect("the lock").retrieve.len()
}

/// A stored path of the segments `texts`, outermost first.
fn stored_path<const SEGMENTS: usize>(texts: [&'static str; SEGMENTS]) -> Path {
    Path::from_texts(texts).expect("each text should be a path segment")
}

/// Why a stored struct of these tests is not built, or not read back.
#[derive(Debug, PartialEq)]
enum StoredError {
    PathMissing,
    PathNotStored,
    CiphertextMissing,
    TermMissing(&'static str),
    TermNotStored(&'static str),
    LabelMissing(&'static str),
    LabelNotStored(&'static str),
    Shape(String),
    Label(LabelValueError),
    Sealed(SealedValueError),
}

impl VisitorError for StoredError {
    fn path_missing() -> Self {
        Self::PathMissing
    }
    fn path_not_stored() -> Self {
        Self::PathNotStored
    }
    fn ciphertext_missing() -> Self {
        Self::CiphertextMissing
    }
    fn term_missing(field: &'static str) -> Self {
        Self::TermMissing(field)
    }
    fn term_not_stored(term: &'static str) -> Self {
        Self::TermNotStored(term)
    }
    fn label_missing(key: &'static str) -> Self {
        Self::LabelMissing(key)
    }
    fn label_not_stored(key: &'static str) -> Self {
        Self::LabelNotStored(key)
    }
}

impl From<UnsupportedShape> for StoredError {
    fn from(error: UnsupportedShape) -> Self {
        Self::Shape(error.to_string())
    }
}

impl From<core::convert::Infallible> for StoredError {
    fn from(never: core::convert::Infallible) -> Self {
        match never {}
    }
}

impl From<LabelValueError> for StoredError {
    fn from(error: LabelValueError) -> Self {
        Self::Label(error)
    }
}

impl From<SealedValueError> for StoredError {
    fn from(error: SealedValueError) -> Self {
        Self::Sealed(error)
    }
}

/// Each label as the JSON of its value, under its key.
#[derive(Debug, Default, PartialEq)]
struct Labels(BTreeMap<&'static str, serde_json::Value>);

impl StoredLabels for Labels {
    type Error = StoredError;

    fn with_label<LABEL>(mut self, label: &LABEL) -> Result<Self, StoredError>
    where
        LABEL: Label,
    {
        let value = serde_json::to_value(label.value())
            .map_err(|_| StoredError::Label(LabelValueError::new(LABEL::KEY)))?;
        match self.0.insert(LABEL::KEY, value) {
            Some(_) => Err(StoredError::LabelNotStored(LABEL::KEY)),
            None => Ok(self),
        }
    }

    fn label<LABEL>(&self) -> Result<LABEL, StoredError>
    where
        LABEL: DeserializeLabel,
    {
        let value = self
            .0
            .get(LABEL::KEY)
            .ok_or(StoredError::LabelMissing(LABEL::KEY))?;
        LABEL::deserialize_label(value)
            .map_err(|_| StoredError::Label(LabelValueError::new(LABEL::KEY)))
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

/// An email with its path, its equality term, and its labels, for an
/// email that can be null too.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, plaintext = Option<String>)]
#[stash(error = StoredError)]
struct Email {
    #[stash(default = Self::VERSION)]
    version: u8,
    #[stash(default)]
    note: Option<String>,
    path: Path,
    sealed: SealedValue,
    hm: EqualityTerm,
    labels: Labels,
}

impl Email {
    /// The version that each stored email has.
    const VERSION: u8 = 1;
}

/// The email declaration: a labelled path, an equality index, and a
/// labelled tenant that the caller gives.
macro_rules! email {
    ($plaintext:ty) => {
        ciphertext()
            .of::<$plaintext>()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .partition(label(given::<TenantId<u64>>()))
    };
}

/// The output of the email declaration.
type EmailOutput<T> = Encrypted<T, HList![EqualityTerm], HList![TenantId<u64>]>;

mod given_a_path_a_term_and_labels {
    use super::*;

    /// Ada's email, of the tenant 42.
    async fn ada(cipher: &Cipher) -> EmailOutput<String> {
        email!(String)
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the typed call should seal the value")
    }

    #[tokio::test]
    async fn builds_the_struct_from_the_output() {
        let (cipher, _) = recording_cipher().await;
        let output = ada(&cipher).await;
        let term = output.term::<EqualityTerm, _>().clone();

        let email: Email = output
            .transcode()
            .expect("the output should build the stored email");

        assert_eq!(
            email.version,
            Email::VERSION,
            "the version should come from the constant of the stored struct"
        );
        assert_eq!(
            email.note, None,
            "a field with a bare default should be its `Default`"
        );
        assert_eq!(
            email.path,
            stored_path(["users", "email"]),
            "the path should be stored"
        );
        assert_eq!(email.hm, term, "the equality term should be stored");
        assert_eq!(
            email.labels.0.get("tenant_id"),
            Some(&serde_json::json!(42)),
            "the tenant should be stored"
        );
    }

    #[tokio::test]
    async fn opens_the_output_that_the_struct_gives_back() {
        let (cipher, _) = recording_cipher().await;
        let email: Email = ada(&cipher)
            .await
            .transcode()
            .expect("the output should build the stored email");

        let output: EmailOutput<String> = email
            .into_output()
            .expect("the stored email should give back its output");
        let opened: String = email!(String)
            .decrypt_typed(output, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the output should open");

        assert_eq!(
            opened, "ada@example.com",
            "the stored email should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn opens_an_email_that_can_be_null() {
        let (cipher, _) = recording_cipher().await;
        for plaintext in [Some("ada@example.com".to_owned()), None] {
            let output: EmailOutput<Option<String>> = email!(Option<String>)
                .encrypt(plaintext.clone(), &cipher.default_keyset())
                .typed()
                .with_partition(TenantId(42u64))
                .await
                .expect("the typed call should seal the value");

            let email: Email = output
                .transcode()
                .expect("the output should build the stored email");
            let opened: Option<String> = email!(Option<String>)
                .decrypt_typed(
                    email
                        .into_output()
                        .expect("the stored email should give back its output"),
                    &cipher,
                )
                .expect(TenantId(42u64))
                .await
                .expect("the output should open");

            assert_eq!(
                opened, plaintext,
                "the stored email should open to the sealed value or the null"
            );
        }
    }

    #[tokio::test]
    async fn reads_the_same_struct_with_its_visitor() {
        let (cipher, _) = recording_cipher().await;
        let output = ada(&cipher).await;
        let (sealed, path, terms, labels) = output.into_parts();
        let again: EmailOutput<String> =
            Encrypted::from_parts(sealed.clone(), path.clone(), terms.clone(), labels);
        let output: EmailOutput<String> = Encrypted::from_parts(sealed, path, terms, labels);

        let read = output
            .read(EmailVisitor::<String>::new())
            .expect("the visitor should read the output");
        let transcoded: Email = again
            .transcode()
            .expect("the output should build the stored email");

        assert_eq!(
            read.sealed.to_bytes(),
            transcoded.sealed.to_bytes(),
            "the visitor and transcode should store the same sealed value"
        );
        assert_eq!(
            (read.path, read.hm, read.labels),
            (transcoded.path, transcoded.hm, transcoded.labels),
            "the visitor and transcode should store the same components"
        );
    }

    #[tokio::test]
    async fn refuses_a_label_that_the_labels_field_does_not_give_back() {
        let (cipher, _) = recording_cipher().await;
        let mut email: Email = ada(&cipher)
            .await
            .transcode()
            .expect("the output should build the stored email");
        email.labels = Labels::default();

        let refused: Result<EmailOutput<String>, StoredError> = email.into_output();

        assert_eq!(
            refused.err(),
            Some(StoredError::LabelMissing("tenant_id")),
            "an email with no tenant should not give back an output with one"
        );
    }
}

/// Text with an equality term, then an order term.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct TextOrd {
    sealed: SealedValue,
    hm: EqualityTerm,
    ob: OreBlockTerm<String>,
}

/// The output of text with an equality term, then an order term.
type TextOrdOutput = Encrypted<String, HList![EqualityTerm, OreBlockTerm<String>], HNil>;

mod given_two_terms {
    use super::*;

    /// The declaration of text with an equality index, then an order index.
    macro_rules! text_ord {
        () => {
            ciphertext()
                .of::<String>()
                .index(equality())
                .index(ore_block::<String>())
                .path(segment!("name"))
        };
    }

    #[tokio::test]
    async fn opens_the_output_that_the_struct_gives_back() {
        let (cipher, _) = recording_cipher().await;
        let output: TextOrdOutput = text_ord!()
            .encrypt("Ada", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let stored: TextOrd = output
            .transcode()
            .expect("the output should build the stored text");
        let opened: String = text_ord!()
            .decrypt_typed(
                stored
                    .into_output()
                    .expect("the stored text should give back its output"),
                &cipher,
            )
            .await
            .expect("the output should open");

        assert_eq!(
            opened, "Ada",
            "the stored text should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn refuses_an_output_with_no_order_term() {
        let (cipher, _) = recording_cipher().await;
        let output: Encrypted<String, HList![EqualityTerm], HNil> = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("name"))
            .encrypt("Ada", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let refused = output.read(TextOrdVisitor::<String>::new());

        assert_eq!(
            refused.err(),
            Some(StoredError::TermMissing("ob")),
            "an output with no order term should be refused, naming the field"
        );
    }
}

/// The plaintext of a stored struct.
trait HasText {
    /// The type of the plaintext.
    type Text;
}

/// Text with an equality term. Its plaintext names the struct through
/// `Self`.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = <Self as HasText>::Text, error = TranscodeError)]
struct NamedText {
    sealed: SealedValue,
    hm: EqualityTerm,
}

impl HasText for NamedText {
    type Text = String;
}

mod given_a_plaintext_that_names_self {
    use super::*;

    /// The declaration of text with an equality index.
    macro_rules! named_text {
        () => {
            ciphertext()
                .of::<String>()
                .index(equality())
                .path(segment!("name"))
        };
    }

    #[tokio::test]
    async fn opens_the_output_that_the_struct_gives_back() {
        let (cipher, _) = recording_cipher().await;
        let output: Encrypted<String, HList![EqualityTerm], HNil> = named_text!()
            .encrypt("Ada", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let stored: NamedText = output
            .transcode()
            .expect("the output should build the stored text");
        let opened: String = named_text!()
            .decrypt_typed(
                stored
                    .into_output()
                    .expect("the stored text should give back its output"),
                &cipher,
            )
            .await
            .expect("the output should open");

        assert_eq!(
            opened, "Ada",
            "the stored text should open to the sealed value"
        );
    }
}

mod given_a_term_that_no_field_stores {
    use super::*;

    #[tokio::test]
    async fn refuses_a_kind_that_no_field_stores() {
        let (cipher, _) = recording_cipher().await;
        let output: TextOrdOutput = ciphertext()
            .of::<String>()
            .index(equality())
            .index(ore_block::<String>())
            .path(label(segment!("email")))
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let refused = output.read(EmailVisitor::<String>::new());

        assert_eq!(
            refused.err(),
            Some(StoredError::TermNotStored(std::any::type_name::<
                OreBlockTerm<String>,
            >())),
            "an order term should be refused by a struct with no field for it"
        );
    }

    #[tokio::test]
    async fn refuses_a_second_term_of_one_kind() {
        let (cipher, _) = recording_cipher().await;
        let output: Encrypted<String, HList![EqualityTerm], HNil> = ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("email")))
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");
        let (sealed, path, HCons(term, HNil), labels) = output.into_parts();
        let twice: Encrypted<String, HList![EqualityTerm, EqualityTerm], HNil> =
            Encrypted::from_parts(sealed, path, list![term.clone(), term], labels);

        let refused = twice.read(EmailVisitor::<String>::new());

        assert_eq!(
            refused.err(),
            Some(StoredError::TermNotStored(std::any::type_name::<
                EqualityTerm,
            >())),
            "a second equality term should be refused"
        );
    }
}

/// Text with two equality terms, each as a field of its own. The two
/// fields store one kind of term.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct TwoHashes {
    sealed: SealedValue,
    first: EqualityTerm,
    second: EqualityTerm,
}

mod given_two_fields_of_one_kind_of_term {
    use super::*;

    #[tokio::test]
    async fn stores_two_terms_in_the_order_of_the_fields() {
        let (cipher, _) = recording_cipher().await;
        let output: Encrypted<String, HList![EqualityTerm], HNil> = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("email"))
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");
        let (sealed, path, HCons(first, HNil), labels) = output.into_parts();
        let second = EqualityTerm::from_bytes([7; 32]);
        let twice: Encrypted<String, HList![EqualityTerm, EqualityTerm], HNil> =
            Encrypted::from_parts(sealed, path, list![first.clone(), second.clone()], labels);

        let read = twice
            .read(TwoHashesVisitor::<String>::new())
            .expect("the second term should go to the second field");

        assert_eq!(
            (read.first, read.second),
            (first, second),
            "each term should be in the field of its place in the list"
        );
    }
}

/// An integer with an order term.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = i32, error = StoredError)]
struct IntegerOrd {
    sealed: SealedValue,
    op: OpeTerm<i32>,
}

/// The output of an integer with an order term.
type IntegerOrdOutput = Encrypted<i32, HList![OpeTerm<i32>], HNil>;

mod given_a_plaintext_of_a_fixed_width {
    use super::*;

    #[tokio::test]
    async fn refuses_the_sealed_value_of_another_width_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let stored: IntegerOrd = ciphertext()
            .of::<i32>()
            .index(ope::<i32>())
            .path(segment!("age"))
            .encrypt(7i32, &keyset)
            .typed()
            .await
            .expect("the typed call should seal the value")
            .transcode()
            .expect("the output should build the stored integer");
        let wide: Encrypted<i64, HList![OpeTerm<i64>], HNil> = ciphertext()
            .of::<i64>()
            .index(ope::<i64>())
            .path(segment!("age"))
            .encrypt(7i64, &keyset)
            .typed()
            .await
            .expect("the typed call should seal the value");
        let (wide_sealed, _, _, _) = wide.into_parts();
        let swapped = IntegerOrd {
            sealed: wide_sealed.into_leaf(),
            ..stored
        };

        let refused: Result<IntegerOrdOutput, StoredError> = swapped.into_output();

        assert!(
            matches!(refused, Err(StoredError::Sealed(_))),
            "the sealed value of an i64 should not be the ciphertext of an i32, got: {refused:?}"
        );
        assert_eq!(
            retrieve_calls(&sent),
            0,
            "the refusal should come before any key request"
        );
    }
}

/// A note with its tenant as a field of its own, and no path.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct Note {
    body: SealedValue,
    tenant: TenantId<u64>,
    hash: EqualityTerm,
}

mod given_a_label_field {
    use super::*;

    /// The note declaration: a path that is not a label, an equality
    /// index, and a labelled tenant that the caller gives.
    macro_rules! note {
        () => {
            ciphertext()
                .of::<String>()
                .index(equality())
                .path(segment!("notes"))
                .partition(label(given::<TenantId<u64>>()))
        };
    }

    #[tokio::test]
    async fn opens_the_output_that_the_struct_gives_back() {
        let (cipher, _) = recording_cipher().await;
        let output: Encrypted<String, HList![EqualityTerm], HList![TenantId<u64>]> = note!()
            .encrypt("call Ada", &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the typed call should seal the value");

        let note: Note = output
            .transcode()
            .expect("the output should build the stored note");
        assert_eq!(
            note.tenant,
            TenantId(42),
            "the tenant should be its own field"
        );
        let opened: String = note!()
            .decrypt_typed(
                note.into_output()
                    .expect("the stored note should give back its output"),
                &cipher,
            )
            .expect(TenantId(42u64))
            .await
            .expect("the output should open");

        assert_eq!(
            opened, "call Ada",
            "the stored note should open to the sealed value"
        );
    }

    #[tokio::test]
    async fn refuses_an_output_with_a_path() {
        let (cipher, _) = recording_cipher().await;
        let output: Encrypted<String, HList![EqualityTerm], HList![TenantId<u64>]> = ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("notes")))
            .partition(label(given::<TenantId<u64>>()))
            .encrypt("call Ada", &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the typed call should seal the value");

        let refused = output.read(NoteVisitor::<String>::new());

        assert_eq!(
            refused.err(),
            Some(StoredError::PathNotStored),
            "a note has no field for a path"
        );
    }
}

/// A stored struct with default fields that name `Self`: a marker, a
/// version, and an item with a `Self` of its own.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
struct Versioned {
    #[stash(default = Self::VERSION)]
    version: u8,
    #[stash(default)]
    marker: core::marker::PhantomData<Self>,
    #[stash(default = {
        struct Doubled(u8);
        impl Doubled {
            fn of(value: u8) -> Self {
                Self(value * 2)
            }
        }
        Doubled::of(Self::VERSION).0
    })]
    doubled: u8,
    sealed: SealedValue,
    hm: EqualityTerm,
}

impl Versioned {
    /// The version that each stored value has.
    const VERSION: u8 = 4;
}

mod given_default_fields_that_name_self {
    use super::*;

    #[tokio::test]
    async fn builds_each_field_as_a_field_of_the_stored_struct() {
        let (cipher, _) = recording_cipher().await;
        let output: Encrypted<String, HList![EqualityTerm]> = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("email"))
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let versioned: Versioned = output
            .transcode()
            .expect("the output should build the stored struct");

        assert_eq!(
            versioned.version,
            Versioned::VERSION,
            "the version should come from the constant of the stored struct"
        );
        assert_eq!(
            versioned.marker,
            core::marker::PhantomData::<Versioned>,
            "the marker should be of the stored struct"
        );
        assert_eq!(
            versioned.doubled,
            Versioned::VERSION * 2,
            "the item in the default should keep its own `Self`, and the constant should be of \
             the stored struct"
        );
    }
}

mod given_an_output_with_no_path {
    use super::*;

    #[tokio::test]
    async fn refuses_it_for_a_struct_with_a_path_field() {
        let (cipher, _) = recording_cipher().await;
        let output: Encrypted<String, HList![EqualityTerm], HNil> = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("email"))
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let refused = output.read(EmailVisitor::<String>::new());

        assert_eq!(
            refused.err(),
            Some(StoredError::PathMissing),
            "a segment that is not a label gives no path, and an email stores one"
        );
    }
}

mod given_the_labels_of_a_note {
    use super::*;

    /// The output of a note, with the labels `labels` in place of its own.
    async fn note_with<LABELS>(
        cipher: &Cipher,
        labels: LABELS,
    ) -> Encrypted<String, HList![EqualityTerm], LABELS>
    where
        LABELS: stack_encrypt::output::LabelList,
    {
        let output: Encrypted<String, HList![EqualityTerm], HNil> = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("notes"))
            .encrypt("call Ada", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");
        let (sealed, path, terms, HNil) = output.into_parts();
        Encrypted::from_parts(sealed, path, terms, labels)
    }

    #[tokio::test]
    async fn refuses_an_output_with_no_tenant() {
        let (cipher, _) = recording_cipher().await;

        let refused = note_with(&cipher, list![])
            .await
            .read(NoteVisitor::<String>::new());

        assert_eq!(
            refused.err(),
            Some(StoredError::LabelMissing("tenant_id")),
            "a note stores a tenant, so an output with none should be refused"
        );
    }

    #[tokio::test]
    async fn refuses_a_second_tenant() {
        let (cipher, _) = recording_cipher().await;

        let refused = note_with(&cipher, list![TenantId(42u64), TenantId(7u64)])
            .await
            .read(NoteVisitor::<String>::new());

        assert_eq!(
            refused.err(),
            Some(StoredError::LabelNotStored("tenant_id")),
            "a second tenant should be refused, not replace the first"
        );
    }

    #[tokio::test]
    async fn refuses_a_label_that_no_field_stores() {
        let (cipher, _) = recording_cipher().await;

        let refused = note_with(&cipher, list![TenantId(42u64), UniqueId(7u64)])
            .await
            .read(NoteVisitor::<String>::new());

        assert_eq!(
            refused.err(),
            Some(StoredError::LabelNotStored("unique_id")),
            "a note has no field for a unique ID"
        );
    }
}

/// A number with its tenant and its owner, each as a field of its own.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = u64, error = StoredError)]
struct Owned {
    sealed: SealedValue,
    tenant: TenantId<u64>,
    owner: UniqueId<u32>,
}

/// The output of a number with its tenant and its owner.
type OwnedOutput = Encrypted<u64, HNil, HList![TenantId<u64>, UniqueId<u32>]>;

mod given_two_label_fields {
    use super::*;

    /// A number of a tenant and an owner that the caller gives.
    macro_rules! owned {
        () => {
            ciphertext()
                .of::<u64>()
                .path(segment!("balances"))
                .partition(label(given::<TenantId<u64>>()))
                .bind(label(given::<UniqueId<u32>>()))
        };
    }

    #[tokio::test]
    async fn opens_the_output_that_the_struct_gives_back() {
        let (cipher, _) = recording_cipher().await;
        let output: OwnedOutput = owned!()
            .encrypt(1_000u64, &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42))
            .with_bind(UniqueId(7))
            .await
            .expect("the typed call should seal the value");

        let owned: Owned = output
            .transcode()
            .expect("the output should build the stored number");
        assert_eq!(
            (owned.tenant, owned.owner),
            (TenantId(42), UniqueId(7)),
            "each label should be in its own field"
        );
        let opened: u64 = owned!()
            .decrypt_typed(
                owned
                    .into_output()
                    .expect("the stored number should give back its output"),
                &cipher,
            )
            .expect(TenantId(42u64))
            .expect(UniqueId(7u32))
            .await
            .expect("the output should open");

        assert_eq!(
            opened, 1_000,
            "the stored number should open to the sealed value"
        );
    }
}

/// A transfer between two tenants, each as a field of its own. The two
/// fields store one kind of label.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = u64, error = StoredError)]
struct Transfer {
    sealed: SealedValue,
    from: TenantId<u64>,
    to: TenantId<u64>,
}

/// The output of a transfer between two tenants.
type TransferOutput = Encrypted<u64, HNil, HList![TenantId<u64>, TenantId<u64>]>;

mod given_two_fields_of_one_kind_of_label {
    use super::*;

    /// The output of an amount, with the labels `labels`.
    ///
    /// A declaration takes one partition. A bind is never a tenant. So no
    /// declaration gives two tenants. The test builds the labels by hand.
    async fn amount_with<LABELS>(cipher: &Cipher, labels: LABELS) -> Encrypted<u64, HNil, LABELS>
    where
        LABELS: stack_encrypt::output::LabelList,
    {
        let output: Encrypted<u64, HNil, HNil> = ciphertext()
            .of::<u64>()
            .path(segment!("transfers"))
            .encrypt(1_000u64, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");
        let (sealed, path, terms, HNil) = output.into_parts();
        Encrypted::from_parts(sealed, path, terms, labels)
    }

    #[tokio::test]
    async fn refuses_an_output_with_one_tenant() {
        let (cipher, _) = recording_cipher().await;

        let refused = amount_with(&cipher, list![TenantId(42u64)])
            .await
            .read(TransferVisitor::<u64>::new());

        assert_eq!(
            refused.err(),
            Some(StoredError::LabelMissing("tenant_id")),
            "the first field should take the tenant, and the second field should have none"
        );
    }

    #[tokio::test]
    async fn stores_two_tenants_in_the_order_of_the_fields() {
        let (cipher, _) = recording_cipher().await;

        let transfer: Transfer = amount_with(&cipher, list![TenantId(42u64), TenantId(7u64)])
            .await
            .transcode()
            .expect("an output with two tenants should build the stored transfer");
        assert_eq!(
            (transfer.from, transfer.to),
            (TenantId(42), TenantId(7)),
            "each tenant should be in the field of its place in the list"
        );
        let output: TransferOutput = transfer
            .into_output()
            .expect("the stored transfer should give back its output");
        let (_, _, _, labels) = output.into_parts();

        assert_eq!(
            labels,
            list![TenantId(42u64), TenantId(7u64)],
            "the way back should give the tenants in the order of the fields"
        );
    }
}

/// `read` with the visitor of a stored struct. The visitor checks no type of
/// the output. `transcode` is the checked route: the `derive_stored_output_of_another_plaintext`
/// and `derive_stored_terms_in_another_order` cases of `tests/ui` do not
/// compile.
mod given_the_visitor_of_a_stored_struct {
    use super::*;

    #[tokio::test]
    async fn reads_the_output_of_another_plaintext_and_decryption_refuses_it() {
        let (cipher, sent) = recording_cipher().await;
        let number: Encrypted<u64, HList![EqualityTerm], HNil> = ciphertext()
            .of::<u64>()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .encrypt(42u64, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let email = number
            .read(EmailVisitor::<String>::new())
            .expect("the visitor should make no check of the plaintext");
        let output: Encrypted<String, HList![EqualityTerm], HNil> = email
            .into_output()
            .expect("text has no fixed width, so the way back should make no check of it");
        let requests_before = retrieve_calls(&sent);
        let refused: Result<String, _> = ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
            .decrypt_typed(output, &cipher)
            .await;

        assert_eq!(
            requests_before, 0,
            "nothing should request a key before decryption"
        );
        assert!(
            refused.is_err(),
            "decryption should refuse the sealed value of a number as text, got: {refused:?}"
        );
        assert_eq!(
            retrieve_calls(&sent),
            1,
            "the refusal should come after the key request of decryption"
        );
    }

    /// Text and text that can be null have the same sealed form when the
    /// value is not a null. So neither the way back nor decryption refuses
    /// the output of one read as the other.
    #[tokio::test]
    async fn opens_the_output_of_text_as_some_text_for_a_plaintext_that_can_be_null() {
        let (cipher, _) = recording_cipher().await;
        let text: EmailOutput<String> = email!(String)
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the typed call should seal the value");

        let email = text
            .read(EmailVisitor::<Option<String>>::new())
            .expect("the visitor should make no check of the plaintext");
        let output: EmailOutput<Option<String>> = email
            .into_output()
            .expect("text has no fixed width, so the way back should make no check of it");
        let opened: Option<String> = email!(Option<String>)
            .decrypt_typed(output, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the sealed form of text should open as text that can be null");

        assert_eq!(
            opened,
            Some("ada@example.com".to_owned()),
            "the sealed text should open as some text"
        );
    }

    #[tokio::test]
    async fn opens_the_output_of_some_text_as_text() {
        let (cipher, _) = recording_cipher().await;
        let some: EmailOutput<Option<String>> = email!(Option<String>)
            .encrypt(Some("ada@example.com".to_owned()), &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the typed call should seal the value");

        let email = some
            .read(EmailVisitor::<String>::new())
            .expect("the visitor should make no check of the plaintext");
        let output: EmailOutput<String> = email
            .into_output()
            .expect("text has no fixed width, so the way back should make no check of it");
        let opened: String = email!(String)
            .decrypt_typed(output, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the sealed form of some text should open as text");

        assert_eq!(
            opened, "ada@example.com",
            "the sealed text that can be null should open as the text"
        );
    }

    #[tokio::test]
    async fn reads_a_sealed_null_as_text_and_decryption_refuses_it() {
        let (cipher, sent) = recording_cipher().await;
        let null: EmailOutput<Option<String>> = email!(Option<String>)
            .encrypt(None::<String>, &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the typed call should seal the null");

        let email = null
            .read(EmailVisitor::<String>::new())
            .expect("the visitor should make no check of the plaintext");
        let output: EmailOutput<String> = email
            .into_output()
            .expect("text has no fixed width, so the way back should make no check of it");
        let requests_before = retrieve_calls(&sent);
        let refused: Result<String, _> = email!(String)
            .decrypt_typed(output, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert_eq!(
            requests_before, 0,
            "nothing should request a key before decryption"
        );
        assert!(
            matches!(refused, Err(stack_encrypt::Error::OpenedType { .. })),
            "decryption should refuse a sealed null as text, got: {refused:?}"
        );
        assert_eq!(
            retrieve_calls(&sent),
            1,
            "the refusal should come after the key request of decryption"
        );
    }

    #[tokio::test]
    async fn reads_terms_in_another_order_into_the_field_of_each_kind() {
        let (cipher, _) = recording_cipher().await;
        let output: TextOrdOutput = ciphertext()
            .of::<String>()
            .index(equality())
            .index(ore_block::<String>())
            .path(segment!("name"))
            .encrypt("Ada", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");
        let (sealed, path, HCons(hm, HCons(ob, HNil)), labels) = output.into_parts();
        let swapped: Encrypted<String, HList![OreBlockTerm<String>, EqualityTerm], HNil> =
            Encrypted::from_parts(sealed, path, list![ob.clone(), hm.clone()], labels);

        let read = swapped
            .read(TextOrdVisitor::<String>::new())
            .expect("the visitor should make no check of the order of the terms");

        assert_eq!(
            (read.hm, read.ob),
            (hm, ob),
            "each term should be stored in the field of its kind"
        );
    }
}

/// An equality term as hex: a field type of this crate, with an error of
/// its own.
#[derive(Debug, PartialEq)]
struct HexTerm(String);

/// Text that is not the hex of an equality term.
#[derive(Debug, PartialEq, thiserror::Error)]
#[error("the text is not the hex of an equality term")]
struct NotATerm;

/// A struct that names the ready-made error converts the error of the
/// field type.
impl From<NotATerm> for TranscodeError {
    fn from(error: NotATerm) -> Self {
        TranscodeError::field(error)
    }
}

/// A hex term stores the equality term of every plaintext.
impl<T> EncryptedFrom<T> for HexTerm {
    type Component = EqualityTerm;
    type Error = NotATerm;

    fn from_component(term: EqualityTerm) -> Result<Self, NotATerm> {
        Ok(HexTerm(
            term.as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        ))
    }

    fn try_into_component(self) -> Result<EqualityTerm, NotATerm> {
        let bytes = (0..self.0.len())
            .step_by(2)
            .map(|at| {
                self.0
                    .get(at..at + 2)
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            })
            .collect::<Option<Vec<u8>>>()
            .ok_or(NotATerm)?;
        EqualityTerm::try_from(bytes.as_slice()).map_err(|_| NotATerm)
    }
}

/// An email that names the ready-made error: its version, its path, its
/// sealed value, its term in hex, and its tenant.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Contact {
    #[stash(default = Self::VERSION)]
    version: u8,
    path: Path,
    sealed: SealedValue,
    hm: HexTerm,
    tenant: TenantId<u64>,
}

impl Contact {
    /// The version that each stored contact has.
    const VERSION: u8 = 2;
}

/// An age that names the ready-made error: a plaintext of a fixed width,
/// and no path.
#[derive(Debug, EncryptTarget)]
#[stash(plaintext = i32, error = TranscodeError)]
struct Age {
    sealed: SealedValue,
    op: OpeTerm<i32>,
}

mod given_the_ready_made_error {
    use super::*;

    /// Ada's email, of the tenant 42.
    async fn ada(cipher: &Cipher) -> EmailOutput<String> {
        email!(String)
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the typed call should seal the value")
    }

    /// Ada's email under the same path, with the terms `terms` and the
    /// labels `labels` in place of its own.
    async fn ada_with<TERMS, LABELS>(
        cipher: &Cipher,
        terms: TERMS,
        labels: LABELS,
    ) -> Encrypted<String, TERMS, LABELS>
    where
        TERMS: stack_encrypt::output::TermList,
        LABELS: stack_encrypt::output::LabelList,
    {
        let (sealed, path, _, _) = ada(cipher).await.into_parts();
        Encrypted::from_parts(sealed, path, terms, labels)
    }

    #[tokio::test]
    async fn builds_the_struct_and_opens_the_output_that_it_gives_back() {
        let (cipher, _) = recording_cipher().await;
        let output = ada(&cipher).await;
        let term = output.term::<EqualityTerm, _>().clone();

        let contact: Contact = output
            .transcode()
            .expect("the output should build the stored contact");
        assert_eq!(contact.version, Contact::VERSION);
        assert_eq!(contact.path, stored_path(["users", "email"]));
        assert_eq!(contact.hm.0.len(), 64, "the term should be stored in hex");
        assert_eq!(contact.tenant, TenantId(42));

        let back: EmailOutput<String> = contact
            .into_output()
            .expect("the stored contact should give back its output");
        assert_eq!(
            back.term::<EqualityTerm, _>(),
            &term,
            "the hex should read back as the term"
        );
        let opened: String = email!(String)
            .decrypt_typed(back, &cipher)
            .expect(TenantId(42u64))
            .await
            .expect("the output should open");
        assert_eq!(opened, "ada@example.com");
    }

    #[tokio::test]
    async fn converts_into_the_error_of_stack_encrypt_with_the_question_mark() {
        let (cipher, _) = recording_cipher().await;
        let output = ada_with(&cipher, list![], list![TenantId(42u64)]).await;

        /// A function whose errors are Stack Encrypt's.
        fn contact_of(
            output: Encrypted<String, HNil, HList![TenantId<u64>]>,
        ) -> Result<Contact, stack_encrypt::Error> {
            Ok(output.read(ContactVisitor::<String>::new())?)
        }

        let refused = contact_of(output);

        assert!(
            matches!(
                &refused,
                Err(stack_encrypt::Error::Other(inner)) if matches!(
                    inner.downcast_ref::<TranscodeError>(),
                    Some(TranscodeError::TermMissing { field: "hm" })
                )
            ),
            "the refusal should be kept inside Stack Encrypt's error, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_sequence() {
        let (cipher, _) = recording_cipher().await;

        let refused = vec![ada(&cipher).await].read(ContactVisitor::<String>::new());

        assert!(
            matches!(refused, Err(TranscodeError::NotOneValue)),
            "a sequence should not build one contact, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_an_output_with_no_term_for_a_field() {
        let (cipher, _) = recording_cipher().await;

        let refused = ada_with(&cipher, list![], list![TenantId(42u64)])
            .await
            .read(ContactVisitor::<String>::new());

        assert!(
            matches!(refused, Err(TranscodeError::TermMissing { field: "hm" })),
            "an output with no term should name the field of the term, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_term_that_no_field_stores() {
        let (cipher, _) = recording_cipher().await;
        let (_, _, HCons(term, HNil), _) = ada(&cipher).await.into_parts();

        let refused = ada_with(&cipher, list![term.clone(), term], list![TenantId(42u64)])
            .await
            .read(ContactVisitor::<String>::new());

        assert!(
            matches!(
                refused,
                Err(TranscodeError::TermNotStored { term })
                    if term == std::any::type_name::<EqualityTerm>()
            ),
            "a second equality term should be refused, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_an_output_with_no_tenant() {
        let (cipher, _) = recording_cipher().await;
        let (_, _, terms, _) = ada(&cipher).await.into_parts();

        let refused = ada_with(&cipher, terms, list![])
            .await
            .read(ContactVisitor::<String>::new());

        assert!(
            matches!(
                refused,
                Err(TranscodeError::LabelMissing { key: "tenant_id" })
            ),
            "a contact stores a tenant, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_label_that_no_field_stores() {
        let (cipher, _) = recording_cipher().await;
        let (_, _, terms, _) = ada(&cipher).await.into_parts();

        let refused = ada_with(&cipher, terms, list![TenantId(42u64), UniqueId(7u64)])
            .await
            .read(ContactVisitor::<String>::new());

        assert!(
            matches!(
                refused,
                Err(TranscodeError::LabelNotStored { key: "unique_id" })
            ),
            "a contact has no field for a unique id, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_an_output_with_no_path() {
        let (cipher, _) = recording_cipher().await;
        let output: Encrypted<String, HList![EqualityTerm], HList![TenantId<u64>]> = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("email"))
            .partition(label(given::<TenantId<u64>>()))
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .with_partition(TenantId(42u64))
            .await
            .expect("the typed call should seal the value");

        let refused = output.read(ContactVisitor::<String>::new());

        assert!(
            matches!(refused, Err(TranscodeError::PathMissing)),
            "a segment that is not a label gives no path, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_an_output_with_a_path_for_a_struct_with_no_path_field() {
        let (cipher, _) = recording_cipher().await;
        let output: Encrypted<i32, HList![OpeTerm<i32>], HNil> = ciphertext()
            .of::<i32>()
            .index(ope::<i32>())
            .path(label(segment!("age")))
            .encrypt(7i32, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let refused = output.read(AgeVisitor::<i32>::new());

        assert!(
            matches!(refused, Err(TranscodeError::PathNotStored)),
            "an age has no field for a path, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn refuses_the_sealed_value_of_another_width_on_the_way_back() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let age: Age = ciphertext()
            .of::<i32>()
            .index(ope::<i32>())
            .path(segment!("age"))
            .encrypt(7i32, &keyset)
            .typed()
            .await
            .expect("the typed call should seal the value")
            .transcode()
            .expect("the output should build the stored age");
        let wide: Encrypted<i64, HList![OpeTerm<i64>], HNil> = ciphertext()
            .of::<i64>()
            .index(ope::<i64>())
            .path(segment!("age"))
            .encrypt(7i64, &keyset)
            .typed()
            .await
            .expect("the typed call should seal the value");
        let (wide_sealed, _, _, _) = wide.into_parts();
        let swapped = Age {
            sealed: wide_sealed.into_leaf(),
            ..age
        };

        let refused: Result<IntegerOrdOutput, _> = swapped.into_output();

        assert!(
            matches!(refused, Err(TranscodeError::SealedValueRefused(_))),
            "the sealed value of an i64 should be refused for an i32, got: {refused:?}"
        );
    }

    #[tokio::test]
    async fn keeps_the_error_of_a_field_type_as_the_source() {
        let (cipher, _) = recording_cipher().await;
        let contact: Contact = ada(&cipher)
            .await
            .transcode()
            .expect("the output should build the stored contact");
        let broken = Contact {
            hm: HexTerm("not hex".to_owned()),
            ..contact
        };

        let refused: Result<EmailOutput<String>, _> = broken.into_output();

        let error = refused.expect_err("text that is not hex should be refused");
        assert!(
            matches!(error, TranscodeError::Field(_)),
            "the error of the field type should be kept, got: {error:?}"
        );
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some(NotATerm.to_string()),
            "the error of the field type should be the source"
        );
    }
}
