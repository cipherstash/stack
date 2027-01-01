//! A stored struct that has both halves of the derives: a struct with
//! `#[stash(error = StoredError)]` and a field marked
//! `#[stash(context_field)]`.
//!
//! The older target builds the struct with `encrypt_into_with_context`, and
//! opens it with `decrypt_from_with_context`. A declaration builds it with
//! `transcode`, and opens it with `decrypt_typed` after `into_output`. An EQL
//! type has the same attributes.
//!
//! The struct derives both names. `EncryptTarget` writes the encrypt code of
//! the older half, and both ways of the typed half. `DecryptSource` writes
//! the decrypt code of the older half.
//!
//! For one keyset, value, and column, the two give the same `i` and the same
//! `hm`. A sealed value has a new nonce each time, so the bytes of `c` are not
//! compared. Each one opens the `c` of the other instead.

mod common;

use std::collections::BTreeMap;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::context::label;
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::{
    EncryptedFrom, LabelValueError, Nothing, StoredLabels, VisitorError,
};
use stack_encrypt::output::{
    DeserializeLabel, Encrypted, HList, HNil, IntoOutput as _, Label, Path, Reader as _,
    UnsupportedShape,
};
use stack_encrypt::target::{DecryptSource, EncryptTarget};
use stack_encrypt::{
    segment, ContextPiece, DecryptFrom as _, Describe, Description, EncryptInto as _, IntoContext,
    MaybeEmpty, NonEmpty, SealedValue, SealedValueError, StackCipher,
};

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

/// The value that each test seals.
const EMAIL: &str = "ada@example.com";

/// A column: a table and a column name. The older target takes it as the
/// context of the value. A declaration gives it as the labelled path.
#[derive(Debug, Clone, PartialEq)]
struct Column {
    table: String,
    name: String,
}

impl Describe for Column {
    fn describe(&self) -> Description {
        Description::text(self.table.as_str()).then_text(self.name.as_str())
    }
}

impl<'a> IntoContext<'a> for Column {
    fn into_context(self) -> ContextPiece<'a> {
        self.to_context()
    }
}

impl MaybeEmpty for Column {
    fn is_empty(&self) -> bool {
        self.table.is_empty() || self.name.is_empty()
    }
}

/// A path of two segments is stored as a table and a column name.
impl<T> EncryptedFrom<T> for Column {
    type Component = Path;
    type Error = StoredError;

    fn from_component(path: Path) -> Result<Self, StoredError> {
        match path.segments() {
            [table, name] => Ok(Column {
                table: table.as_str().to_owned(),
                name: name.as_str().to_owned(),
            }),
            segments => Err(StoredError(format!(
                "a column is a path of two segments, not {}",
                segments.len()
            ))),
        }
    }

    fn try_into_component(self) -> Result<Path, StoredError> {
        Path::from_texts([self.table, self.name]).map_err(|error| StoredError(error.to_string()))
    }
}

/// The column `users`, `email`.
fn users_email() -> NonEmpty<Column> {
    NonEmpty::new(Column {
        table: "users".to_owned(),
        name: "email".to_owned(),
    })
    .expect("the column has a table and a name")
}

/// Why a stored email is not built, or not read back.
#[derive(Debug)]
struct StoredError(String);

impl std::fmt::Display for StoredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl VisitorError for StoredError {
    fn path_missing() -> Self {
        Self("the output has no path".to_owned())
    }
    fn path_not_stored() -> Self {
        Self("the column stores no path".to_owned())
    }
    fn ciphertext_missing() -> Self {
        Self("the output has no sealed value".to_owned())
    }
    fn term_missing(field: &'static str) -> Self {
        Self(format!("the output has no term for `{field}`"))
    }
    fn term_not_stored(term: &'static str) -> Self {
        Self(format!("the column stores no term of the type `{term}`"))
    }
    fn label_missing(key: &'static str) -> Self {
        Self(format!("the column has no label `{key}`"))
    }
    fn label_not_stored(key: &'static str) -> Self {
        Self(format!("the column stores no label `{key}`"))
    }
}

impl From<UnsupportedShape> for StoredError {
    fn from(error: UnsupportedShape) -> Self {
        Self(error.to_string())
    }
}

impl From<core::convert::Infallible> for StoredError {
    fn from(never: core::convert::Infallible) -> Self {
        match never {}
    }
}

impl From<LabelValueError> for StoredError {
    fn from(error: LabelValueError) -> Self {
        Self(error.to_string())
    }
}

impl From<SealedValueError> for StoredError {
    fn from(error: SealedValueError) -> Self {
        Self(error.to_string())
    }
}

/// Each label as the JSON of its value, under its key.
#[derive(Debug, Clone, Default, PartialEq)]
struct Labels(BTreeMap<&'static str, serde_json::Value>);

impl StoredLabels for Labels {
    type Error = StoredError;

    fn with_label<LABEL>(mut self, label: &LABEL) -> Result<Self, StoredError>
    where
        LABEL: Label,
    {
        let value = serde_json::to_value(label.value())
            .map_err(|_| StoredError::from(LabelValueError::new(LABEL::KEY)))?;
        match self.0.insert(LABEL::KEY, value) {
            Some(_) => Err(StoredError::label_not_stored(LABEL::KEY)),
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
            .ok_or_else(|| StoredError::label_missing(LABEL::KEY))?;
        LABEL::deserialize_label(value)
            .map_err(|_| StoredError::from(LabelValueError::new(LABEL::KEY)))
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

/// The version of the stored form, as an EQL type has it. The older half
/// builds it with `#[stash(default)]`. The typed half reads no `default` on
/// a struct with both halves, so the type stores no encrypted component.
#[derive(Debug, Default, PartialEq)]
struct Version(u8);

impl<T> EncryptedFrom<T> for Version {
    type Component = Nothing;
    type Error = core::convert::Infallible;

    fn from_component(_: Nothing) -> Result<Self, Self::Error> {
        Ok(Version::default())
    }

    fn try_into_component(self) -> Result<Nothing, Self::Error> {
        Ok(Nothing)
    }
}

/// An email column with the attributes of both halves, as an EQL type has
/// them.
#[derive(EncryptTarget, DecryptSource)]
#[stash(plaintext = String)]
#[stash(error = StoredError)]
struct EmailColumn {
    #[stash(default)]
    v: Version,
    #[stash(context_field)]
    i: Column,
    c: SealedValue,
    hm: EqualityTerm,
    #[stash(default)]
    l: Labels,
}

/// The declaration of the column `users`, `email`: a ciphertext with an
/// equality index. Each segment of the path is a label.
macro_rules! email {
    () => {
        ciphertext()
            .of::<String>()
            .index(equality())
            .path(label(segment!("users")))
            .path(label(segment!("email")))
    };
}

/// The output of [`email!`].
type EmailOutput = Encrypted<String, HList![EqualityTerm], HNil>;

/// [`EMAIL`], stored by [`email!`].
async fn declared(cipher: &Cipher) -> EmailColumn {
    email!()
        .encrypt(EMAIL, &cipher.default_keyset())
        .typed()
        .await
        .expect("the declaration should seal the value")
        .transcode()
        .expect("the output should build the email column")
}

/// [`EMAIL`], as the older target stores it in the column `users`, `email`.
async fn older(cipher: &Cipher) -> EmailColumn {
    EMAIL
        .to_owned()
        .encrypt_into_with_context(&cipher.default_keyset(), users_email())
        .await
        .expect("the older target should seal the value")
}

mod given_a_struct_with_both_halves {
    use super::*;

    #[tokio::test]
    async fn the_declaration_builds_the_v_the_i_and_the_hm_of_the_older_target() {
        let (cipher, _) = recording_cipher().await;

        let declared = declared(&cipher).await;
        let older = older(&cipher).await;

        assert_eq!(declared.v, older.v, "the two should have one `v`");
        assert_eq!(declared.i, older.i, "the two should have one `i`");
        assert_eq!(declared.hm, older.hm, "the two should have one `hm`");
        assert_eq!(
            (declared.l, older.l),
            (Labels::default(), Labels::default()),
            "neither should store a label"
        );
    }

    #[tokio::test]
    async fn the_older_target_opens_the_c_of_the_declaration() {
        let (cipher, _) = recording_cipher().await;
        let declared = declared(&cipher).await;

        let opened =
            String::decrypt_from_with_context(declared, cipher.default_keyset(), users_email())
                .await
                .expect("the older target should open the value of the declaration");

        assert_eq!(opened, EMAIL, "the value should open to the sealed email");
    }

    #[tokio::test]
    async fn the_declaration_opens_the_c_of_the_older_target() {
        let (cipher, _) = recording_cipher().await;
        let older = older(&cipher).await;

        let output: EmailOutput = older
            .into_output()
            .expect("the email column should give back its output");
        let opened: String = email!()
            .decrypt_typed(output, &cipher)
            .await
            .expect("the declaration should open the value of the older target");

        assert_eq!(opened, EMAIL, "the value should open to the sealed email");
    }
}
