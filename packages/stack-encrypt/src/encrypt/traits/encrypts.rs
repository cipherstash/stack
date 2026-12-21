//! The [`Encrypts`] trait.

use recipher_aead::plaintext::{Sink as _, SourceError, Step};
use recipher_aead::{EncryptError, Unencryptable};

use crate::encrypt::{EncryptFold, WalkError};
use crate::error::refusal::{self, Reason};
use crate::index::TermError;
use crate::{Error, Unspecified};

/// A declaration that encrypts a value of the type `V`: the value has the
/// shape that the declaration takes.
///
/// This trait is the bound of
/// [`encrypt`](super::EncryptionDeclaration::encrypt), for the type of the
/// value. So a value of another shape does not compile, and the text of
/// the trait is what the compiler says.
///
/// | Declaration | It encrypts | The trait of the value |
/// |---|---|---|
/// | [`ciphertext()`](crate::encrypt::ciphertext) | One scalar, or an `Option` of one | [`ScalarOrNull`](recipher_aead::ScalarOrNull) |
/// | [`passthrough()`](crate::encrypt::passthrough) | A value of any shape | [`Encrypt`](crate::Encrypt) |
/// | A [`record()`](crate::encrypt::record()) with a field | A struct with named fields, or a map | [`EncryptMap`](recipher_aead::EncryptMap) |
/// | [`sequence().each(a)`](crate::encrypt::sequence()) | A sequence, such as a `Vec` | [`EncryptSeq`](recipher_aead::EncryptSeq) |
/// | `a` with a path, a partition or a bind | What `a` encrypts | |
/// | [`a.index(i)`](crate::encrypt::Declaration::index) | What both `a` and the index `i` take | |
/// | [`equality()`](crate::encrypt::equality()), a term alone | One scalar, or an `Option` of one | [`ScalarOrNull`](recipher_aead::ScalarOrNull) |
/// | [`ore::<T>()`](crate::encrypt::ore()), [`ope::<T>()`](crate::encrypt::ope()), or [`ore_block::<T>()`](crate::encrypt::ore_block()), a term alone | A `T`, or a reference to one. An index of `String` takes a `&str` too | [`OrderValue`](crate::encrypt::OrderValue), for `T` |
/// | [`a.query::<Op>()`](crate::encrypt::Declaration::query) of the equality index | What a field reference's query takes, of a type that the index answers `Op` for | [`QueryInput`](crate::field_reference::QueryInput) |
/// | [`a.query::<Op>()`](crate::encrypt::Declaration::query) of an order index of `T` | A `T`. A reference to a `T` that can be copied, or a `&str` for `String` | |
/// | [`a.query::<op::Between>()`](crate::encrypt::Declaration::query) | A pair of two bounds, each as for a query of one value | [`QueryInput`](crate::field_reference::QueryInput), for each bound |
/// | A declaration that is data | A value of any shape. A ciphertext in the data refuses a value that is not a scalar or a null, when the code runs | [`Encrypt`](crate::Encrypt) |
///
/// A struct is not one scalar, so a ciphertext does not encrypt it:
///
/// ```compile_fail,E0277
/// use std::collections::BTreeMap;
///
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, KeysetCipher};
///
/// fn seal<K>(user: BTreeMap<String, String>, keyset: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let call = ciphertext().path(segment!("users")).encrypt(user, keyset);
/// }
/// ```
///
/// A record encrypts it:
///
/// ```
/// use std::collections::BTreeMap;
///
/// use stack_encrypt::encrypt::{
///     ciphertext, record, Declaration as _, EncryptionDeclaration as _, RecordDeclaration as _,
/// };
/// use stack_encrypt::{segment, KeysetCipher};
///
/// fn seal<K>(user: BTreeMap<String, String>, keyset: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let call = record()
///         .path(segment!("users"))
///         .field("email", ciphertext().path(segment!("email")))
///         .encrypt(user, keyset);
/// #   let _ = call;
/// }
/// ```
///
/// The compiler checks the value that is given to `encrypt`. It does not
/// check the value of each field of a record: a record joins its fields to
/// the entries of the value by name, when the code runs. The compiler does
/// not check the value of each element of a sequence either.
///
/// # A derived newtype
///
/// A newtype that derives [`Encrypt`](crate::Encrypt), such as
/// `struct Email(String)`, has the shape of the type inside it. So
/// `ciphertext()` encrypts an `Email`, because a `String` is one scalar. A
/// sequence encrypts `struct Tags(Vec<String>)`, and a record encrypts a
/// newtype over a struct. The developer writes the derive and nothing else.
/// The newtype adds nothing to what is stored: the value is stored as the
/// type inside it is.
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, sequence, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, Decrypt, Encrypt, StackCipher};
/// use vitaminc_protected::OpaqueDebug;
/// use zeroize::Zeroize;
///
/// /// An email address, stored as the text inside it. `OpaqueDebug` hides
/// /// the address when the value is printed.
/// #[derive(Encrypt, Decrypt, Zeroize, OpaqueDebug, PartialEq)]
/// struct Email(String);
///
/// /// The tags of a user, stored as a sequence.
/// #[derive(Encrypt, Decrypt, Zeroize, OpaqueDebug, PartialEq)]
/// struct Tags(Vec<String>);
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
/// let email = || ciphertext().path(segment!("users")).path(segment!("email"));
/// let tag = || ciphertext().path(segment!("users")).path(segment!("tags"));
///
/// let stored = email().encrypt(Email("ada@example.com".into()), &keyset).await?;
/// let opened: Email = email().decrypt(stored, &cipher).await?;
/// assert_eq!(opened, Email("ada@example.com".into()));
///
/// let tags = Tags(vec!["admin".into(), "staff".into()]);
/// let stored = sequence().each(tag()).encrypt(tags, &keyset).await?;
/// let opened: Tags = sequence().each(tag()).decrypt(stored, &cipher).await?;
/// assert_eq!(opened, Tags(vec!["admin".into(), "staff".into()]));
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// A declaration refuses a newtype whose inner type has another shape, as
/// it refuses the inner type. `ciphertext()` refuses a `Tags`:
///
/// ```compile_fail,E0277
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, Encrypt, KeysetCipher};
///
/// #[derive(Encrypt)]
/// struct Tags(Vec<String>);
///
/// fn seal<K>(tags: Tags, keyset: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let call = ciphertext().path(segment!("users")).encrypt(tags, keyset);
/// }
/// ```
///
/// A newtype over an `Option`, such as `struct Nickname(Option<String>)`,
/// is the one exception. `ciphertext()` refuses it, although it takes an
/// `Option<String>`. Rust cannot tell a blanket impl of
/// [`ScalarOrNull`](recipher_aead::ScalarOrNull) for such a newtype apart
/// from the impl for every `Scalar`. So `recipher-aead` has no such impl.
/// Write the `Option` outside the newtype: `ciphertext()` encrypts an
/// `Option<Nickname>`, with `struct Nickname(String)`. That value is stored
/// as the same value. A field of a record and `passthrough()` still take
/// the newtype over an `Option`, and `ciphertext()` still decrypts into
/// it.
///
/// The derive writes an impl of
/// [`Transparent`](recipher_aead::Transparent) for a newtype. That impl
/// names the type inside, and `recipher-aead` gives the newtype the shape
/// of that type. So a newtype that derives `Encrypt` needs no impl of
/// [`Scalar`](recipher_aead::Scalar), [`EncryptSeq`](recipher_aead::EncryptSeq),
/// or [`EncryptMap`](recipher_aead::EncryptMap) written by hand. Such an
/// impl can conflict with a blanket impl (E0119). Change it only when the
/// compiler reports E0119.
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not encrypt a `{V}`",
    label = "this value has a shape that the declaration does not take",
    note = "`ciphertext()` encrypts one scalar, or an `Option` of one. A newtype over an `Option` \
            is neither: put the `Option` outside, as `Option<Nickname>` with \
            `struct Nickname(String)`",
    note = "a record encrypts a struct with named fields, or a map",
    note = "a sequence encrypts a sequence, such as a `Vec`",
    note = "`passthrough()` takes a value of any shape"
)]
pub trait Encrypts<V>: EncryptFold {
    /// Walk `value` into the sink of this declaration, and return what the
    /// sink staged.
    ///
    /// Only [`encrypt`](super::EncryptionDeclaration::encrypt) and an
    /// adapter call this method. Only this crate implements the trait. So
    /// the method is hidden from the docs, and code outside this crate
    /// cannot name its error.
    ///
    /// # Errors
    ///
    /// The refusal of the walk: the value's own error, or the reason that
    /// the sink refuses the value for. For a
    /// [`sequence()`](crate::encrypt::sequence()), the refusal has the row
    /// that the walk stopped in. A declaration that is refused itself, such
    /// as a record whose fields repeat a name, is refused before the walk.
    /// The value is then wiped, as a walk wipes it.
    #[doc(hidden)]
    fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError>;
}

/// The error that [`Encrypts::stage`] returns.
///
/// The refusal of a walk, and the row of a batch that the walk stopped in.
/// Or the refusal of the declaration itself, before the walk.
///
/// It is `pub` because that hidden method returns it.
/// Its module is visible only in this crate. So code outside this crate
/// cannot name `StageError`.
#[derive(Debug)]
pub struct StageError(Refused);

/// The error inside a [`StageError`]: why a value was not staged.
#[derive(Debug)]
enum Refused {
    /// The walk refused the value, in `row` of a batch, or in none.
    Walk {
        error: WalkError,
        row: Option<usize>,
    },
    /// The declaration was refused before the value was walked, such as a
    /// record whose fields repeat a name.
    Declaration(refusal::Error),
}

impl StageError {
    /// The refusal `error`, in no row.
    pub(crate) fn of(error: WalkError) -> Self {
        Self(Refused::Walk { error, row: None })
    }

    /// The refusal of the declaration, before any walk: `error`.
    pub(crate) fn of_declaration(error: refusal::Error) -> Self {
        Self(Refused::Declaration(error))
    }

    /// This refusal, in `row`. The rows are counted from 0. A refusal of
    /// the declaration is in no row, and stays so.
    pub(crate) fn in_row(self, row: Option<usize>) -> Self {
        match self.0 {
            Refused::Walk { error, .. } => Self(Refused::Walk { error, row }),
            declaration @ Refused::Declaration(_) => Self(declaration),
        }
    }
}

/// The refusal of a walk, as the refusal that a record described as data
/// gives for the same value.
///
/// A refusal of a record names the field that it is about: an entry that
/// no field takes, or a field that the value lacks.
///
/// When the walk refused the value for its shape, the refusal names the
/// row that the walk stopped in. A value's own error names no row, because
/// the value can fail between two rows.
///
/// Hidden from the docs: code outside this crate cannot name
/// `StageError`.
#[doc(hidden)]
impl From<StageError> for refusal::Error {
    fn from(StageError(refused): StageError) -> Self {
        let (error, row) = match refused {
            Refused::Walk { error, row } => (error, row),
            Refused::Declaration(refused) => return refused,
        };
        match error {
            EncryptError::Source(cause) => refusal::Error::SourceFailed {
                place: Default::default(),
                row: None,
                cause,
            },
            EncryptError::Shape(shape) => {
                let (reason, names_a_field) = match shape.reason() {
                    Unencryptable::DuplicateKey => (Reason::RepeatedKey, false),
                    Unencryptable::UnknownKey => (Reason::UnknownField, true),
                    Unencryptable::MissingKey => (Reason::FieldMissing, true),
                    // A record, a sequence, and a ciphertext do not know the
                    // name of a field. `InField` adds the name when the whole
                    // value of a field has the wrong shape or the wrong type.
                    Unencryptable::NotAMap => (Reason::NotAnObject, true),
                    Unencryptable::NotASequence => (Reason::NotAnArray, true),
                    Unencryptable::NotAScalar => (Reason::NotAScalar, true),
                    // An index that takes values of some types only.
                    Unencryptable::WrongType => (Reason::FieldType, true),
                    _ => (Reason::Unframeable, false),
                };
                let refused = refusal::Error::bad_source(reason);
                let refused = match shape.path().steps().last() {
                    Some(Step::Key(field)) if names_a_field => refused.in_field(field),
                    _ => refused,
                };
                match row {
                    Some(row) => refused.in_row(row),
                    None => refused,
                }
            }
            // A walk uses no cipher. So a walk does not give this error.
            EncryptError::Cipher(Unspecified) => refusal::Error::Cipher(Error::Aead),
        }
    }
}

/// The refusal of a walk, as the crate's error: the refusal that a record
/// described as data gives for the same value. An index that refused a
/// value stops the walk with its [`TermError`] ([`TermError::into_walk_error`]).
/// That refusal is the [`Error::Term`] that it holds.
///
/// Hidden from the docs: code outside this crate cannot name
/// `StageError`.
#[doc(hidden)]
impl From<StageError> for Error {
    fn from(refused: StageError) -> Self {
        let refused = match refused.0 {
            Refused::Walk {
                error: EncryptError::Source(cause),
                row,
            } => match cause.downcast::<TermError>() {
                Ok(term) => return Error::Term(term),
                Err(cause) => Refused::Walk {
                    error: EncryptError::Source(cause),
                    row,
                },
            },
            refused => refused,
        };
        refusal::Error::from(StageError(refused)).into()
    }
}

impl TermError {
    /// This refusal of a value by an index, as the error that stops the
    /// walk of the value. The crate's error for the walk is this refusal.
    pub(crate) fn into_walk_error(self) -> WalkError {
        EncryptError::Source(SourceError::new(self))
    }
}

/// Walks `value` into the checked sink of `declaration`, and returns what
/// the sink staged.
///
/// Call this function from an impl of [`Encrypts`] that takes a value of
/// any shape, such as the impl for a declaration that is data. The checked
/// sink accepts every shape. When the sink of
/// `declaration` takes one shape only, the checked sink refuses each other
/// shape when the code runs. When the sink takes every shape, the checked
/// sink refuses nothing.
pub(crate) fn stage_any_shape<D, V>(
    declaration: &D,
    value: V,
) -> Result<D::StagedPlaintext, StageError>
where
    D: EncryptFold,
    V: crate::Encrypt,
{
    value
        .visit(declaration.sink().checked())
        .map_err(StageError::of)
}
