//! The [`Encrypts`] trait.

use recipher_aead::plaintext::{Location, Sink as _, SourceError, Step};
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
/// | [`json_tree()`](crate::encrypt::json_tree()) | A `serde_json::Value`, a [`JsonPlaintext`](crate::index::json::JsonPlaintext), or a struct or a map inside [`AsJson`](crate::AsJson). Each can be in an `Option` | `DocumentValue` |
/// | `a` with a path, a partition or a bind | What `a` encrypts | |
/// | [`a.index(i)`](crate::encrypt::Declaration::index) | What both `a` and the index `i` take | |
/// | [`equality()`](crate::encrypt::equality()), a term alone | One scalar, or an `Option` of one | [`ScalarOrNull`](recipher_aead::ScalarOrNull) |
/// | [`ore::<T>()`](crate::encrypt::ore()), [`ope::<T>()`](crate::encrypt::ope()), or [`ore_block::<T>()`](crate::encrypt::ore_block()), a term alone | A `T`, or a reference to one. An index of `String` takes a `&str` too | [`OrderValue`](crate::encrypt::OrderValue), for `T` |
/// | [`a.query::<Op>()`](crate::encrypt::Declaration::query) of the equality index | A value of the plaintext that `a` states, or a borrow of one, that a field reference's query takes. With no stated plaintext, any value that a field reference's query takes | [`QueryInput`](crate::field_reference::QueryInput) and [`ValueOf`](crate::encrypt::ValueOf) |
/// | [`a.query::<Op>()`](crate::encrypt::Declaration::query) of an order index of `T` | A `T`. A reference to a `T` that can be copied, or a `&str` for `String` | |
/// | [`a.query::<op::Between>()`](crate::encrypt::Declaration::query) | A pair of two bounds, each as for a query of one value | [`QueryInput`](crate::field_reference::QueryInput), for each bound |
/// | [`a.query::<op::Matches>()`](crate::encrypt::Declaration::query) of the match index | Text: a `String`, a `&str`, or a `&String` | `MatchText` |
/// | [`a.query::<Op>()`](crate::encrypt::Declaration::query) of a JSON tree, a [`JsonTreeQuery`](crate::encrypt::JsonTreeQuery) | A document for containment. A path and a value for a query at a path, such as `("$.age", 30)` | `JsonTreeQueryValue`, for `Op` |
/// | A dynamic declaration | A value of any shape. A ciphertext in the data refuses a value that is not a scalar or a null, when the code runs. A passthrough in the data takes every shape, or the scalar that it states. A sequence in the data refuses a value that is not a sequence. A record in the data refuses a value that is not a map | [`Encrypt`](crate::Encrypt) |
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
    /// the sink refuses the value for. A refusal for a reason has the
    /// location of the refused value: each field and each element from the
    /// root. For a [`sequence()`](crate::encrypt::sequence()), the first
    /// step of the location is the row that the walk stopped in. A
    /// declaration that is refused itself, such as a record whose fields
    /// repeat a name, is refused before the walk. The value is then wiped,
    /// as a walk wipes it.
    #[doc(hidden)]
    fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError>;
}

/// The error that [`Encrypts::stage`] returns.
///
/// The refusal of a walk, and whether the walk read a batch. Or the
/// refusal of the declaration itself, before the walk.
///
/// It is `pub` because that hidden method returns it.
/// Its module is visible only in this crate. So code outside this crate
/// cannot name `StageError`.
#[derive(Debug)]
pub struct StageError(Refused);

/// The error inside a [`StageError`]: why a value was not staged.
#[derive(Debug)]
enum Refused {
    /// The walk refused the value. When the walk read a batch, the first
    /// step of the location of a refusal is the row.
    Walk { error: WalkError, batch: bool },
    /// The declaration was refused before the value was walked, such as a
    /// record whose fields repeat a name.
    Declaration(refusal::Error),
}

impl StageError {
    /// The refusal `error`, of a walk that read no batch.
    pub(crate) fn of(error: WalkError) -> Self {
        Self(Refused::Walk {
            error,
            batch: false,
        })
    }

    /// The refusal `error`, of a walk that read a batch. The first step of
    /// the location of a refusal is the row.
    pub(crate) fn of_batch(error: WalkError) -> Self {
        Self(Refused::Walk { error, batch: true })
    }

    /// The refusal of the declaration, before any walk: `error`.
    pub(crate) fn of_declaration(error: refusal::Error) -> Self {
        Self(Refused::Declaration(error))
    }
}

/// The reason of the crate's refusal for a reason of a walk: the reason
/// that a record described as data gives for the same value.
///
/// | The reason of the walk | The reason |
/// |---|---|
/// | [`DuplicateKey`](Unencryptable::DuplicateKey) | [`RepeatedKey`](Reason::RepeatedKey) |
/// | [`UnknownKey`](Unencryptable::UnknownKey) | [`UnknownField`](Reason::UnknownField) |
/// | [`MissingKey`](Unencryptable::MissingKey) | [`FieldMissing`](Reason::FieldMissing) |
/// | [`NotAMap`](Unencryptable::NotAMap) | [`NotAnObject`](Reason::NotAnObject) |
/// | [`NotASequence`](Unencryptable::NotASequence) | [`NotAnArray`](Reason::NotAnArray) |
/// | [`NotAScalar`](Unencryptable::NotAScalar) | [`NotAScalar`](Reason::NotAScalar) |
/// | [`WrongType`](Unencryptable::WrongType) | [`FieldType`](Reason::FieldType) |
/// | [`Undefined`](Unencryptable::Undefined) | [`Undefined`](Reason::Undefined) |
/// | Any other | [`Unframeable`](Reason::Unframeable) |
impl From<Unencryptable> for Reason {
    fn from(reason: Unencryptable) -> Self {
        match reason {
            Unencryptable::DuplicateKey => Reason::RepeatedKey,
            Unencryptable::UnknownKey => Reason::UnknownField,
            Unencryptable::MissingKey => Reason::FieldMissing,
            Unencryptable::NotAMap => Reason::NotAnObject,
            Unencryptable::NotASequence => Reason::NotAnArray,
            Unencryptable::NotAScalar => Reason::NotAScalar,
            Unencryptable::WrongType => Reason::FieldType,
            Unencryptable::Undefined => Reason::Undefined,
            _ => Reason::Unframeable,
        }
    }
}

/// Where a walk refused a value: the location, and the row of a batch.
struct Located {
    /// Each field and each element from the root, or from inside the row.
    location: Location,
    /// The row of a batch, counted from 0.
    row: Option<usize>,
}

impl Located {
    /// The location of a refusal at `walked`, the location in what the walk
    /// read. When the walk read a batch, the first step of `walked` is the
    /// row, and the location starts after it.
    fn of(walked: Location, batch: bool) -> Self {
        let mut location = Vec::from(walked);
        let row = match location.first() {
            Some(&Step::Index(row)) if batch => {
                // The first step is the row, and not a step of the location.
                drop(location.remove(0));
                Some(row)
            }
            _ => None,
        };
        Self {
            location: Location::new(location),
            row,
        }
    }
}

/// The refusal of a walk, as the refusal that a record described as data
/// gives for the same value.
///
/// A refusal names the location of the refused value: each field and each
/// element from the root. When the walk read a batch, the first step of
/// the location is the row, and the location starts after it.
///
/// | The error of the walk | The refusal |
/// |---|---|
/// | A refusal for a reason | [`Source`](refusal::Error::Source), with the reason |
/// | An index's [`TermError`] ([`TermError::into_walk_error`]) | [`IndexRefused`](refusal::Error::IndexRefused), with the `TermError` |
/// | Any other error of the source | [`SourceFailed`](refusal::Error::SourceFailed) |
///
/// A value's own error names no location and no row. That error comes from
/// the value, and does not pass the sinks that name a location.
///
/// Hidden from the docs: code outside this crate cannot name
/// `StageError`.
#[doc(hidden)]
impl From<StageError> for refusal::Error {
    fn from(StageError(refused): StageError) -> Self {
        let (error, batch) = match refused {
            Refused::Walk { error, batch } => (error, batch),
            Refused::Declaration(refused) => return refused,
        };
        match error {
            EncryptError::Source(cause) => match cause.downcast::<TermError>() {
                Ok((term, path)) => {
                    let Located { location, row } = Located::of(path, batch);
                    refusal::Error::IndexRefused {
                        location,
                        row,
                        cause: term,
                    }
                }
                // The refusal keeps the cause, path and all, and names its
                // location beside it.
                Err(cause) => {
                    let Located { location, row } = Located::of(cause.location().clone(), batch);
                    refusal::Error::SourceFailed {
                        location,
                        row,
                        cause,
                    }
                }
            },
            EncryptError::Shape(shape) => {
                let reason = shape.reason().into();
                let Located { location, row } = Located::of(shape.into_location(), batch);
                refusal::Error::Source {
                    location,
                    row,
                    reason,
                    found: None,
                }
            }
            // A walk uses no cipher. So a walk does not give this error.
            EncryptError::Cipher(Unspecified) => refusal::Error::Cipher(Error::Aead),
        }
    }
}

/// The refusal of a walk, as the crate's error: the refusal that a record
/// described as data gives for the same value. So an index's refusal is an
/// [`Error::Input`] that names the location of the value.
///
/// Hidden from the docs: code outside this crate cannot name
/// `StageError`.
#[doc(hidden)]
impl From<StageError> for Error {
    fn from(refused: StageError) -> Self {
        refusal::Error::from(refused).into()
    }
}

impl TermError {
    /// This refusal of a value by an index, as the error that stops the
    /// walk of the value. On its way out, each field and each element puts
    /// its step in front of the location of the error.
    pub(crate) fn into_walk_error(self) -> WalkError {
        EncryptError::Source(SourceError::new(self))
    }
}

/// Walks `value` into the checked sink of `declaration`, and returns what
/// the sink staged.
///
/// Call this function from an impl of [`Encrypts`] that takes a value of
/// any shape, such as the impl for a dynamic declaration. The checked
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

#[cfg(test)]
mod tests {
    use super::*;
    use recipher_aead::Refusal;

    mod given_the_refusal_of_a_value_of_a_type_that_the_sink_does_not_take {
        use super::*;

        #[test]
        fn gives_the_reason_field_type_at_the_place_of_the_value() {
            let location = Location::new(vec![Step::Key("born".to_owned())]);
            let walk = EncryptError::Shape(Refusal::new(Unencryptable::WrongType, location));

            let refused = refusal::Error::from(StageError::of(walk));

            assert_eq!(
                (refused.reason(), refused.location().cloned()),
                (
                    Some(Reason::FieldType),
                    Some(Location::new(vec![Step::Key("born".to_owned())]))
                ),
                "a value of a type that the sink does not take should be refused as the wrong type of its field"
            );
        }
    }
}
