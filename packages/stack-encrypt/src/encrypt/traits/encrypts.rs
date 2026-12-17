//! The [`Encrypts`] trait.

use recipher_aead::plaintext::Sink as _;

use crate::encrypt::{EncryptFold, WalkError};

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
/// | [`a.zip(b)`](crate::encrypt::Declaration::zip) | What both `a` and `b` encrypt | |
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
/// `#[derive(Encrypt)]` on a newtype, such as `struct Email(String)`,
/// writes an impl of `Encrypt` only. The derive writes no impl of
/// [`Scalar`](recipher_aead::Scalar) for the newtype. So `ciphertext()`
/// does not encrypt a derived newtype, though `ciphertext()` decrypts into
/// one. To encrypt the value, give `ciphertext()` the field inside the
/// newtype, or implement `Scalar` for the newtype by hand:
///
/// ```
/// use recipher_aead::plaintext::TakesScalar;
/// use recipher_aead::Scalar;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, Encrypt, KeysetCipher};
///
/// #[derive(Encrypt)]
/// struct Email(String);
///
/// // The derived `visit` walks the `String` inside, so `visit_scalar` does too.
/// impl Scalar for Email {
///     fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
///         self.0.visit_scalar(sink)
///     }
/// }
///
/// fn seal<K>(email: Email, keyset: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let call = ciphertext().path(segment!("users")).encrypt(email, keyset);
/// #   let _ = call;
/// }
/// ```
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not encrypt a `{V}`",
    label = "this value has a shape that the declaration does not take",
    note = "`ciphertext()` encrypts one scalar, or an `Option` of one",
    note = "a record encrypts a struct with named fields, or a map",
    note = "a sequence encrypts a sequence, such as a `Vec`",
    note = "`passthrough()` takes a value of any shape"
)]
pub trait Encrypts<V>: EncryptFold {
    /// Walk `value` into the sink of this declaration, which stages it in
    /// `staged`.
    ///
    /// Only [`encrypt`](super::EncryptionDeclaration::encrypt) and an
    /// adapter call this method.
    ///
    /// # Errors
    ///
    /// The refusal of the walk: the value's own error, or the reason that
    /// the sink refuses the value for.
    fn stage(&self, value: V, staged: &mut Self::StagedPlaintext) -> Result<(), WalkError>;
}

/// Walks `value` into the checked sink of `declaration`. The sink keeps
/// what it stages in `staged`.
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
    staged: &mut D::StagedPlaintext,
) -> Result<(), WalkError>
where
    D: EncryptFold,
    V: crate::Encrypt,
{
    // The walk's `Ok` value can borrow `declaration` and `staged`, so the
    // function drops that value here.
    value.visit(declaration.sink(staged).checked()).map(drop)
}
