//! The [`Encrypts`] trait.

use recipher_aead::plaintext::Sink as _;

use crate::__private::PrivateTrait;
use crate::encrypt::{EncryptFold, WalkError};
use crate::StackCipherText;

/// A declaration that encrypts a value of the type `V`: the value has the
/// shape that the declaration takes.
///
/// This trait is the bound of
/// [`encrypt`](super::EncryptionDeclaration::encrypt), for the type of the
/// value. So a value of another shape does not compile, and the text of
/// the trait is what the compiler says.
///
/// | Declaration | It encrypts | The trait of the value | [`Encrypted`](Self::Encrypted) |
/// |---|---|---|---|
/// | [`ciphertext()`](crate::encrypt::ciphertext) | One scalar, or an `Option` of one | [`ScalarOrNull`](recipher_aead::ScalarOrNull) | `StackCipherText`, or `Option<StackCipherText>` for an `Option` |
/// | [`passthrough()`](crate::encrypt::passthrough) | A value of any shape | [`Encrypt`](crate::Encrypt) | `StackCipherText` |
/// | A [`record()`](crate::encrypt::record()) with a field | A struct with named fields, or a map | [`EncryptMap`](recipher_aead::EncryptMap) | `StackCipherText` |
/// | [`sequence().each(a)`](crate::encrypt::sequence()) | A sequence, such as a `Vec` | [`EncryptSeq`](recipher_aead::EncryptSeq) | `StackCipherText` |
/// | `a` with a path, a partition or a bind | What `a` encrypts | | What `a` gives |
/// | [`a.index(i)`](crate::encrypt::Declaration::index) | What both `a` and the index `i` take | | What `a` gives |
/// | [`equality()`](crate::encrypt::equality()), a term alone | One scalar, or an `Option` of one | [`ScalarOrNull`](recipher_aead::ScalarOrNull) | `StackCipherText`, or `Option<StackCipherText>` for an `Option` |
/// | [`a.query::<Op>()`](crate::encrypt::Declaration::query) | What a field reference's query takes, of a type that the index answers `Op` for | [`QueryInput`](crate::field_reference::QueryInput) | What the index gives for the value |
/// | A declaration that is data | A value of any shape. A ciphertext in the data refuses a value that is not a scalar or a null, when the code runs | [`Encrypt`](crate::Encrypt) | `StackCipherText` |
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
    /// What [`encrypt`](super::EncryptionDeclaration::encrypt) gives for a
    /// value of the type `V`.
    ///
    /// The type is [`StackCipherText`] for a value that is always stored.
    /// For a value that can be a null, a ciphertext and an index give
    /// `Option<StackCipherText>`. The rule of `recipher-aead`
    /// ([`EncryptNull::SEALED_NULL`](crate::EncryptNull::SEALED_NULL)) says which
    /// nulls are sealed:
    ///
    /// | The value | `encrypt` gives |
    /// |---|---|
    /// | `Some` of any scalar | `Some`, the sealed value |
    /// | `None::<u32>`, or the `None` of another fixed-width type | `Some`, a typed null as long as a value |
    /// | `None::<bool>` | `Some`, the null leaf, as short as a bool |
    /// | `None::<String>`, or the `None` of bytes or a JSON document | `None`. Nothing is stored |
    ///
    /// AES-GCM keeps the length of the plaintext. A sealed null of text is
    /// shorter than any sealed text, so its length would show that the
    /// value is absent. So nothing is stored for it. A database column
    /// with no value stands for it, such as SQL `NULL`.
    ///
    /// A record gives `StackCipherText`. A field of the record whose value
    /// is such a null has no entry. A sequence gives `StackCipherText`
    /// too. An element whose value is such a null has no output.
    ///
    /// A passthrough and a declaration that is data give `StackCipherText`
    /// for every value, a null included. A passthrough keeps a null in the
    /// clear. A declaration that is data gives the empty map for a null
    /// that is not stored.
    ///
    /// The compiler makes the caller handle the `None`:
    ///
    /// ```
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::{segment, StackCipher};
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
    /// let phone = || ciphertext().path(segment!("users")).path(segment!("phone"));
    ///
    /// // A user with no phone number: nothing is stored.
    /// let stored = phone().encrypt(None::<String>, &keyset).await?;
    /// assert!(stored.is_none());
    ///
    /// // A user with one: the sealed value, which opens as the number.
    /// let stored = phone().encrypt(Some("+61 400 000 000"), &keyset).await?;
    /// let stored = stored.expect("a number is stored");
    /// let opened: Option<String> = phone().decrypt(stored, &cipher).await?;
    /// assert_eq!(opened.as_deref(), Some("+61 400 000 000"));
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    type Encrypted: EncryptOutput;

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

/// What [`encrypt`](super::EncryptionDeclaration::encrypt) gives:
/// [`StackCipherText`], or `Option<StackCipherText>`.
///
/// The `Option` is `None` when the value is a null that is not stored. See
/// [`Encrypts::Encrypted`].
///
/// Only this crate implements this trait.
// `PrivateTrait` has a parameter of its own here, because the two types
// are of another crate. So they gain no other trait of this crate.
pub trait EncryptOutput: PrivateTrait<StackCipherText> + Sized + 'static {
    /// The result of the fold of a declaration: its `outputs`. `omitted`
    /// says that the walk staged a null that is not stored.
    #[doc(hidden)]
    fn from_outputs(outputs: StackCipherText, omitted: bool) -> Self;
}

impl PrivateTrait<StackCipherText> for StackCipherText {}

/// The outputs as they are. For a null that is not stored, they are the
/// empty map.
impl EncryptOutput for StackCipherText {
    fn from_outputs(outputs: StackCipherText, _omitted: bool) -> Self {
        outputs
    }
}

impl PrivateTrait<StackCipherText> for Option<StackCipherText> {}

/// `None` for a null that is not stored, and the outputs otherwise.
impl EncryptOutput for Option<StackCipherText> {
    fn from_outputs(outputs: StackCipherText, omitted: bool) -> Self {
        (!omitted).then_some(outputs)
    }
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
