//! The [`Decrypts`] trait.

use recipher_aead::Plaintext;
use zeroize::Zeroize;

use crate::cipher::walk_opened;
use crate::decrypt::DecryptFold;
use crate::{Decrypt, Error, Node};

/// A declaration that decrypts into the type `T`: the type is built from
/// the shape that the declaration holds.
///
/// This trait is the bound of
/// [`decrypt`](super::DecryptionDeclaration::decrypt), for the type that
/// the call decrypts into. So a type that is built from another shape does
/// not compile, and the text of the trait is what the compiler says.
///
/// | Declaration | It decrypts into | The bound on the sink of the type |
/// |---|---|---|
/// | [`ciphertext()`](crate::encrypt::ciphertext) | A type that is built from one scalar, or an `Option` of one | [`TakesScalar`](recipher_aead::plaintext::TakesScalar) |
/// | [`passthrough()`](crate::encrypt::passthrough) | Any type. The value is checked against the type when the code runs | None |
/// | A [`record()`](crate::encrypt::record()) with a field | A type that is built from a map, such as a struct with named fields | [`TakesMap`](recipher_aead::plaintext::TakesMap) |
/// | [`sequence().each(a)`](crate::encrypt::sequence()) | A type that is built from a sequence, such as a `Vec` | [`TakesSeq`](recipher_aead::plaintext::TakesSeq) |
/// | `a` with a path, a partition or a bind | What `a` decrypts into | |
/// | [`a.index(i)`](crate::encrypt::Declaration::index) | What `a` decrypts into. The term is not read | |
/// | [`json_tree()`](crate::encrypt::json_tree()) | A `serde_json::Value`, a [`JsonPlaintext`](crate::index::json::JsonPlaintext), or a `String`, or an `Option` of one | None. The declaration gives the JSON text of the document |
/// | A dynamic declaration, a `DynamicDeclaration` | Any type. The data says the operation only when the code runs | None |
///
/// A struct is not built from one scalar, so a ciphertext does not decrypt
/// into it:
///
/// ```compile_fail,E0277
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::{segment, Decrypt, StackCipher, StackCipherText};
/// use zeroize::Zeroize;
///
/// #[derive(Decrypt, Zeroize)]
/// struct User {
///     email: String,
/// }
///
/// fn open<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
///     let call = ciphertext()
///         .path(segment!("users"))
///         .decrypt::<User, _>(encrypted, cipher);
/// }
/// ```
///
/// A record decrypts into it:
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, record, Declaration as _, RecordDeclaration as _};
/// use stack_encrypt::{segment, Decrypt, StackCipher, StackCipherText};
/// use zeroize::Zeroize;
///
/// #[derive(Decrypt, Zeroize)]
/// struct User {
///     email: String,
/// }
///
/// fn open<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
///     let call = record()
///         .path(segment!("users"))
///         .field("email", ciphertext().path(segment!("email")))
///         .decrypt::<User, _>(encrypted, cipher);
/// #   let _ = call;
/// }
/// ```
///
/// A ciphertext decrypts into text, and into an `Option` of text:
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::{segment, StackCipher, StackCipherText};
///
/// fn open<K>(first: StackCipherText, second: StackCipherText, cipher: &StackCipher<K>) {
///     let email = || ciphertext().path(segment!("users"));
///     let text = email().decrypt::<String, _>(first, cipher);
///     let optional = email().decrypt::<Option<String>, _>(second, cipher);
/// #   let _ = (text, optional);
/// }
/// ```
///
/// The compiler checks the type that is given to `decrypt`. It does not
/// check the type of each field of a record: a record joins its fields to
/// the fields of the type by name, when the code runs. The compiler does
/// not check the type of each element of a sequence either.
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not decrypt into a `{T}`",
    label = "this type is built from a shape that the declaration does not hold",
    note = "`ciphertext()` decrypts into a type that is built from one scalar, or an `Option` of one",
    note = "a record decrypts into a type that is built from a map, such as a struct with named fields",
    note = "a sequence decrypts into a type that is built from a sequence, such as a `Vec`",
    note = "`passthrough()` decrypts into any type"
)]
pub trait Decrypts<T>: DecryptFold {
    /// How the value that the declaration opens becomes a `T`.
    ///
    /// It is [`WalkOpened`] for each declaration and type but one. A JSON
    /// tree that decrypts into a `serde_json::Value` parses the text that
    /// it opens instead.
    #[doc(hidden)]
    type Opened: OpenedInto<T> + 'static;
}

/// How a `T` is made from the value that a declaration opens, and how a
/// `T` is wiped.
///
/// It is hidden: the bound of [`Decrypts::Opened`] names it. Only the
/// declarations of this crate use it.
pub trait OpenedInto<T> {
    /// The `T` of `opened`.
    ///
    /// # Errors
    ///
    /// [`Error::OpenedType`] when `opened` is not a `T`.
    fn read(opened: Node<Plaintext>) -> Result<T, Error>;

    /// Wipe `value`, when a later operation in the same batch fails.
    fn wipe(value: &mut T);
}

/// The opened value, walked into the sink of `T`. A `T` that implements
/// `Zeroize` is wiped with it.
pub struct WalkOpened;

impl<T: Decrypt + Zeroize> OpenedInto<T> for WalkOpened {
    fn read(opened: Node<Plaintext>) -> Result<T, Error> {
        walk_opened(opened)
    }

    fn wipe(value: &mut T) {
        value.zeroize();
    }
}
