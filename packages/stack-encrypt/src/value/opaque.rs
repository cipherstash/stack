//! The plaintext types that one [`SealedValue`] encrypts and decrypts:
//! [`OpaqueEncode`] and [`OpaqueDecode`].

use crate::Pending;
use crate::{CipherText, ContextPiece, KeysetCipher, SealedValue};
use recipher_aead::plaintext::Scalar;
use recipher_aead::ScalarTarget;
use zeroize::Zeroize;

pub(crate) mod sealed {
    use crate::Pending;
    use crate::{ContextPiece, KeysetCipher, SealedValue, StackCipher};

    /// How a value becomes one sealed leaf. Planning, and for a blob the
    /// encoding before it, runs synchronously inside this call, so the
    /// pending it returns holds no plaintext the caller still owns.
    pub trait Encode: Sized {
        fn seal<'a, K: 'static>(
            &self,
            cipher: &'a KeysetCipher<'_, K>,
            context: ContextPiece<'static>,
        ) -> Pending<'a, SealedValue, K>;
    }

    /// How one sealed leaf opens to a value. The leaf authenticates inside
    /// the pending, before any decoding the type adds on top.
    pub trait Decode: Sized {
        fn open<'a, K: 'static>(
            leaf: SealedValue,
            cipher: &'a StackCipher<K>,
            context: ContextPiece<'static>,
        ) -> Pending<'a, Self, K>;
    }
}

/// A plaintext type that encrypts as one opaque [`SealedValue`].
///
/// `OpaqueEncode` is implemented for every owned type `S` that meets two
/// conditions:
///
/// - `&S` implements Vitamin C's [`Scalar`] marker, so Vitamin C encrypts it
///   as a single value.
/// - `S` implements [`Zeroize`], so it can be wiped.
///
/// These built-in types meet both conditions:
///
/// - `bool`, `f32`, `f64`, and `String`
/// - the fixed-width signed integers
/// - the unsigned integers from `u16` to `u128`
/// - the byte strings `Vec<u8>` and `[u8; N]`
/// - [`JsonPlaintext`](crate::index::json::JsonPlaintext), a JSON document, which
///   is sealed as its JSON text
///
/// A type of your own meets them if its borrow implements `Scalar` and the
/// type implements `Zeroize`.
///
/// A newtype that derives [`Encrypt`](crate::Encrypt) over a scalar, such
/// as `struct Email(String)`, meets the first condition with no other code.
/// The derive writes an impl of `Transparent`, and `recipher-aead` gives
/// the newtype the impl of `Scalar` from it. A newtype over a sequence, such
/// as `struct Tags(Vec<String>)`, is not a `Scalar`. So `keyset.encrypt`
/// does not compile for it.
///
/// [`OpaqueBlob<T>`](crate::OpaqueBlob) is an `OpaqueEncode` type too. It
/// encodes a whole `Serialize` value as one storage blob first.
///
/// The trait is sealed, so you cannot implement it directly. There is no
/// blanket `Serialize` fallback: a composite value is encrypted as one
/// ciphertext only by naming `OpaqueBlob`.
///
/// A sequence is not a `Scalar`, so `Vec<u8>` is the only `Vec` that encrypts
/// into one `SealedValue`. A `Vec` of any other `OpaqueEncode` type encrypts
/// element by element into a `Vec<SealedValue>`, through
/// [`EncryptInto`](crate::EncryptInto). The
/// [crate docs on collections](crate#collections) explain how. `u8` is not an `OpaqueEncode` type,
/// because Vitamin C encrypts a `Vec<u8>` as one byte string, not as a
/// collection of bytes.
///
/// # Nullable values
///
/// A nullable `Option<T>` is not an `OpaqueEncode` type either, so
/// `keyset.encrypt(Some(34i64))` does not compile. Encrypt a nullable value
/// with [`KeysetCipher::encrypt_tree`], which returns a [`StackCipherText`](crate::StackCipherText).
/// Decrypt it with [`KeysetCipher::decrypt_tree`].
///
/// A `None` of a fixed-width type, such as `Option<i64>`, is encrypted as a
/// null that is padded to the type's width. So its ciphertext is as long as
/// the ciphertext of a `Some`, and the length does not show whether a value
/// was present. Text has no fixed width. `encrypt_tree` seals the `None` of
/// an `Option<String>` as a one-byte null, so its ciphertext is shorter than
/// the ciphertext of a `Some`. The same holds for bytes and a JSON document.
///
/// A [`ciphertext()`](crate::encrypt::ciphertext) declaration stores
/// nothing for such a null. Its `encrypt` gives `None`, and the database
/// column has no value. A record leaves out the field. See
/// [`Encrypts::Encrypted`](crate::encrypt::Encrypts::Encrypted).
///
/// ```
/// # async fn example() -> Result<(), stack_encrypt::Error> {
/// use stack_encrypt::StackCipher;
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
///
/// // A value that is present.
/// let stored = keyset.encrypt_tree(Some(34i64), ("users", "age")).await?;
/// let age: Option<i64> = keyset.decrypt_tree(stored, ("users", "age")).await?;
/// assert_eq!(age, Some(34));
///
/// // A value that is absent. Its ciphertext is as long as a present one's.
/// let stored = keyset.encrypt_tree(None::<i64>, ("users", "age")).await?;
/// let age: Option<i64> = keyset.decrypt_tree(stored, ("users", "age")).await?;
/// assert_eq!(age, None);
/// # Ok(())
/// # }
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(example()).unwrap();
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be encrypted into one `SealedValue`",
    label = "one `SealedValue` encrypts one owned value that can be wiped",
    note = "one value is a scalar, such as a `String`, a `bool`, a float, a `Vec<u8>`, or a \
            fixed-width integer other than `u8`. A newtype that derives `Encrypt` over a scalar \
            is one value too. The docs of `OpaqueEncode` list every type that is accepted.",
    note = "the type must also implement `Zeroize`, so that the value can be wiped after it is \
            encrypted. A borrow, such as a `&str`, does not implement `Zeroize`. Pass the owned \
            value, such as a `String`.",
    note = "the type must also be `Send` and `'static`. A `'static` type borrows no data.",
    note = "to encrypt each element of a `Vec` into its own `SealedValue`, use `EncryptInto`.",
    note = "to encrypt a value that is not one scalar, use a declaration from \
            `stack_encrypt::encrypt`. `sequence().each(..)` encrypts a sequence, such as a `Vec`. \
            `record()` encrypts a struct with named fields. `ciphertext()` encrypts an `Option` \
            of one scalar.",
    note = "to encrypt a whole `Serialize` value into one `SealedValue`, wrap it in \
            `OpaqueBlob<T>`. `T` must also implement `Zeroize`."
)]
pub trait OpaqueEncode: sealed::Encode + Zeroize + Send + 'static {}

/// A plaintext type that one opaque [`SealedValue`] decrypts to.
///
/// A `SealedValue` contains one scalar. So `OpaqueDecode` is implemented for
/// every type that meets two conditions:
///
/// - The type is built from one scalar. Vitamin C names such a type a
///   [`ScalarTarget`].
/// - The type implements [`Zeroize`] and `Send`, and is `'static`. A
///   `'static` type borrows no data.
///
/// The `OpaqueDecode` types are:
///
/// - each scalar: `bool`, the fixed-width integers other than `u8`, the
///   floats, `String`, `Vec<u8>`, and `[u8; N]`
/// - the date, timestamp, decimal, and UUID [values](crate::value)
/// - [`JsonPlaintext`](crate::index::json::JsonPlaintext), a JSON document
/// - a [`Protected`](vitaminc_protected::Protected) of one, such as
///   `Protected<String>`
/// - an `Option` of one, such as `Option<i64>`. An encrypted null decrypts
///   as `None`.
/// - a newtype that derives [`Decrypt`](crate::Decrypt) over one, such as
///   `struct Email(String)`
/// - an `OwnedFrame`: the value written as bytes, for a caller that only
///   learns the kind of the value when the code runs
///
/// [`OpaqueBlob<T>`](crate::OpaqueBlob) is an `OpaqueDecode` type too. The
/// trait is sealed, as `OpaqueEncode` is.
///
/// A target that needs a container does not compile:
///
/// - a `Vec` of anything but bytes
/// - a map
/// - a struct that derives `Decrypt` with named fields
///
/// Each of those targets reads a tree of leaves. A leaf is one encrypted
/// scalar. A tree of leaves is a
/// [`StackCipherText`](crate::StackCipherText), and
/// [`KeysetCipher::decrypt_tree`] decrypts it.
///
/// A column of ciphertexts is a `Vec<SealedValue>`. A `Vec<SealedValue>`
/// decrypts into a `Vec` through
/// [`DecryptFrom`](crate::DecryptFrom). The
/// [crate docs on collections](crate#collections) explain how.
///
/// ```compile_fail,E0277
/// # fn example<K: 'static>(keyset: &stack_encrypt::KeysetCipher<'_, K>, ciphertext: stack_encrypt::SealedValue) {
/// // A ciphertext contains one scalar, never a sequence.
/// let _ = keyset.decrypt::<Vec<String>>(ciphertext);
/// # }
/// ```
///
/// A type of your own is an `OpaqueDecode` type when it meets the same two
/// conditions. You cannot implement `ScalarTarget` for it: a type is a
/// `ScalarTarget` because of how it decrypts. A newtype that derives
/// `Decrypt` over a scalar meets the first condition with no extra code. So
/// does a type that implements Vitamin C's `FromScalar`.
///
/// For the second condition, derive or implement `Zeroize`. A type that
/// borrows data is not `'static`, so it is refused.
///
/// The derive is Vitamin C's, so your crate needs `recipher-aead` as a
/// dependency to use it.
///
/// ```
/// # async fn example() -> Result<(), stack_encrypt::Error> {
/// use stack_encrypt::{Decrypt, StackCipher};
/// use zeroize::Zeroize;
///
/// #[derive(Decrypt, Zeroize)]
/// struct Email(String);
///
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
/// let stored = keyset.encrypt(String::from("ada@example.com")).await?;
///
/// let email: Email = keyset.decrypt(stored).await?;
/// assert_eq!(email.0, "ada@example.com");
/// # Ok(())
/// # }
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(example()).unwrap();
/// ```
///
/// A scalar decrypted into a bare type, such as `String`, is an ordinary
/// owned value, and nothing wipes it when it is dropped: `Zeroize` is the
/// bound, not a drop guard. Decrypt into a `Protected` to have it wiped on
/// drop. A decrypted `OpaqueBlob<T>` also wipes its value on drop.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be decrypted from one `SealedValue`",
    label = "one `SealedValue` decrypts into one owned value",
    note = "one value is a scalar, such as a `String`, a `bool`, a float, a `Vec<u8>`, or a \
            fixed-width integer other than `u8`. The docs of `OpaqueDecode` list every type \
            that is accepted.",
    note = "an `Option` or a `Protected` of a scalar is one value too. So is a newtype that \
            derives `Decrypt` over a scalar.",
    note = "for a date, a timestamp, a decimal, or a UUID, use `value::Date`, \
            `value::Timestamp`, `value::Decimal`, or `value::Uuid`. A `uuid::Uuid`, a \
            `rust_decimal::Decimal`, and the jiff types do not implement `Zeroize`.",
    note = "the type must also implement `Zeroize`, so that a decrypted value can be wiped when \
            a later decrypt in the same call fails.",
    note = "the type must also be `Send` and `'static`. A `'static` type borrows no \
            data.",
    note = "to decrypt a `Vec<SealedValue>` into a `Vec`, with one element from each \
            `SealedValue`, use `DecryptFrom`.",
    note = "to decrypt a sequence, a map, or a struct that derives `Decrypt`, use \
            `keyset.decrypt_tree`. `keyset.encrypt_tree` makes the tree of ciphertexts that it \
            reads.",
    note = "to decrypt a whole `Deserialize` value from one `SealedValue`, decrypt into \
            `OpaqueBlob<T>`. `T` must also implement `Default` and `Zeroize`."
)]
pub trait OpaqueDecode: sealed::Decode + Zeroize + Send + 'static {}

// An owned `S` is sealed through a borrow of it. `&S` is one of Vitamin C's
// scalars, so the borrow is walked as it is: nothing is copied out of the
// caller's value, and the fixed width of the type is the borrow's own, which
// is what pads an absent value to a present one's length.
impl<S> sealed::Encode for S
where
    S: Zeroize + Send + 'static,
    for<'a> &'a S: Scalar,
{
    fn seal<'a, K: 'static>(
        &self,
        cipher: &'a KeysetCipher<'_, K>,
        context: ContextPiece<'static>,
    ) -> Pending<'a, SealedValue, K> {
        crate::target::core::encrypt_opaque(self, cipher, context).try_map(SealedValue::from_tree)
    }
}
// `do_not_recommend` makes the compiler report a refused type against
// `OpaqueEncode`. The message of `OpaqueEncode` says what one `SealedValue`
// encrypts, and what to use instead. Without the attribute, the compiler
// reports the bound below that failed, in Vitamin C's terms.
#[diagnostic::do_not_recommend]
impl<S> OpaqueEncode for S
where
    S: Zeroize + Send + 'static,
    for<'a> &'a S: Scalar,
{
}
impl<P: ScalarTarget + Zeroize + Send + 'static> sealed::Decode for P {
    fn open<'a, K: 'static>(
        leaf: SealedValue,
        cipher: &'a crate::StackCipher<K>,
        context: ContextPiece<'static>,
    ) -> Pending<'a, Self, K> {
        crate::target::core::open_opaque(CipherText::Single(leaf), cipher, context)
    }
}
// `do_not_recommend` makes the compiler report a refused type against
// `OpaqueDecode`. The message of `OpaqueDecode` says what one `SealedValue`
// decrypts into, and what to use instead. Without the attribute, the
// compiler reports the bound below that failed, in Vitamin C's terms.
#[diagnostic::do_not_recommend]
impl<P: ScalarTarget + Zeroize + Send + 'static> OpaqueDecode for P {}

#[cfg(test)]
mod tests {
    use crate::{CipherText, StackCipher};

    /// An owned scalar is sealed through a borrow of it. The borrow keeps
    /// the type's fixed width, so an absent value is padded to a present
    /// one's length.
    #[tokio::test]
    async fn a_borrowed_nullable_scalar_is_padded_to_its_fixed_width() {
        let cipher = StackCipher::builder()
            .kms(stack_kms::FakeDataKeySource::new())
            .init()
            .await
            .unwrap();
        let keyset = cipher.default_keyset();
        macro_rules! check {
            ($value:expr, $ty:ty) => {{
                let value: $ty = $value;
                let some = keyset.encrypt_tree(Some(&value), "nullable").await.unwrap();
                let none = keyset.encrypt_tree(None::<&$ty>, "nullable").await.unwrap();
                let (CipherText::Single(present), CipherText::Single(absent)) = (&some, &none)
                else {
                    panic!("nullable scalars must remain single leaves");
                };
                assert_eq!(present.to_bytes().len(), absent.to_bytes().len());
                assert_eq!(
                    keyset
                        .decrypt_tree::<Option<$ty>, _>(some, "nullable")
                        .await
                        .unwrap(),
                    Some(value)
                );
                assert_eq!(
                    keyset
                        .decrypt_tree::<Option<$ty>, _>(none, "nullable")
                        .await
                        .unwrap(),
                    None
                );
            }};
        }
        check!(42, i32);
        check!(42, u128);
        check!(42.5, f64);
    }
}
