//! The [`DecryptionDeclaration`] trait.

use recipher_aead::output::HNil;

use crate::cipher::CipherRef;
use crate::decrypt::{DecryptCall, DecryptFold, Decrypts, TypedDecryptCall};
use crate::encrypt::{DeclaredOutput, DecryptOutputFold};
use crate::StackCipherText;

/// The labels that a typed decrypt call of the declaration `D` must expect,
/// before any `expect`.
pub(crate) type ExpectedOf<D> = <D as DecryptOutputFold<HNil, HNil>>::Expected;

/// A declaration that can decrypt: it has a value to read back, and each
/// ciphertext in it has a context.
///
/// The declaration that encrypted a value decrypts it. So the paths, the
/// output keys and the contexts are stated once. The two calls cannot
/// differ.
///
/// [`decrypt`](Self::decrypt) is the call.
///
/// A declaration implements this trait only when its type says that it can
/// decrypt. So a ciphertext with no context does not decrypt, and the
/// compiler says so:
///
/// ```compile_fail
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::ciphertext;
/// use stack_encrypt::{StackCipher, StackCipherText};
///
/// fn open<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
///     let pending = ciphertext().decrypt::<String, _>(encrypted, cipher);
/// }
/// ```
///
/// With a path, it compiles:
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::{segment, Pending, StackCipher, StackCipherText};
///
/// fn open<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) -> Pending<'_, String, K> {
///     ciphertext()
///         .path(segment!("users"))
///         .decrypt(encrypted, cipher)
///         .pending()
/// }
/// ```
///
/// | Declaration | Can decrypt |
/// |---|---|
/// | [`ciphertext()`](crate::encrypt::ciphertext) | No: it has no context |
/// | [`passthrough()`](crate::encrypt::passthrough) | Yes: it has no context to need. It reads the value in the clear, and nothing authenticates that value |
/// | `a` with a path, a partition or a bind | When `a` takes that component and has the decrypt step |
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot decrypt",
    note = "a declaration decrypts when each ciphertext in it has a context"
)]
pub trait DecryptionDeclaration: DecryptFold {
    /// Decrypt `encrypted` into a `T`, as this declaration says.
    ///
    /// `T` is built from the shape that the declaration holds: the bound
    /// is [`Decrypts<T>`](Decrypts). A type that is built from another
    /// shape does not compile.
    ///
    /// `encrypted` is what
    /// [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) returned: a
    /// map of each output under its key.
    ///
    /// The method returns a [`DecryptCall`]. A declaration with a
    /// [`given`](crate::context::given()) component takes its values on that
    /// call, with [`with_partition`](DecryptCall::with_partition) and
    /// [`with_bind`](DecryptCall::with_bind).
    ///
    /// | When | What happens |
    /// |---|---|
    /// | `decrypt` is called | Nothing yet |
    /// | The call has every given value, and it is awaited or made a [`Pending`](crate::Pending) | [`fold_decrypt`](DecryptFold::fold_decrypt) starts with no component in the outer context. Each adapter adds its component. A record folds each field that the encrypted record has. A sequence folds the declaration inside it for each element. Each [`ciphertext()`](crate::encrypt::ciphertext) takes its output and makes its key request. A [`passthrough()`](crate::encrypt::passthrough) takes its value in the clear, and makes no key request |
    /// | The `Pending` is awaited | The keys are requested, as one batch. Each `ciphertext()` then opens its output. The opened value is walked into the sink of `T` |
    ///
    /// The `T` is returned to the caller. The caller must wipe it. A
    /// [`Protected`](crate::Protected) is wiped when it is dropped, so
    /// decrypt into one to have that done.
    ///
    /// A call can be merged with other calls. When a later one fails, the
    /// `T` that this call decrypted is wiped before the error is returned.
    ///
    /// `cipher` is one of:
    ///
    /// - a [`StackCipher`](crate::StackCipher). It opens a value of any
    ///   keyset that the client can use;
    /// - a [`KeysetCipher`](crate::KeysetCipher). It opens a value of its
    ///   own keyset only.
    ///
    /// ```
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::{segment, CipherText, Error, StackCipher};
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
    /// let encrypted = email().encrypt("ada@example.com", &keyset).await?;
    ///
    /// // Nothing is sent.
    /// let call = email().decrypt::<String, _>(encrypted, &cipher);
    ///
    /// // The declaration is folded: the ciphertext is split from
    /// // `encrypted`, the context is `(users, email)`, and one key request
    /// // is made. Then the key is requested, and the ciphertext is opened.
    /// let opened = call.await?;
    /// assert_eq!(opened, "ada@example.com");
    ///
    /// // A map with no ciphertext is refused when the declaration is
    /// // folded. No key is requested.
    /// let nothing_to_open = CipherText::Map(Vec::new());
    /// let refused = email().decrypt::<String, _>(nothing_to_open, &cipher).await;
    /// assert!(matches!(refused, Err(Error::Input(_))));
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// The call resolves to:
    ///
    /// - [`Error::Input`](crate::Error::Input) when `encrypted` is not a
    ///   map, or does not have an output that the declaration opens;
    /// - [`Error::Aead`](crate::Error::Aead) when a leaf does not
    ///   authenticate. A different context gives this error;
    /// - [`Error::OpenedType`](crate::Error::OpenedType) when the value
    ///   opens and is not a `T`;
    /// - [`Error::DescriptorTooLong`](crate::Error::DescriptorTooLong) when
    ///   the context, with the values that the caller gave, is too long for
    ///   a key descriptor. No key is requested.
    fn decrypt<'a, T, K>(
        self,
        encrypted: StackCipherText,
        cipher: impl Into<CipherRef<'a, K>>,
    ) -> DecryptCall<'a, Self, T, K, Self::DecryptPartitions, Self::DecryptBinds>
    where
        Self: Decrypts<T>,
        T: 'a,
        K: 'a,
    {
        DecryptCall::new(self, encrypted, cipher.into())
    }

    /// Opens `stored`, the typed output of this declaration. Returns a
    /// [`TypedDecryptCall`] that the caller awaits, after it gives what the
    /// call needs.
    ///
    /// No label is read from bytes: the output has each label as its type.
    /// A label of another type does not compile.
    ///
    /// A label whose value is in the declaration is compared with the label
    /// of the output. A label of another value is refused with
    /// [`Error::ContextMismatch`](crate::Error::ContextMismatch) before any
    /// key request. [`decrypt`](Self::decrypt) compares labels in the same
    /// way.
    ///
    /// The path that the output stores is compared with the path segments
    /// of the declaration that are labels. A stored path where the
    /// declaration labels no path segment is refused too, with
    /// [`Error::ContextMismatch`](crate::Error::ContextMismatch) before any
    /// key request. The same holds for each field of a record, for the
    /// path stored around a record, and for each element of a sequence.
    /// [`decrypt`](Self::decrypt) reads no stored path when the declaration
    /// labels no path segment.
    ///
    /// Each label that the caller gives at encryption, with
    /// [`given`](crate::context::given()), is checked at decryption. A
    /// `TenantId` or a `UniqueId` is compared with the value in
    /// [`expect`](TypedDecryptCall::expect). So the call does not compile
    /// until it has `expect` for each such label. A value of another tenant
    /// is refused before any key request.
    ///
    /// ```
    /// use stack_encrypt::context::{given, label, TenantId};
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
    /// let email = || {
    ///     ciphertext()
    ///         .of::<String>()
    ///         .path(segment!("users"))
    ///         .partition(label(given::<TenantId<u64>>()))
    /// };
    ///
    /// let encrypted = email()
    ///     .encrypt("ada@example.com", &cipher.default_keyset())
    ///     .typed()
    ///     .with_partition(TenantId(42))
    ///     .await?;
    ///
    /// // The caller is the tenant 42. A value of another tenant is
    /// // refused.
    /// let opened: String = email()
    ///     .decrypt_typed(encrypted, &cipher)
    ///     .expect(TenantId(42u64))
    ///     .await?;
    /// assert_eq!(opened, "ada@example.com", "the output should open to the sealed value");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # A stored value of another type
    ///
    /// `stored` must have the type of the typed output that this
    /// declaration returns. A value of another type does not compile. The
    /// compiler reports "mismatched types".
    ///
    /// In this example, the stored value has no label. The record that
    /// opens it states a `TenantId<u64>`. The note of the message names
    /// both types:
    ///
    /// ```text
    /// = note: expected struct `UnderContext<HCons<TenantId<u64>, HNil>, stack_encrypt::output::Map<HCons<stack_encrypt::output::Entry<recipher_aead::output::Encrypted<stack_encrypt::output::Ciphertext<std::string::String, SealedValue>>>, HNil>>>`
    ///            found struct `UnderContext<HNil, stack_encrypt::output::Map<HCons<stack_encrypt::output::Entry<recipher_aead::output::Encrypted<stack_encrypt::output::Ciphertext<std::string::String, SealedValue>>>, HNil>>>`
    /// ```
    ///
    /// The two lines differ where the two declarations differ. Here, the
    /// first list of labels has the tenant. The second list is empty.
    ///
    /// Check that a declaration with the same parts returned the stored
    /// value. That declaration has the same fields, stated plaintexts, and
    /// indexes. The labels must be the same too: each
    /// `partition(label(..))`, each `bind(label(..))`, and each labelled
    /// path. A type that you write by hand for a stored value must name the
    /// same lists.
    ///
    /// A call with the right stored value can still lack an `expect` for a
    /// given label. That is another error, described at
    /// [`expect`](TypedDecryptCall::expect).
    fn decrypt_typed<'a, T, K>(
        self,
        stored: <Self as DeclaredOutput<HNil, HNil>>::Output,
        cipher: impl Into<CipherRef<'a, K>>,
    ) -> TypedDecryptCall<
        'a,
        Self,
        T,
        K,
        Self::DecryptPartitions,
        Self::DecryptBinds,
        ExpectedOf<Self>,
    >
    where
        Self: Decrypts<T> + DecryptOutputFold<HNil, HNil>,
        T: 'a,
        K: 'a,
    {
        TypedDecryptCall::new(self, stored, cipher.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::{ciphertext, outputs, Declaration as _, EncryptionDeclaration as _};
    use crate::kms::FakeDataKeySource;
    use crate::tests::cipher;
    use crate::{nonempty, segment, EncryptInto as _, Error, StackCipher};

    /// The value 7, encrypted by a ciphertext with the path `users`.
    async fn sealed(cipher: &StackCipher<FakeDataKeySource>) -> StackCipherText {
        ciphertext()
            .path(segment!("users"))
            .encrypt(7u64, &cipher.default_keyset())
            .await
            .expect("the declaration should run")
    }

    mod given_the_declaration_that_sealed_the_value {
        use super::*;

        #[tokio::test]
        async fn decrypts_two_values_with_one_declaration() {
            let cipher = cipher().await;
            let declaration = ciphertext().path(segment!("users"));
            let first = sealed(&cipher).await;
            let second = sealed(&cipher).await;

            let opened_first: Result<u64, _> = declaration.decrypt(first, &cipher).await;
            let opened_second: Result<u64, _> = declaration.decrypt(second, &cipher).await;

            assert_eq!(
                opened_first.expect("the declaration should open the first value"),
                7,
                "the first opened value should be the sealed value"
            );
            assert_eq!(
                opened_second.expect("the same declaration should open the second value"),
                7,
                "the second opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn decrypts_the_value() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened: Result<u64, _> = ciphertext()
                .path(segment!("users"))
                .decrypt(encrypted, &cipher)
                .await;

            assert_eq!(
                opened.expect("the declaration should open what it sealed"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn decrypts_the_value_with_its_keyset() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened: Result<u64, _> = ciphertext()
                .path(segment!("users"))
                .decrypt(encrypted, cipher.default_keyset())
                .await;

            assert_eq!(
                opened.expect("the keyset that sealed the value should open it"),
                7,
                "the opened value should be the sealed value"
            );
        }
    }

    mod given_a_ciphertext_that_the_cipher_sealed {
        use super::*;

        #[tokio::test]
        async fn starts_with_no_component_in_the_contexts() {
            let cipher = cipher().await;
            let sealed: StackCipherText = 7u64
                .encrypt_into_with_context(&cipher.default_keyset(), nonempty!("users"))
                .await
                .expect("the cipher should seal the value");

            // A component that `decrypt` added would make the context a pair.
            // Then the path `users` would not open this ciphertext.
            let opened: Result<u64, _> = ciphertext()
                .path(segment!("users"))
                .decrypt(outputs::ciphertext(sealed), &cipher)
                .await;

            assert_eq!(
                opened.expect("the path `users` should open a ciphertext of `users`"),
                7,
                "the path should be the whole context"
            );
        }
    }

    mod given_a_value_of_another_type {
        use super::*;

        #[tokio::test]
        async fn is_an_opened_type_error() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened: Result<String, _> = ciphertext()
                .path(segment!("users"))
                .decrypt(encrypted, &cipher)
                .await;

            assert!(
                matches!(opened, Err(Error::OpenedType { .. })),
                "expected `Error::OpenedType`, got: {opened:?}"
            );
        }
    }
}
