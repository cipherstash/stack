//! The [`DecryptionDeclaration`] trait.

use crate::cipher::{walk_opened, CipherRef};
use crate::context::OuterContext;
use crate::decrypt::DecryptFold;
use crate::{Decrypt, Pending, StackCipherText};

/// A declaration that can decrypt: it has a ciphertext to open, and each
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
/// use stack_encrypt::encrypt::{ciphertext, PathDeclaration as _};
/// use stack_encrypt::{segment, Pending, StackCipher, StackCipherText};
///
/// fn open<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) -> Pending<'_, String, K> {
///     ciphertext()
///         .path(segment!("users"))
///         .decrypt(encrypted, cipher)
/// }
/// ```
///
/// | Declaration | Can decrypt |
/// |---|---|
/// | [`ciphertext()`](crate::encrypt::ciphertext) | No: it has no context |
/// | [`passthrough()`](crate::encrypt::passthrough) | No: it has no ciphertext to open |
/// | `a` with a path, a partition or a bind | When `a` takes that part and has the decrypt step |
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot decrypt",
    note = "a declaration decrypts when it has a ciphertext, and each ciphertext in it has a context"
)]
pub trait DecryptionDeclaration: DecryptFold {
    /// Decrypt `encrypted` into a `T`, as this declaration says.
    ///
    /// `encrypted` is what
    /// [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) returned: a
    /// map of each output under its key.
    ///
    /// | When | What happens |
    /// |---|---|
    /// | `decrypt` is called | [`fold_decrypt`](DecryptFold::fold_decrypt) starts with no part in the outer context: each adapter adds its part, and each operation takes its output and makes its key requests |
    /// | The [`Pending`] is awaited | The keys are requested, as one batch. Each operation then opens its output. The opened value is walked into the sink of `T` |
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
    /// use stack_encrypt::encrypt::{ciphertext, EncryptionDeclaration as _, PathDeclaration as _};
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::{segment, CipherText, Error, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let email = || ciphertext().path(segment!("users")).path(segment!("email"));
    /// let encrypted = email().encrypt("ada@example.com", &keyset).await?;
    ///
    /// // The ciphertext is taken out of `encrypted`. The context is
    /// // `(users, email)`, and one key request is made. Nothing is sent.
    /// let pending = email().decrypt::<String, _>(encrypted, &cipher);
    ///
    /// // Now the key is requested, and the ciphertext is opened.
    /// let opened = pending.await?;
    /// assert_eq!(opened, "ada@example.com");
    ///
    /// // A map with no ciphertext is refused when `decrypt` is called. The
    /// // `Pending` has the refusal. Awaiting it requests no key.
    /// let nothing_to_open = CipherText::Map(Vec::new());
    /// let refused = email().decrypt::<String, _>(nothing_to_open, &cipher).await;
    /// assert!(matches!(refused, Err(Error::Input(_))));
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// The returned [`Pending`] resolves to:
    ///
    /// - [`Error::Input`](crate::Error::Input) when `encrypted` is not a
    ///   map, or does not have an output that the declaration opens;
    /// - [`Error::Aead`](crate::Error::Aead) when a leaf does not
    ///   authenticate. A different context gives this error;
    /// - [`Error::OpenedType`](crate::Error::OpenedType) when the value
    ///   opens and is not a `T`.
    fn decrypt<'a, T, K>(
        self,
        mut encrypted: StackCipherText,
        cipher: impl Into<CipherRef<'a, K>>,
    ) -> Pending<'a, T, K>
    where
        T: Decrypt + 'a,
        K: 'a,
    {
        self.fold_decrypt(&mut encrypted, cipher.into(), OuterContext::empty())
            .try_map(walk_opened)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::{ciphertext, outputs, EncryptionDeclaration as _, PathDeclaration as _};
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
        async fn starts_with_no_part_in_the_contexts() {
            let cipher = cipher().await;
            let sealed: StackCipherText = 7u64
                .encrypt_into_with_context(&cipher.default_keyset(), nonempty!("users"))
                .await
                .expect("the cipher should seal the value");

            // A part that `decrypt` added would make the context a pair.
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
