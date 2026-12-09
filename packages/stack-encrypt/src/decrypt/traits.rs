//! The [`DecryptDeclaration`] trait.

use recipher_aead::{Node, Plaintext};

use crate::cipher::{walk_opened, CipherRef};
use crate::context::DeclarationContext;
use crate::encrypt::{Complete, Declaration};
use crate::{Decrypt, Pending, StackCipherText};

/// A declaration that decrypts: it has an output to open.
///
/// The declaration that encrypted a value decrypts it. So the paths, the
/// output keys and the contexts are stated once. The two calls cannot
/// differ.
///
/// [`decrypt`](Self::decrypt) is the call. A declaration can make it when
/// it is [`Complete`].
///
/// [`fold_decrypt`](Self::fold_decrypt) is the step that each adapter and
/// each operation implements.
///
/// | Declaration | Decrypts |
/// |---|---|
/// | [`ciphertext()`](crate::encrypt::ciphertext) | Yes: it opens the sealed value, under `c` |
/// | [`passthrough()`](crate::encrypt::passthrough) | No |
/// | [`a.path(path)`](crate::encrypt::PathDeclaration::path) | When `a` does |
/// | [`a.zip(b)`](crate::encrypt::Declaration::zip) | When `a` does. `b` is not opened |
pub trait DecryptDeclaration: Declaration {
    /// Fold this declaration into the pending decryption of `encrypted`,
    /// under `contexts`.
    ///
    /// This method sends nothing. It returns a [`Pending`]. The `Pending`
    /// has the key requests, and the step that opens the output when the
    /// keys arrive.
    ///
    /// | Declaration | What its `fold_decrypt` does |
    /// |---|---|
    /// | An adapter | Adds its own part to `contexts`, and calls `fold_decrypt` of the declaration inside it |
    /// | An operation | Takes its own output out of `encrypted`, reads its context from `contexts`, and makes one key request for each leaf of that output |
    ///
    /// A refusal that `fold_decrypt` finds is in the `Pending`. An
    /// `encrypted` that does not have the output is one. Awaiting that
    /// `Pending` gives the refusal, and sends nothing.
    ///
    /// The `Pending` resolves to the plaintext. Nothing has read the
    /// plaintext. Each plaintext is wiped when the tree is dropped.
    ///
    /// Only an adapter calls this method, and [`decrypt`](Self::decrypt)
    /// starts the fold with no part in `contexts`. Only this crate makes a
    /// [`DeclarationContext`] or adds a part to one.
    ///
    /// The fold of the [`path`](crate::encrypt::PathDeclaration::path)
    /// adapter:
    ///
    /// ```text
    /// fn fold_decrypt(self, encrypted, cipher, contexts) -> Pending<Node<Plaintext>, K> {
    ///     // Add this adapter's path to the contexts.
    ///     let (inside, contexts) = self.inside(contexts);
    ///     // Fold the declaration inside, under those contexts.
    ///     inside.fold_decrypt(encrypted, cipher, contexts)
    /// }
    /// ```
    fn fold_decrypt<'a, K: 'a>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, Node<Plaintext>, K>;

    /// Decrypt `encrypted` into a `T`, as this declaration says.
    ///
    /// `encrypted` is what
    /// [`encrypt`](crate::encrypt::EncryptDeclaration::encrypt) returned: a
    /// map of each output under its key.
    ///
    /// | When | What happens |
    /// |---|---|
    /// | `decrypt` is called | [`fold_decrypt`](Self::fold_decrypt) starts with no part in the contexts: each adapter adds its part, and each operation takes its output and makes its key requests |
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
    /// use stack_encrypt::decrypt::DecryptDeclaration as _;
    /// use stack_encrypt::encrypt::{ciphertext, EncryptDeclaration as _, PathDeclaration as _};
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
        Self: Complete,
    {
        self.fold_decrypt(&mut encrypted, cipher.into(), DeclarationContext::empty())
            .try_map(walk_opened)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::{ciphertext, outputs, EncryptDeclaration as _, PathDeclaration as _};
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
