//! The [`Zip`] adapter.

use recipher_aead::plaintext::Tee;
use recipher_aead::{Node, Plaintext};

use crate::cipher::CipherRef;
use crate::context::DeclarationContext;
use crate::decrypt::DecryptDeclaration;
use crate::encrypt::traits::Sealed;
use crate::encrypt::{outputs, Declaration, EncryptDeclaration};
use crate::{KeysetCipher, Pending, StackCipherText};

/// Two declarations that read one walk, under the same contexts. See
/// [`Declaration::zip`].
pub struct Zip<A, B>(pub(crate) A, pub(crate) B);

impl<A, B> Sealed for Zip<A, B> {}

impl<A: Declaration, B: Declaration> Declaration for Zip<A, B> {}

/// Both sides encrypt. The outputs of the second side follow the outputs
/// of the first.
impl<A: EncryptDeclaration, B: EncryptDeclaration> EncryptDeclaration for Zip<A, B> {
    type StagedPlaintext = (A::StagedPlaintext, B::StagedPlaintext);
    type Sink<'s>
        = Tee<A::Sink<'s>, B::Sink<'s>>
    where
        Self: 's;

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        Tee(self.0.sink(&mut staged.0), self.1.sink(&mut staged.1))
    }

    fn fold_encrypt<'a, K: 'static>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, StackCipherText, K> {
        self.0
            .fold_encrypt(staged.0, cipher, contexts.clone())
            .zip(self.1.fold_encrypt(staged.1, cipher, contexts))
            .try_map(|(first, second)| outputs::join(first, second))
    }
}

/// The first side decrypts. The second side is not opened. Its outputs
/// stay in the encrypted value. No key is requested for them.
impl<A: DecryptDeclaration, B: Declaration> DecryptDeclaration for Zip<A, B> {
    fn fold_decrypt<'a, K: 'a>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, Node<Plaintext>, K> {
        self.0.fold_decrypt(encrypted, cipher, contexts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::walk_opened;
    use crate::encrypt::{ciphertext, passthrough};
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{CipherText, Encrypt as _, Error, StackCipher};

    // No type says that a `Zip` is complete yet. So these tests call the
    // steps of a declaration themselves, under the context `users`.

    /// The contexts of a declaration with the one path `users`.
    fn users() -> DeclarationContext {
        with_paths(["users"])
    }

    /// Encrypt the value 7 as `zip` says.
    async fn seal<A: EncryptDeclaration, B: EncryptDeclaration>(
        cipher: &StackCipher<FakeDataKeySource>,
        zip: Zip<A, B>,
    ) -> StackCipherText {
        let mut staged = Default::default();
        let walked = 7u64.visit(zip.sink(&mut staged)).is_ok();
        assert!(walked, "the walk should take the value");
        zip.fold_encrypt(staged, &cipher.default_keyset(), users())
            .await
            .expect("both sides should finish")
    }

    /// Each output of `encrypted` with its key, in order.
    fn entries(encrypted: StackCipherText) -> Vec<(String, StackCipherText)> {
        match encrypted {
            CipherText::Map(entries) => entries,
            other => panic!("expected a map of outputs, got: {other:?}"),
        }
    }

    /// The key of each output of `encrypted`, in order.
    fn keys(encrypted: StackCipherText) -> Vec<String> {
        entries(encrypted).into_iter().map(|(key, _)| key).collect()
    }

    mod given_a_value_to_encrypt {
        use super::*;

        #[tokio::test]
        async fn gives_the_outputs_of_the_first_side_then_the_second() {
            let cipher = cipher().await;

            let sealed_first = seal(&cipher, ciphertext().zip(passthrough())).await;
            let sealed_second = seal(&cipher, passthrough().zip(ciphertext())).await;

            assert_eq!(
                keys(sealed_first),
                ["c", "passthrough"],
                "the outputs should be in the order of the two sides"
            );
            assert_eq!(
                keys(sealed_second),
                ["passthrough", "c"],
                "the outputs should be in the order of the two sides"
            );
        }

        #[tokio::test]
        async fn seals_both_sides_under_the_contexts_it_is_handed() {
            let cipher = cipher().await;

            let encrypted = seal(&cipher, ciphertext().zip(ciphertext())).await;

            for (_, sealed) in entries(encrypted) {
                let opened: Result<u64, _> = cipher.decrypt(sealed, "users").await;
                assert_eq!(
                    opened.expect("`users` opens the ciphertext of each side"),
                    7,
                    "each side should seal the whole value"
                );
            }
        }

        #[tokio::test]
        async fn walks_the_value_into_both_sides() {
            let cipher = cipher().await;
            let frames = |encrypted| -> Vec<Vec<u8>> {
                entries(encrypted)
                    .into_iter()
                    .filter_map(|(_, node)| match node {
                        CipherText::Passthrough(frame) => Some(frame.0),
                        _ => None,
                    })
                    .collect()
            };

            let both = seal(&cipher, passthrough().zip(passthrough())).await;
            let alone = passthrough()
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("a passthrough should run");

            let frame = frames(alone).remove(0);
            assert_eq!(
                frames(both),
                [frame.clone(), frame],
                "each side should stage the whole value"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;

        /// What `zip` opens from `encrypted` under `contexts`, as the
        /// value that was sealed.
        async fn open<A: DecryptDeclaration, B: Declaration>(
            cipher: &StackCipher<FakeDataKeySource>,
            zip: Zip<A, B>,
            encrypted: &mut StackCipherText,
            contexts: DeclarationContext,
        ) -> Result<u64, Error> {
            let opened = zip.fold_decrypt(encrypted, cipher.into(), contexts).await?;
            walk_opened(opened)
        }

        #[tokio::test]
        async fn opens_what_the_first_side_opens() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, ciphertext().zip(passthrough())).await;

            let zip = ciphertext().zip(passthrough());
            let opened = open(&cipher, zip, &mut encrypted, users()).await;

            assert_eq!(
                opened.expect("the first side should open its output"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn leaves_the_outputs_of_the_second_side() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, ciphertext().zip(passthrough())).await;

            let zip = ciphertext().zip(passthrough());
            let _ = open(&cipher, zip, &mut encrypted, users()).await;

            assert_eq!(
                keys(encrypted),
                ["passthrough"],
                "only the first side should take its output"
            );
        }

        #[tokio::test]
        async fn does_not_open_the_second_side() {
            let cipher = cipher().await;
            // The encrypted value has one `c`. The first side takes it. A
            // second side that was opened would find no `c`, and refuse.
            let mut encrypted = seal(&cipher, ciphertext().zip(passthrough())).await;

            let zip = ciphertext().zip(ciphertext());
            let opened = open(&cipher, zip, &mut encrypted, users()).await;

            assert_eq!(
                opened.expect("the first side alone should open the one `c`"),
                7,
                "the second side should not look for an output"
            );
        }

        #[tokio::test]
        async fn does_not_open_under_another_context() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, ciphertext().zip(passthrough())).await;

            let zip = ciphertext().zip(passthrough());
            let refused = open(&cipher, zip, &mut encrypted, with_paths(["teams"]))
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }
}
