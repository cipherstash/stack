//! The [`Path`] adapter.

use recipher_aead::{Node, Plaintext};

use crate::cipher::CipherRef;
use crate::context::{DeclarationContext, IntoPath};
use crate::decrypt::{DecryptDeclaration, DecryptFold};
use crate::encrypt::traits::Sealed;
use crate::encrypt::{Declaration, EncryptDeclaration, EncryptFold, PathDeclaration};
use crate::{KeysetCipher, Pending, StackCipherText};

/// A declaration with a path. See [`PathDeclaration::path`].
pub struct Path<A, P>(pub(crate) A, pub(crate) P);

impl<A, P: IntoPath> Path<A, P> {
    /// The declaration inside, and `contexts` with this adapter's path
    /// added. Encryption and decryption both call it, so the two add the
    /// same part.
    fn inside(self, contexts: DeclarationContext) -> (A, DeclarationContext) {
        (self.0, contexts.preceded_by_path(self.1.into_path()))
    }
}

impl<A, P> Sealed for Path<A, P> {}

impl<A: Declaration, P: IntoPath> Declaration for Path<A, P> {}

impl<A: EncryptFold, P: IntoPath> EncryptFold for Path<A, P> {
    type StagedPlaintext = A::StagedPlaintext;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        self.0.sink(staged)
    }

    fn fold_encrypt<'a, K: 'static>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, StackCipherText, K> {
        let (inside, contexts) = self.inside(contexts);
        inside.fold_encrypt(staged, cipher, contexts)
    }
}

impl<A: DecryptFold, P: IntoPath> DecryptFold for Path<A, P> {
    fn fold_decrypt<'a, K: 'a>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, Node<Plaintext>, K> {
        let (inside, contexts) = self.inside(contexts);
        inside.fold_decrypt(encrypted, cipher, contexts)
    }
}

/// A path can follow a path.
impl<A: PathDeclaration, P: IntoPath> PathDeclaration for Path<A, P> {}

/// A path is a part of the context of a ciphertext and of a term. So a
/// declaration with a path can encrypt.
impl<A: PathDeclaration + EncryptFold, P: IntoPath> EncryptDeclaration for Path<A, P> {}

/// A declaration with a path can decrypt too, when the declaration inside
/// has the decrypt step.
impl<A: PathDeclaration + DecryptFold, P: IntoPath> DecryptDeclaration for Path<A, P> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::walk_opened;
    use crate::encrypt::{ciphertext, outputs, passthrough};
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, pair, text, with_paths};
    use crate::{segment, CipherText, Encrypt as _, Error, StackCipher};

    /// Contexts with the one part `email`, as an outer adapter hands them.
    fn email() -> DeclarationContext {
        with_paths(["email"])
    }

    /// Encrypt the value 7 as `declaration` says, under `contexts`.
    async fn seal<D: EncryptFold>(
        cipher: &StackCipher<FakeDataKeySource>,
        declaration: D,
        contexts: DeclarationContext,
    ) -> StackCipherText {
        let mut staged = D::StagedPlaintext::default();
        let walked = 7u64.visit(declaration.sink(&mut staged)).is_ok();
        assert!(walked, "the walk should take the value");
        declaration
            .fold_encrypt(staged, &cipher.default_keyset(), contexts)
            .await
            .expect("the declaration should finish")
    }

    /// The sealed value of `encrypted`: the node under `c`.
    fn sealed_node(mut encrypted: StackCipherText) -> StackCipherText {
        outputs::take_ciphertext(&mut encrypted).expect("a ciphertext should be under `c`")
    }

    /// What `declaration` opens from `encrypted` under `contexts`, as the
    /// value that was sealed.
    async fn open<D: DecryptFold>(
        cipher: &StackCipher<FakeDataKeySource>,
        declaration: D,
        mut encrypted: StackCipherText,
        contexts: DeclarationContext,
    ) -> Result<u64, Error> {
        let opened = declaration
            .fold_decrypt(&mut encrypted, cipher.into(), contexts)
            .await?;
        walk_opened(opened)
    }

    mod given_contexts_with_no_part {
        use super::*;

        #[test]
        fn adds_its_path() {
            let path = Path(ciphertext(), segment!("users"));

            let (_, contexts) = path.inside(DeclarationContext::empty());

            assert_eq!(
                contexts.ciphertext(),
                Some(text("users")),
                "the path should be the whole ciphertext context"
            );
        }

        #[test]
        fn adds_its_path_over_a_declaration_that_is_not_a_ciphertext() {
            let path = Path(passthrough(), segment!("users"));

            let (_, contexts) = path.inside(DeclarationContext::empty());

            assert_eq!(
                contexts.ciphertext(),
                Some(text("users")),
                "the path should not depend on the declaration inside"
            );
        }
    }

    mod given_contexts_that_have_a_part {
        use super::*;

        #[test]
        fn puts_its_path_before_that_part() {
            let path = Path(ciphertext(), segment!("users"));

            let (_, contexts) = path.inside(email());

            assert_eq!(
                contexts.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the adapter's path should be before the part it was handed"
            );
        }
    }

    mod given_a_path_over_a_path {
        use super::*;

        #[test]
        fn adds_the_paths_in_the_order_of_the_calls() {
            let chained = ciphertext().path(segment!("users")).path(segment!("email"));

            let (inner, contexts) = chained.inside(DeclarationContext::empty());
            let (_, contexts) = inner.inside(contexts);

            assert_eq!(
                contexts.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the context should be `(users, email)`"
            );
        }

        #[tokio::test]
        async fn seals_under_the_first_path_then_the_second() {
            let cipher = cipher().await;
            let chained = ciphertext().path(segment!("users")).path(segment!("email"));

            let encrypted = seal(&cipher, chained, DeclarationContext::empty()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", "email"))
                .await;
            assert_eq!(
                opened.expect("`(users, email)` should open the ciphertext"),
                7,
                "the value should be sealed under `(users, email)`"
            );
        }
    }

    mod given_a_value_to_encrypt {
        use super::*;

        #[tokio::test]
        async fn walks_the_value_into_the_sink_of_the_declaration_inside() {
            let cipher = cipher().await;
            let frame = |encrypted: StackCipherText| match encrypted {
                CipherText::Map(mut outputs) => match outputs.pop() {
                    Some((_, CipherText::Passthrough(frame))) => Some(frame.0),
                    _ => None,
                },
                _ => None,
            };

            let with_path = Path(passthrough(), segment!("users"));
            let with_path = seal(&cipher, with_path, DeclarationContext::empty()).await;
            let alone = seal(&cipher, passthrough(), DeclarationContext::empty()).await;

            let alone = frame(alone);
            assert!(alone.is_some(), "a passthrough should keep a frame");
            assert_eq!(
                frame(with_path),
                alone,
                "a path should not change what the walk stages"
            );
        }

        #[tokio::test]
        async fn seals_under_its_path() {
            let cipher = cipher().await;
            let declaration = ciphertext().path(segment!("users"));

            let encrypted = seal(&cipher, declaration, DeclarationContext::empty()).await;

            let opened: Result<u64, _> = cipher.decrypt(sealed_node(encrypted), "users").await;
            assert_eq!(
                opened.expect("`users` should open the ciphertext"),
                7,
                "the value should be sealed under the path"
            );
        }

        #[tokio::test]
        async fn seals_under_its_path_then_the_part_it_is_handed() {
            let cipher = cipher().await;
            let declaration = ciphertext().path(segment!("users"));

            let encrypted = seal(&cipher, declaration, email()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", "email"))
                .await;
            assert_eq!(
                opened.expect("`(users, email)` should open the ciphertext"),
                7,
                "the value should be sealed under `(users, email)`"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;

        #[tokio::test]
        async fn opens_under_its_path() {
            let cipher = cipher().await;
            let users = || ciphertext().path(segment!("users"));
            let encrypted = seal(&cipher, users(), DeclarationContext::empty()).await;

            let opened = open(&cipher, users(), encrypted, DeclarationContext::empty()).await;

            assert_eq!(
                opened.expect("the path that sealed the value should open it"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn opens_under_its_path_then_the_part_it_is_handed() {
            let cipher = cipher().await;
            let users = || ciphertext().path(segment!("users"));
            let encrypted = seal(&cipher, users(), email()).await;

            let opened = open(&cipher, users(), encrypted, email()).await;

            assert_eq!(
                opened.expect("the same contexts should open the value"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn does_not_open_under_another_path() {
            let cipher = cipher().await;
            let users = ciphertext().path(segment!("users"));
            let teams = ciphertext().path(segment!("teams"));
            let encrypted = seal(&cipher, users, DeclarationContext::empty()).await;

            let refused = open(&cipher, teams, encrypted, DeclarationContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn does_not_open_without_the_part_it_was_sealed_with() {
            let cipher = cipher().await;
            let users = || ciphertext().path(segment!("users"));
            let encrypted = seal(&cipher, users(), email()).await;

            let refused = open(&cipher, users(), encrypted, DeclarationContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }
}
