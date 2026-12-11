//! The [`Path`] adapter.

use recipher_aead::{Node, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{IntoPath, OuterContext};
use crate::decrypt::{DecryptFold, DecryptionDeclaration};
use crate::encrypt::{
    BindDeclaration, Ciphertext, Declaration, EncryptFold, EncryptionDeclaration,
    PartitionDeclaration, PathDeclaration,
};
use crate::{KeysetCipher, Pending, StackCipherText};

/// A declaration with a path. See [`Declaration::path`].
#[derive(Clone, Copy)]
pub struct Path<A, P>(pub(crate) A, pub(crate) P);

impl<A, P> Path<A, P>
where
    P: IntoPath,
{
    /// The declaration inside, and `outer` with this adapter's path
    /// added. Encryption and decryption both call it, so the two add the
    /// same part.
    fn inside(self, mut outer: OuterContext) -> (A, OuterContext) {
        let path = self.1.into_path(&mut outer);
        (self.0, outer.preceded_by_path(path))
    }
}

impl<A, P> PrivateTrait for Path<A, P> {}

impl<A, P> Declaration for Path<A, P>
where
    A: Declaration,
    P: IntoPath,
{
    type GivenPartitions = A::GivenPartitions;
    type GivenBinds = A::GivenBinds;
}

impl<A, P> EncryptFold for Path<A, P>
where
    A: EncryptFold,
    P: IntoPath,
{
    type StagedPlaintext = A::StagedPlaintext;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        self.0.sink(staged)
    }

    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        let (inside, outer) = self.inside(outer);
        inside.fold_encrypt(staged, cipher, outer)
    }
}

impl<A, P> DecryptFold for Path<A, P>
where
    A: DecryptFold,
    P: IntoPath,
{
    fn fold_decrypt<'a, K>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (inside, outer) = self.inside(outer);
        inside.fold_decrypt(encrypted, cipher, outer)
    }
}

/// A path can follow a path.
impl<A, P> PathDeclaration for Path<A, P>
where
    A: PathDeclaration,
    P: IntoPath,
{
}

// A partition or a bind needs a path before it. So the first declaration
// that takes one is a path over an operation, and not the operation.

/// A partition can follow the path of a ciphertext.
impl<P> PartitionDeclaration for Path<Ciphertext, P> where P: IntoPath {}

/// A partition can follow a later path too.
impl<A, Q, P> PartitionDeclaration for Path<Path<A, Q>, P>
where
    Path<A, Q>: PartitionDeclaration,
    P: IntoPath,
{
}

/// A bind can follow the path of a ciphertext.
impl<P> BindDeclaration for Path<Ciphertext, P> where P: IntoPath {}

/// A bind can follow a later path too, when the declaration inside takes
/// a bind.
impl<A, Q, P> BindDeclaration for Path<Path<A, Q>, P>
where
    Path<A, Q>: BindDeclaration,
    P: IntoPath,
{
}

/// A path is a part of the context of a ciphertext and of a term. So a
/// declaration with a path can encrypt.
impl<A, P> EncryptionDeclaration for Path<A, P>
where
    A: PathDeclaration + EncryptFold,
    P: IntoPath,
{
}

/// A declaration with a path can decrypt too, when the declaration inside
/// has the decrypt step.
impl<A, P> DecryptionDeclaration for Path<A, P>
where
    A: PathDeclaration + DecryptFold,
    P: IntoPath,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::{ciphertext, passthrough};
    use crate::tests::{cipher, open, pair, seal, sealed_node, text, with_paths};
    use crate::{segment, CipherText, Error};

    /// An outer context with the one part `email`, as an outer adapter
    /// hands it.
    fn email() -> OuterContext {
        with_paths(["email"])
    }

    mod given_contexts_with_no_part {
        use super::*;

        #[test]
        fn adds_its_path() {
            let path = Path(ciphertext(), segment!("users"));

            let (_, outer) = path.inside(OuterContext::empty());

            assert_eq!(
                outer.ciphertext(),
                Some(text("users")),
                "the path should be the whole ciphertext context"
            );
        }

        #[test]
        fn adds_its_path_over_a_declaration_that_is_not_a_ciphertext() {
            let path = Path(passthrough(), segment!("users"));

            let (_, outer) = path.inside(OuterContext::empty());

            assert_eq!(
                outer.ciphertext(),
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

            let (_, outer) = path.inside(email());

            assert_eq!(
                outer.ciphertext(),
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

            let (inner, outer) = chained.inside(OuterContext::empty());
            let (_, outer) = inner.inside(outer);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the context should be `(users, email)`"
            );
        }

        #[tokio::test]
        async fn seals_under_the_first_path_then_the_second() {
            let cipher = cipher().await;
            let chained = ciphertext().path(segment!("users")).path(segment!("email"));

            let encrypted = seal(&cipher, chained, OuterContext::empty()).await;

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
            let with_path = seal(&cipher, with_path, OuterContext::empty()).await;
            let alone = seal(&cipher, passthrough(), OuterContext::empty()).await;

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

            let encrypted = seal(&cipher, declaration, OuterContext::empty()).await;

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

    mod given_a_segment_that_is_not_plain {
        use super::*;
        use crate::context::PathSegment;
        use crate::plan::PlanError;
        use crate::{nonempty, LabelError};

        /// A segment that `segment!` refuses, made without the macro.
        fn joined() -> PathSegment {
            PathSegment::__checked(nonempty!("users/email"))
        }

        #[tokio::test]
        async fn does_not_encrypt() {
            let cipher = cipher().await;

            let refused = ciphertext()
                .path(joined())
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .err();

            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(PlanError::ContextLabel(
                        LabelError::Separator { index: 0 }
                    )))
                ),
                "expected `PlanError::ContextLabel`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn does_not_decrypt() {
            let cipher = cipher().await;
            let encrypted = ciphertext()
                .path(segment!("users"))
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("a plain segment should encrypt");

            let refused = ciphertext()
                .path(joined())
                .decrypt::<u64, _>(encrypted, &cipher)
                .await
                .err();

            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(PlanError::ContextLabel(
                        LabelError::Separator { index: 0 }
                    )))
                ),
                "expected `PlanError::ContextLabel`, got: {refused:?}"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;

        #[tokio::test]
        async fn opens_under_its_path() {
            let cipher = cipher().await;
            let users = || ciphertext().path(segment!("users"));
            let encrypted = seal(&cipher, users(), OuterContext::empty()).await;

            let opened = open(&cipher, users(), encrypted, OuterContext::empty()).await;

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
                opened.expect("the same outer should open the value"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn does_not_open_under_another_path() {
            let cipher = cipher().await;
            let users = ciphertext().path(segment!("users"));
            let teams = ciphertext().path(segment!("teams"));
            let encrypted = seal(&cipher, users, OuterContext::empty()).await;

            let refused = open(&cipher, teams, encrypted, OuterContext::empty())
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

            let refused = open(&cipher, users(), encrypted, OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }
}
