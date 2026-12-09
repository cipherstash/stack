//! The [`ciphertext()`] operation.

use recipher_aead::{EncryptSink, Plaintext};

use crate::context::DeclarationContext;
use crate::encrypt::{Declaration, Outputs, PathDeclaration};
use crate::target::core::seal_pending;
use crate::{
    Descriptor, EmptyError, Error, IntoAad as _, KeysetCipher, Node, Pending, Unspecified,
};

/// Seal the value. [`ciphertext()`] returns it.
pub struct Ciphertext;

/// Seal the value, under the ciphertext context of the declaration.
///
/// The output is the sealed value, under the key `c`.
///
/// A ciphertext needs a context. So this declaration cannot run until an
/// adapter gives it one, such as
/// [`path`](crate::encrypt::PathDeclaration::path).
pub fn ciphertext() -> Ciphertext {
    Ciphertext
}

impl Declaration for Ciphertext {
    /// The value as a tree of plaintext leaves, or `None` before the walk.
    type Staged = Option<Node<Plaintext>>;
    type Sink<'s> = EncryptSink<Unspecified, &'s mut Option<Node<Plaintext>>>;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        EncryptSink::into(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, Outputs, K> {
        let Some(tree) = staged else {
            return Pending::failed(cipher, Error::Aead);
        };
        // A declaration that can run has a part in this context. This
        // refusal is for a `DeclarationContext` that this crate made with no
        // part.
        let Some(context) = contexts.ciphertext() else {
            return Pending::failed(cipher, Error::Other(Box::new(EmptyError)));
        };
        let descriptor = Descriptor::from_piece(&context);
        if let Err(error) = descriptor.check() {
            return Pending::failed(cipher, error);
        }
        let aad = context.clone().into_aad().into_owned();
        seal_pending(cipher, tree, aad, descriptor)
            .under_context(context.clone(), context)
            .map(Outputs::ciphertext)
    }
}

/// A ciphertext takes a path.
impl PathDeclaration for Ciphertext {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::probe::cipher;
    use crate::Encrypt as _;

    mod given_a_context_with_no_part {
        use super::*;

        #[tokio::test]
        async fn refuses_to_seal() {
            let cipher = cipher().await;
            let declaration = ciphertext();
            let mut staged = None;
            let walked = 7u64.visit(declaration.sink(&mut staged)).is_ok();
            assert!(walked, "the walk should take the value");

            let refused = declaration
                .finish(
                    staged,
                    &cipher.default_keyset(),
                    DeclarationContext::empty(),
                )
                .await
                .err();

            assert!(
                matches!(&refused, Some(Error::Other(error)) if error.is::<EmptyError>()),
                "expected an `EmptyError`, got: {refused:?}"
            );
        }
    }
}
