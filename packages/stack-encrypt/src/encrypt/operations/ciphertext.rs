//! The [`ciphertext()`] operation.

use recipher_aead::{EncryptSink, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::DecryptFold;
use crate::encrypt::{
    outputs, BindDeclaration, Declaration, EncryptFold, PartitionDeclaration, PathDeclaration,
};
use crate::target::core::{open_plaintext_pending, seal_pending};
use crate::{
    Context, ContextPiece, Descriptor, EmptyError, Error, IntoAad as _, KeysetCipher, Node,
    Pending, StackCipherText, Unspecified,
};

/// Seal the value. [`ciphertext()`] returns it.
#[derive(Clone, Copy)]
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

impl PrivateTrait for Ciphertext {}

impl Declaration for Ciphertext {
    type GivenPartitions = ();
    type GivenBinds = ();
}

impl EncryptFold for Ciphertext {
    /// The value as a tree of plaintext leaves, or `None` before the walk.
    type StagedPlaintext = Option<Node<Plaintext>>;
    type Sink<'s> = EncryptSink<Unspecified, &'s mut Option<Node<Plaintext>>>;

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        EncryptSink::into(staged)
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
        let Some(tree) = staged else {
            return Pending::failed(cipher, Error::Aead);
        };
        let under = match Under::new(&outer) {
            Ok(under) => under,
            Err(error) => return Pending::failed(cipher, error),
        };
        seal_pending(cipher, tree, under.aad, under.descriptor)
            .under_context(under.context.clone(), under.context)
            .map(outputs::ciphertext)
    }
}

impl DecryptFold for Ciphertext {
    fn fold_decrypt<'a, K>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let sealed = match outputs::take_ciphertext(encrypted) {
            Ok(sealed) => sealed,
            Err(error) => return Pending::failed(cipher, error),
        };
        let under = match Under::new(&outer) {
            Ok(under) => under,
            Err(error) => return Pending::failed(cipher, error),
        };
        open_plaintext_pending(cipher, sealed, under.aad, under.descriptor)
            .under_context(under.context.clone(), under.context)
    }
}

/// What a ciphertext is sealed and opened under.
///
/// Sealing and opening both read it from the outer context, here. So the
/// two use the same descriptor and the same AAD.
struct Under {
    /// The context of the ciphertext.
    context: ContextPiece<'static>,
    /// What the data keys are requested under.
    descriptor: Descriptor,
    /// What each leaf's AAD is derived from.
    aad: Context<'static>,
}

impl Under {
    /// # Errors
    ///
    /// - An `EmptyError` when the ciphertext context has no part. A
    ///   declaration that can run has a part in it. So this refusal is for
    ///   an `OuterContext` that this crate made with no part.
    /// - [`Error::DescriptorTooLong`] when the descriptor of the context is
    ///   too long.
    fn new(outer: &OuterContext) -> Result<Self, Error> {
        outer.check()?;
        let context = outer
            .ciphertext()
            .ok_or_else(|| Error::Other(Box::new(EmptyError)))?;
        let descriptor = Descriptor::from_piece(&context);
        descriptor.check()?;
        let aad = context.clone().into_aad().into_owned();
        Ok(Self {
            context,
            descriptor,
            aad,
        })
    }
}

/// A ciphertext takes a path.
impl PathDeclaration for Ciphertext {}

/// A ciphertext takes a partition.
impl PartitionDeclaration for Ciphertext {}

/// A ciphertext takes a bind.
impl BindDeclaration for Ciphertext {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::walk_opened;
    use crate::error::refusal::Reason;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{CipherText, Encrypt as _, StackCipher};

    // A declaration that can run has a part in its context, so no public
    // call reaches these cases. The tests call the steps themselves.

    /// The outer context of a declaration with the one path `users`.
    fn users() -> OuterContext {
        with_paths(["users"])
    }

    /// The value 7, sealed with `outer`.
    async fn seal(
        cipher: &StackCipher<FakeDataKeySource>,
        outer: OuterContext,
    ) -> Result<StackCipherText, Error> {
        let declaration = ciphertext();
        let mut staged = None;
        let walked = 7u64.visit(declaration.sink(&mut staged)).is_ok();
        assert!(walked, "the walk should take the value");
        declaration
            .fold_encrypt(staged, &cipher.default_keyset(), outer)
            .await
    }

    mod given_a_walked_value {
        use super::*;

        #[tokio::test]
        async fn gives_one_output_under_c() {
            let cipher = cipher().await;

            let encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let keys: Vec<&str> = match &encrypted {
                CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.as_str()).collect(),
                _ => Vec::new(),
            };
            assert_eq!(keys, ["c"], "the sealed value should be the one output");
        }

        #[tokio::test]
        async fn seals_under_the_ciphertext_context() {
            let cipher = cipher().await;

            let mut encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let sealed = outputs::take_ciphertext(&mut encrypted).expect("a node under `c`");
            let opened: Result<u64, _> = cipher.decrypt(sealed, "users").await;
            assert_eq!(
                opened.expect("`users` should open the ciphertext"),
                7,
                "the value should be sealed under the context it was handed"
            );
        }
    }

    mod given_no_walked_value {
        use super::*;

        #[tokio::test]
        async fn refuses_to_seal() {
            let cipher = cipher().await;

            let refused = ciphertext()
                .fold_encrypt(None, &cipher.default_keyset(), users())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }

    mod given_a_context_with_no_part {
        use super::*;

        #[tokio::test]
        async fn refuses_to_seal() {
            let cipher = cipher().await;

            let refused = seal(&cipher, OuterContext::empty()).await.err();

            assert!(
                matches!(&refused, Some(Error::Other(error)) if error.is::<EmptyError>()),
                "expected an `EmptyError`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_to_open() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let refused = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(&refused, Some(Error::Other(error)) if error.is::<EmptyError>()),
                "expected an `EmptyError`, got: {refused:?}"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;

        #[tokio::test]
        async fn opens_the_value_that_was_sealed() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let opened = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), users())
                .await
                .expect("the same context should open the value");

            let value: Option<u64> = walk_opened(opened).ok();
            assert_eq!(
                value,
                Some(7),
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn does_not_open_under_another_context() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");
            let teams = with_paths(["teams"]);

            let refused = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), teams)
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn takes_the_ciphertext_out_of_it() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, users())
                .await
                .expect("the value should be sealed");

            let _ = ciphertext().fold_decrypt(&mut encrypted, (&cipher).into(), users());

            assert!(
                matches!(&encrypted, CipherText::Map(outputs) if outputs.is_empty()),
                "the operation should take the output that it opens"
            );
        }
    }

    mod given_no_ciphertext_output {
        use super::*;

        #[tokio::test]
        async fn refuses_to_open() {
            let cipher = cipher().await;
            let mut encrypted = CipherText::Map(Vec::new());

            let refused = ciphertext()
                .fold_decrypt(&mut encrypted, (&cipher).into(), users())
                .await
                .err();

            let reason = match &refused {
                Some(Error::Input(refusal)) => refusal.reason(),
                _ => None,
            };
            assert_eq!(
                reason,
                Some(Reason::NoCiphertextNode),
                "an encrypted value with no `c` should be refused, got: {refused:?}"
            );
        }
    }
}
