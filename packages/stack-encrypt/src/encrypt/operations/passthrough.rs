//! The [`passthrough()`] operation.

use recipher_aead::{FrameWriter, OwnedFrame};

use crate::__private::PrivateTrait;
use crate::context::OuterContext;
use crate::encrypt::{outputs, Declaration, EncryptFold, EncryptionDeclaration, WalkError};
use crate::{Buffer, Error, KeysetCipher, PassthroughFrame, Pending, StackCipherText};

/// Keep the value in the clear. [`passthrough()`] returns it.
#[derive(Clone, Copy)]
pub struct Passthrough;

/// Keep the value in the clear.
///
/// The output is the value's frame, under the key `passthrough`. It is
/// **not encrypted and not authenticated**. Nothing ties it to the
/// ciphertexts beside it. So anyone who can write the encrypted record can
/// change this value, and no check finds the change.
///
/// To keep a value readable and find a change to it, seal the value, and
/// give it an equality index for lookup.
///
/// This declaration has no context. So it takes no path, and it can run
/// as it is.
///
/// It does not decrypt.
pub fn passthrough() -> Passthrough {
    Passthrough
}

/// What [`Passthrough`] stages: the bytes of the value's frame.
pub struct PassthroughStaged(Buffer);

impl Default for PassthroughStaged {
    fn default() -> Self {
        Self(Buffer::new())
    }
}

impl PrivateTrait for Passthrough {}

impl Declaration for Passthrough {
    type GivenPartitions = ();
    type GivenBinds = ();
}

impl EncryptFold for Passthrough {
    type StagedPlaintext = PassthroughStaged;
    type Sink<'s> = FrameWriter<'s, WalkError>;

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        FrameWriter::reporting(&mut staged.0, 0)
    }

    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        _: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        // `from_buffer` refuses bytes that are not one whole frame, such as
        // the bytes of a walk that wrote nothing.
        let output = OwnedFrame::from_buffer(staged.0)
            .map(|frame| PassthroughFrame(frame.frame().as_bytes().to_vec()))
            .map(outputs::passthrough)
            .map_err(|_| Error::Aead);
        Pending::ready(cipher, output)
    }
}

/// A passthrough has no context to need. So it can encrypt.
impl EncryptionDeclaration for Passthrough {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{CipherText, Encrypt as _, StackCipher};

    /// The value 7, kept in the clear under `outer`.
    async fn keep(cipher: &StackCipher<FakeDataKeySource>, outer: OuterContext) -> StackCipherText {
        let declaration = passthrough();
        let mut staged = PassthroughStaged::default();
        let walked = 7u64.visit(declaration.sink(&mut staged)).is_ok();
        assert!(walked, "the walk should take the value");
        declaration
            .fold_encrypt(staged, &cipher.default_keyset(), outer)
            .await
            .expect("a passthrough should finish")
    }

    /// Each output of `encrypted`: its key, and its frame when it is a value
    /// in the clear.
    fn entries(encrypted: StackCipherText) -> Vec<(String, Option<Vec<u8>>)> {
        match encrypted {
            CipherText::Map(outputs) => outputs
                .into_iter()
                .map(|(key, node)| match node {
                    CipherText::Passthrough(frame) => (key, Some(frame.0)),
                    _ => (key, None),
                })
                .collect(),
            other => panic!("expected a map of outputs, got: {other:?}"),
        }
    }

    /// The frame of the value 7.
    fn frame_of_seven() -> Vec<u8> {
        let buffer = recipher_aead::to_frame(7u64).expect("7 should have a frame");
        let frame = OwnedFrame::from_buffer(buffer).expect("the frame should be whole");
        frame.frame().as_bytes().to_vec()
    }

    mod given_a_walked_value {
        use super::*;

        #[tokio::test]
        async fn gives_the_frame_of_the_value_under_passthrough() {
            let cipher = cipher().await;

            let kept = keep(&cipher, OuterContext::empty()).await;

            assert_eq!(
                entries(kept),
                [("passthrough".to_owned(), Some(frame_of_seven()))],
                "the one output should be the frame of the value"
            );
        }

        #[tokio::test]
        async fn gives_the_same_output_under_any_contexts() {
            let cipher = cipher().await;
            let kept = keep(&cipher, with_paths(["users"])).await;

            assert_eq!(
                entries(kept),
                [("passthrough".to_owned(), Some(frame_of_seven()))],
                "a context should not change a value in the clear"
            );
        }
    }

    mod given_no_walked_value {
        use super::*;

        #[tokio::test]
        async fn refuses_to_finish() {
            let cipher = cipher().await;

            let refused = passthrough()
                .fold_encrypt(
                    PassthroughStaged::default(),
                    &cipher.default_keyset(),
                    OuterContext::empty(),
                )
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }
}
