//! The [`passthrough()`] operation.

use recipher_aead::plaintext::EncryptRef;
use recipher_aead::{Decrypt, Encrypt, EncryptSink, FrameWriter, Node, OwnedFrame, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::{DecryptFold, DecryptionDeclaration, Decrypts};
use crate::encrypt::{
    outputs, Declaration, EncryptFold, EncryptionDeclaration, Encrypts, PathLabelling, WalkError,
};
use crate::error::refusal::{self, Reason};
use crate::{Buffer, Error, KeysetCipher, PassthroughFrame, Pending, StackCipherText, Unspecified};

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
/// Decryption reads the value back from the frame. It requests no key,
/// and it checks nothing: the value is what the encrypted value has now.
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

    #[cfg(feature = "dynamic")]
    fn to_dynamic(
        self,
        _: crate::context::OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        Ok(crate::dynamic::DynamicDeclaration::Passthrough)
    }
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

    /// A passthrough keeps every null in the clear, as the frame writes it.
    fn is_omitted(_: &Self::StagedPlaintext) -> bool {
        false
    }
}

/// A passthrough takes no path. So only
/// [`PathDeclaration`](crate::encrypt::PathDeclaration) refuses one.
impl<Segment> PathLabelling<Segment> for Passthrough {}

/// A passthrough has no context to need. So it can encrypt.
impl EncryptionDeclaration for Passthrough {}

/// A passthrough takes a value of any shape.
impl<V> Encrypts<V> for Passthrough
where
    V: Encrypt,
{
    type Encrypted = StackCipherText;

    fn stage(&self, value: V, staged: &mut Self::StagedPlaintext) -> Result<(), WalkError> {
        value.visit(self.sink(staged)).map(drop)
    }
}

/// Read the value back from its frame, under the key `passthrough`.
///
/// No key is requested. The context is not used. The value is **not
/// authenticated**: it is what the encrypted value has now.
///
/// The value comes back as the tree of plaintext that an opened
/// ciphertext is. So the caller's type reads it as it reads an opened
/// value.
impl DecryptFold for Passthrough {
    type DecryptPartitions = ();
    type DecryptBinds = ();

    fn fold_decrypt<'a, K>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        _: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let read = outputs::take_passthrough(encrypted).and_then(|frame| plaintext_of(&frame));
        Pending::ready(cipher, read)
    }
}

/// A passthrough has no context to need. So it can decrypt.
impl DecryptionDeclaration for Passthrough {}

/// A passthrough holds a value of any shape. So it decrypts into any
/// type, and the value is checked against the type when the code runs.
impl<T> Decrypts<T> for Passthrough where T: Decrypt {}

/// Read the value in `frame` into a tree of plaintext. A decrypted value
/// has that form.
///
/// A passthrough value can have any shape. So this function reads the
/// value with the encrypting sink of `recipher-aead`. That sink keeps a
/// value of every shape.
///
/// # Errors
///
/// `not_passthrough` when the bytes are not the frame of one value that
/// the encrypting sink can keep. Nothing authenticates the bytes. So
/// anyone who can write the encrypted value can cause this refusal.
fn plaintext_of(frame: &PassthroughFrame) -> Result<Node<Plaintext>, Error> {
    let not_a_value = || refusal::Error::bad_record(Reason::NotPassthrough).into_crate();
    let value = frame.parse().map_err(|_| not_a_value())?;
    let mut staged = None;
    value
        .visit_ref(EncryptSink::<Unspecified, _>::into(&mut staged))
        .map_err(|_| not_a_value())?;
    staged.ok_or_else(not_a_value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{CipherText, StackCipher};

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

    mod given_an_encrypted_value {
        use super::*;
        use crate::{Decrypt, Encrypt};

        /// The reason of a refusal of the caller's input.
        fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
            match result {
                Err(Error::Input(refusal)) => refusal.reason(),
                _ => None,
            }
        }

        /// What a passthrough reads back, after it kept `value`.
        async fn kept_then_read<V, T>(value: V) -> Result<T, Error>
        where
            V: Encrypt,
            T: Decrypt + zeroize::Zeroize,
        {
            let cipher = cipher().await;
            let encrypted = passthrough()
                .encrypt(value, &cipher.default_keyset())
                .await
                .expect("a passthrough should encrypt");
            passthrough().decrypt(encrypted, &cipher).await
        }

        #[tokio::test]
        async fn reads_an_integer_back() {
            let read: Result<u64, _> = kept_then_read(7u64).await;

            assert_eq!(read.ok(), Some(7), "the integer should be read back");
        }

        #[tokio::test]
        async fn reads_text_back() {
            let read: Result<String, _> = kept_then_read("ada").await;

            assert_eq!(
                read.ok().as_deref(),
                Some("ada"),
                "the text should be read back"
            );
        }

        #[tokio::test]
        async fn reads_a_list_back() {
            let read: Result<Vec<u16>, _> = kept_then_read(vec![1u16, 2, 3]).await;

            assert_eq!(
                read.ok(),
                Some(vec![1, 2, 3]),
                "the list should be read back"
            );
        }

        #[tokio::test]
        async fn reads_an_absent_value_back() {
            let read: Result<Option<u32>, _> = kept_then_read(None::<u32>).await;

            assert_eq!(
                read.ok(),
                Some(None),
                "an absent value of a fixed width should be read back as absent"
            );
        }

        #[tokio::test]
        async fn reads_a_present_value_of_an_optional_type_back() {
            let read: Result<Option<u32>, _> = kept_then_read(Some(9u32)).await;

            assert_eq!(
                read.ok(),
                Some(Some(9)),
                "a present value should be read back as present"
            );
        }

        #[tokio::test]
        async fn is_an_opened_type_error_for_another_type() {
            let read: Result<String, _> = kept_then_read(7u64).await;

            assert!(
                matches!(read, Err(Error::OpenedType { .. })),
                "expected `Error::OpenedType`, got: {read:?}"
            );
        }

        #[tokio::test]
        async fn reads_the_same_value_under_any_context() {
            let cipher = cipher().await;
            let mut encrypted = keep(&cipher, OuterContext::empty()).await;

            let read = passthrough()
                .fold_decrypt(&mut encrypted, (&cipher).into(), with_paths(["users"]))
                .await
                .and_then(crate::cipher::walk_opened::<u64>);

            assert_eq!(
                read.ok(),
                Some(7),
                "a context should not change a value in the clear"
            );
        }

        #[tokio::test]
        async fn takes_its_output_out_of_the_encrypted_value() {
            let cipher = cipher().await;
            let mut encrypted = keep(&cipher, OuterContext::empty()).await;

            let _ = passthrough()
                .fold_decrypt(&mut encrypted, (&cipher).into(), OuterContext::empty())
                .await;

            assert_eq!(
                entries(encrypted),
                [],
                "the output under `passthrough` should be taken"
            );
        }

        #[tokio::test]
        async fn refuses_a_value_with_no_node_under_passthrough() {
            let cipher = cipher().await;
            let encrypted = CipherText::Map(Vec::new());

            let read: Result<u64, _> = passthrough().decrypt(encrypted, &cipher).await;

            assert_eq!(
                reason(&read),
                Some(Reason::NoPassthroughNode),
                "a value with no `passthrough` should be refused, got: {read:?}"
            );
        }

        #[tokio::test]
        async fn refuses_bytes_that_are_not_a_frame() {
            let cipher = cipher().await;
            let not_a_frame = CipherText::Passthrough(PassthroughFrame(vec![0xF0]));
            let encrypted = CipherText::Map(vec![("passthrough".to_owned(), not_a_frame)]);

            let read: Result<u64, _> = passthrough().decrypt(encrypted, &cipher).await;

            assert_eq!(
                reason(&read),
                Some(Reason::NotPassthrough),
                "bytes that are not a frame should be refused, got: {read:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_frame_that_is_cut_short() {
            let cipher = cipher().await;
            let mut frame = frame_of_seven();
            let _ = frame.pop();
            let cut = CipherText::Passthrough(PassthroughFrame(frame));
            let encrypted = CipherText::Map(vec![("passthrough".to_owned(), cut)]);

            let read: Result<u64, _> = passthrough().decrypt(encrypted, &cipher).await;

            assert_eq!(
                reason(&read),
                Some(Reason::NotPassthrough),
                "a frame that is cut short should be refused, got: {read:?}"
            );
        }
    }
}
