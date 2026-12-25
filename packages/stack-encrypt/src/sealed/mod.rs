//! Encrypted output: one sealed value, a [`SealedValue`], and a
//! [`StackCipherText`] tree of them.

pub(crate) mod ciphertext;
mod value;

pub use value::visitor::{
    MapReader, Reader, SequenceReader, StackCipherTextVisitor, Transcode, Visitor,
};
pub use value::{SealedValue, SealedValueError};

/// The value of a label, read from the frame of a label node.
///
/// [`Visitor::label`] is given that frame. The value has the form that
/// encryption writes:
///
/// | The label | The value |
/// |---|---|
/// | A path, with every segment labelled | A list of the segments, each as text |
/// | A labelled [`TenantId`](crate::context::TenantId) or [`UniqueId`](crate::context::UniqueId) | The value alone: text, bytes, or an integer |
///
/// It is `None` when the bytes are not the frame of such a value. Nothing
/// authenticates a label node. So anyone who can write the encrypted value
/// can change the value, or make it `None`.
///
/// ```
/// use stack_encrypt::context::label;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::sealed::label_value;
/// use stack_encrypt::{segment, CipherText, ContextPiece, StackCipher};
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
///
/// let stored = ciphertext()
///     .path(label(segment!("users")))
///     .path(label(segment!("email")))
///     .encrypt("ada@example.com", &keyset)
///     .await?;
///
/// // The label of the path is under `path`.
/// let CipherText::Map(outputs) = stored else {
///     panic!("a ciphertext writes a map of outputs");
/// };
/// let path = outputs.iter().find_map(|(key, node)| match node {
///     CipherText::Label(frame) if key == "path" => label_value(frame),
///     _ => None,
/// });
/// assert_eq!(
///     path,
///     Some(ContextPiece::List(vec![
///         ContextPiece::Text("users".into()),
///         ContextPiece::Text("email".into()),
///     ]))
/// );
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
pub fn label_value(frame: &crate::PassthroughFrame) -> Option<crate::ContextPiece<'static>> {
    crate::context::value_in(frame)
}

/// The frame of the value of a label, as encryption writes it in a label
/// node.
///
/// It is the inverse of [`label_value`]. A type that stores a label in a
/// shape of its own gives the label back to a [`Visitor`] as a label node.
/// [`Visitor::label`] takes this frame.
///
/// | The value | In the frame |
/// |---|---|
/// | Text | Text |
/// | Bytes | Bytes |
/// | An integer | An integer of the same width |
/// | A list | A sequence of its values |
///
/// Nothing authenticates a label node. Decryption reads the label of the
/// path, and compares it with the path of the declaration. A label that
/// differs is refused before any key is requested.
///
/// ```
/// use stack_encrypt::sealed::{label_frame, label_value};
/// use stack_encrypt::ContextPiece;
///
/// // The label of the path `users`, `email`.
/// let path = ContextPiece::List(vec![
///     ContextPiece::Text("users".into()),
///     ContextPiece::Text("email".into()),
/// ]);
///
/// let frame = label_frame(path.clone())?;
/// assert_eq!(label_value(&frame), Some(path));
/// # Ok::<(), stack_encrypt::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Input`](crate::Error::Input) with the reason
/// [`LabelKind`](crate::error::refusal::Reason::LabelKind) when the value,
/// or a value in a list, is not text, bytes, an integer, or a list.
pub fn label_frame(
    value: crate::ContextPiece<'static>,
) -> Result<crate::PassthroughFrame, crate::Error> {
    crate::context::frame_of(&value)
}

/// The recursive ciphertext container produced by [`StackCipher`](crate::StackCipher): vitaminc's
/// ciphertext tree ([`Node`](recipher_aead::Node)) over [`SealedValue`] leaves. Its shape
/// mirrors the encrypted plaintext: a scalar, `None` included, yields
/// `Single`, a `Vec` yields `Sequence` (or `EmptySequence`), a `HashMap` or
/// struct yields `Map` (or `EmptyMap`). Map keys are stored in the clear but
/// bound into their value's AAD. A passthrough subtree travels in the clear
/// as a [`PassthroughFrame`](crate::PassthroughFrame): the subtree's
/// frame bytes.
pub type StackCipherText = recipher_aead::Node<SealedValue>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::refusal::Reason;
    use crate::tests::text;
    use crate::{ContextPiece, Error};

    /// The reason of a refusal of the caller's input.
    fn reason<T>(result: &Result<T, Error>) -> Option<Reason> {
        match result {
            Err(Error::Input(refusal)) => refusal.reason(),
            _ => None,
        }
    }

    mod given_the_value_of_a_label {
        use super::*;

        #[test]
        fn writes_a_frame_that_label_value_reads_back() {
            let values = [
                text("acme"),
                ContextPiece::Bytes(vec![1u8, 2, 3].into()),
                ContextPiece::U64(7),
                ContextPiece::I128(-7),
                ContextPiece::List(vec![text("users"), text("email")]),
                ContextPiece::List(Vec::new()),
            ];

            for value in values {
                let frame = label_frame(value.clone()).expect("the value should have a frame");

                assert_eq!(
                    label_value(&frame),
                    Some(value.clone()),
                    "the value should be read back as it was written: {value:?}"
                );
            }
        }
    }

    mod given_a_value_that_no_label_has {
        use super::*;

        #[test]
        fn refuses_a_unit() {
            let refused = label_frame(ContextPiece::Unit);

            assert_eq!(
                reason(&refused),
                Some(Reason::LabelKind),
                "a unit should be refused, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_list_with_a_unit() {
            let refused = label_frame(ContextPiece::List(vec![text("users"), ContextPiece::Unit]));

            assert_eq!(
                reason(&refused),
                Some(Reason::LabelKind),
                "a list with a unit should be refused, got: {refused:?}"
            );
        }
    }
}
