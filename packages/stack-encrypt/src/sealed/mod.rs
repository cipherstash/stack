//! Encrypted output: one sealed value, a [`SealedValue`], and a
//! [`StackCipherText`] tree of them.

pub(crate) mod ciphertext;
mod value;

pub use value::visitor::{MapReader, Reader, SequenceReader, Transcode, Visitor};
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

/// The recursive ciphertext container produced by [`StackCipher`](crate::StackCipher): vitaminc's
/// ciphertext tree ([`Node`](recipher_aead::Node)) over [`SealedValue`] leaves. Its shape
/// mirrors the encrypted plaintext: a scalar, `None` included, yields
/// `Single`, a `Vec` yields `Sequence` (or `EmptySequence`), a `HashMap` or
/// struct yields `Map` (or `EmptyMap`). Map keys are stored in the clear but
/// bound into their value's AAD. A passthrough subtree travels in the clear
/// as a [`PassthroughFrame`](crate::PassthroughFrame): the subtree's
/// frame bytes.
pub type StackCipherText = recipher_aead::Node<SealedValue>;
