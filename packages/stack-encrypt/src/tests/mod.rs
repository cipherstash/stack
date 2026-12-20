//! What the unit tests of this crate share.

use recipher_aead::plaintext::Sink as _;

use crate::cipher::walk_opened;
use crate::context::OuterContext;
use crate::decrypt::DecryptFold;
use crate::encrypt::{outputs, EncryptFold};
use crate::kms::FakeDataKeySource;
use crate::{ContextPiece, Encrypt as _, Error, StackCipher, StackCipherText};

/// A cipher over the fake key source.
pub(crate) async fn cipher() -> StackCipher<FakeDataKeySource> {
    StackCipher::builder()
        .kms(FakeDataKeySource::new())
        .init()
        .await
        .expect("build cipher")
}

/// A context part of text.
pub(crate) fn text(part: &'static str) -> ContextPiece<'static> {
    ContextPiece::Text(part.into())
}

/// The context `(first, second)`.
pub(crate) fn pair(
    first: ContextPiece<'static>,
    second: ContextPiece<'static>,
) -> ContextPiece<'static> {
    ContextPiece::List(vec![first, second])
}

/// The outer context of a declaration with `paths`, in the order of the
/// calls.
/// The adapter of the last call runs first, so the last path is added
/// first.
pub(crate) fn with_paths<const N: usize>(paths: [&'static str; N]) -> OuterContext {
    paths
        .into_iter()
        .rev()
        .fold(OuterContext::empty(), |outer, path| {
            outer.preceded_by_path(text(path))
        })
}

/// Encrypt the value 7 as `declaration` says, under `outer`.
pub(crate) async fn seal<D>(
    cipher: &StackCipher<FakeDataKeySource>,
    declaration: D,
    outer: OuterContext,
) -> StackCipherText
where
    D: EncryptFold,
{
    let mut staged = D::StagedPlaintext::default();
    let walked = 7u64.visit(declaration.sink(&mut staged).checked()).is_ok();
    assert!(walked, "the walk should take the value");
    declaration
        .fold_encrypt(staged, &cipher.default_keyset(), outer)
        .await
        .expect("the declaration should finish")
}

/// The sealed value of `encrypted`: the node under `c`.
pub(crate) fn sealed_node(encrypted: StackCipherText) -> StackCipherText {
    outputs::split_ciphertext(encrypted)
        .map(|(sealed, _)| sealed)
        .expect("a ciphertext should be under `c`")
}

/// What `declaration` opens from `encrypted` under `outer`, as the value
/// that was sealed.
pub(crate) async fn open<D>(
    cipher: &StackCipher<FakeDataKeySource>,
    declaration: D,
    encrypted: StackCipherText,
    outer: OuterContext,
) -> Result<u64, Error>
where
    D: DecryptFold,
{
    let opened = declaration
        .fold_decrypt(encrypted, cipher.into(), outer.at_decryption())
        .await?;
    walk_opened(opened)
}
