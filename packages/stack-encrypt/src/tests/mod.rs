//! What the unit tests of this crate share.

use crate::context::DeclarationContext;
use crate::kms::FakeDataKeySource;
use crate::{ContextPiece, StackCipher};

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

/// The contexts of a declaration with `paths`, in the order of the calls.
/// The adapter of the last call runs first, so the last path is added
/// first.
pub(crate) fn with_paths<const N: usize>(paths: [&'static str; N]) -> DeclarationContext {
    paths
        .into_iter()
        .rev()
        .fold(DeclarationContext::empty(), |contexts, path| {
            contexts.preceded_by_path(text(path))
        })
}
