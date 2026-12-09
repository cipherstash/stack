//! What the tests of the adapters and the operations share.

use std::sync::{Arc, Mutex};

use crate::context::DeclarationContext;
use crate::encrypt::{passthrough, Declaration, Outputs, Passthrough, PathDeclaration};
use crate::kms::FakeDataKeySource;
use crate::{CipherText, ContextPiece, KeysetCipher, Pending, StackCipher, StackCipherText};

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

/// Each output of `outputs` with its key, in order.
pub(crate) fn entries(outputs: Outputs) -> Vec<(String, StackCipherText)> {
    match outputs.into_tree() {
        CipherText::Map(entries) => entries,
        other => panic!("expected a map of outputs, got: {other:?}"),
    }
}

/// The bytes of each passthrough output of `outputs`, in order.
pub(crate) fn passthrough_frames(outputs: Outputs) -> Vec<Vec<u8>> {
    entries(outputs)
        .into_iter()
        .filter_map(|(_, node)| match node {
            CipherText::Passthrough(frame) => Some(frame.0),
            _ => None,
        })
        .collect()
}

/// The contexts that a [`Probe`] was handed, one for each call of its
/// finishing step.
#[derive(Clone, Default)]
pub(crate) struct Seen(Arc<Mutex<Vec<DeclarationContext>>>);

impl Seen {
    /// The ciphertext context of each call.
    pub(crate) fn ciphertext(&self) -> Vec<Option<ContextPiece<'static>>> {
        self.read(DeclarationContext::ciphertext)
    }

    /// The term context of each call.
    pub(crate) fn term(&self) -> Vec<Option<ContextPiece<'static>>> {
        self.read(DeclarationContext::term)
    }

    fn read(
        &self,
        context: fn(&DeclarationContext) -> Option<ContextPiece<'static>>,
    ) -> Vec<Option<ContextPiece<'static>>> {
        self.0.lock().expect("lock").iter().map(context).collect()
    }
}

/// A declaration that records the contexts it is handed.
///
/// Its sink and its output are those of [`passthrough()`]. It takes a path,
/// so that a test can put an adapter over it.
pub(crate) struct Probe {
    inner: Passthrough,
    seen: Seen,
}

impl Probe {
    /// A probe, and what it will have seen.
    pub(crate) fn new() -> (Self, Seen) {
        let seen = Seen::default();
        let probe = Self {
            inner: passthrough(),
            seen: seen.clone(),
        };
        (probe, seen)
    }
}

impl Declaration for Probe {
    type Staged = <Passthrough as Declaration>::Staged;
    type Sink<'s> = <Passthrough as Declaration>::Sink<'s>;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        self.inner.sink(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, Outputs, K> {
        self.seen.0.lock().expect("lock").push(contexts.clone());
        self.inner.finish(staged, cipher, contexts)
    }
}

impl PathDeclaration for Probe {}
