//! What a declaration returns.

use crate::{CipherText, PassthroughFrame, StackCipherText};

/// The key of a value's ciphertext.
const CIPHERTEXT: &str = "c";
/// The key of a value that is kept in the clear.
const PASSTHROUGH: &str = "passthrough";

/// The outputs of one value: each node under its output key.
///
/// An operation returns one output. [`zip`](super::Declaration::zip) joins
/// the outputs of its two sides, in order. [`into_tree`](Self::into_tree)
/// gives them as one tree.
///
/// The keys are the ones that a record described as data uses: `c` for the
/// ciphertext, and `passthrough` for a value in the clear.
pub struct Outputs(Vec<(&'static str, StackCipherText)>);

impl Outputs {
    /// One output: the sealed value, under `c`.
    pub(crate) fn ciphertext(tree: StackCipherText) -> Self {
        Self(vec![(CIPHERTEXT, tree)])
    }

    /// One output: a value in the clear, under `passthrough`.
    pub(crate) fn passthrough(frame: PassthroughFrame) -> Self {
        Self(vec![(PASSTHROUGH, CipherText::Passthrough(frame))])
    }

    /// These outputs, then the outputs of `other`.
    pub(crate) fn join(mut self, other: Self) -> Self {
        self.0.extend(other.0);
        self
    }

    /// The outputs as one tree: a map of each node under its output key,
    /// in the order they were declared.
    pub fn into_tree(self) -> StackCipherText {
        CipherText::Map(
            self.0
                .into_iter()
                .map(|(key, node)| (key.to_owned(), node))
                .collect(),
        )
    }
}
