//! The [`Path`] adapter.

use crate::context::{DeclarationContext, IntoPath};
use crate::encrypt::{Declaration, Encryptable, Outputs, PathDeclaration};
use crate::{KeysetCipher, Pending};

/// A declaration with a path. See [`PathDeclaration::path`].
pub struct Path<A, P>(pub(crate) A, pub(crate) P);

impl<A: Declaration, P: IntoPath> Declaration for Path<A, P> {
    type Staged = A::Staged;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        self.0.sink(staged)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, Outputs, K> {
        self.0.finish(
            staged,
            cipher,
            contexts.preceded_by_path(self.1.into_path()),
        )
    }
}

/// A path can follow a path.
impl<A: PathDeclaration, P: IntoPath> PathDeclaration for Path<A, P> {}

/// A path is a part of the context of a ciphertext and of a term. So a
/// declaration with a path can run.
impl<A: PathDeclaration, P: IntoPath> Encryptable for Path<A, P> {}
