//! The [`Zip`] adapter.

use recipher_aead::plaintext::Tee;

use crate::context::DeclarationContext;
use crate::encrypt::{Declaration, Outputs};
use crate::{KeysetCipher, Pending};

/// Two declarations that read one walk, under the same contexts. See
/// [`Declaration::zip`].
pub struct Zip<A, B>(pub(crate) A, pub(crate) B);

impl<A: Declaration, B: Declaration> Declaration for Zip<A, B> {
    type Staged = (A::Staged, B::Staged);
    type Sink<'s>
        = Tee<A::Sink<'s>, B::Sink<'s>>
    where
        Self: 's;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        Tee(self.0.sink(&mut staged.0), self.1.sink(&mut staged.1))
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, Outputs, K> {
        self.0
            .finish(staged.0, cipher, contexts.clone())
            .zip(self.1.finish(staged.1, cipher, contexts))
            .map(|(first, second)| first.join(second))
    }
}
