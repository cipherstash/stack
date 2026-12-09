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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::probe::{cipher, entries, passthrough_frames, text, Probe};
    use crate::encrypt::{ciphertext, passthrough, Encryptable as _};
    use crate::{Encrypt as _, StackCipher};

    /// Run `zip` on the value 7, under the context `users`.
    ///
    /// No type says that a `Zip` can run yet, so the test makes the two
    /// calls of [`Encryptable::encrypt`](crate::encrypt::Encryptable::encrypt)
    /// itself.
    async fn run<A: Declaration, B: Declaration>(
        cipher: &StackCipher<crate::kms::FakeDataKeySource>,
        zip: Zip<A, B>,
    ) -> Outputs {
        let mut staged = Default::default();
        let walked = 7u64.visit(zip.sink(&mut staged)).is_ok();
        assert!(walked, "the walk should take the value");
        let users = DeclarationContext::empty().preceded_by_path(text("users"));
        zip.finish(staged, &cipher.default_keyset(), users)
            .await
            .expect("both sides should finish")
    }

    #[tokio::test]
    async fn hands_both_sides_the_contexts_it_is_handed() {
        let cipher = cipher().await;
        let (first, first_seen) = Probe::new();
        let (second, second_seen) = Probe::new();

        run(&cipher, first.zip(second)).await;

        assert_eq!(
            first_seen.ciphertext(),
            [Some(text("users"))],
            "the first side should have the context"
        );
        assert_eq!(
            second_seen.ciphertext(),
            [Some(text("users"))],
            "the second side should have the same context"
        );
    }

    #[tokio::test]
    async fn walks_the_value_into_both_sides() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let (first, _) = Probe::new();
        let (second, _) = Probe::new();

        let both = run(&cipher, first.zip(second)).await;
        let alone = passthrough().encrypt(7u64, &keyset).await;

        let frame = passthrough_frames(alone.expect("a passthrough should run")).remove(0);
        assert_eq!(
            passthrough_frames(both),
            [frame.clone(), frame],
            "each side should stage the whole value"
        );
    }

    #[tokio::test]
    async fn gives_the_outputs_of_the_first_side_then_the_second() {
        let cipher = cipher().await;

        let sealed_first = run(&cipher, ciphertext().zip(passthrough())).await;
        let sealed_second = run(&cipher, passthrough().zip(ciphertext())).await;

        let keys =
            |outputs| -> Vec<String> { entries(outputs).into_iter().map(|(key, _)| key).collect() };
        assert_eq!(
            keys(sealed_first),
            ["c", "passthrough"],
            "the outputs should be in the order of the two sides"
        );
        assert_eq!(
            keys(sealed_second),
            ["passthrough", "c"],
            "the outputs should be in the order of the two sides"
        );
    }

    #[tokio::test]
    async fn seals_a_ciphertext_that_opens_under_the_context() {
        let cipher = cipher().await;

        let outputs = run(&cipher, ciphertext().zip(passthrough())).await;

        let (_, sealed) = entries(outputs).remove(0);
        let opened: Result<u64, _> = cipher.decrypt(sealed, "users").await;
        assert_eq!(
            opened.expect("`users` opens the ciphertext"),
            7,
            "the opened value should be the sealed value"
        );
    }
}
