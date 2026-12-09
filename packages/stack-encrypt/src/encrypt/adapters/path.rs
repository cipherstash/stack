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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::passthrough;
    use crate::encrypt::probe::{cipher, pair, passthrough_frames, text, Probe};
    use crate::segment;

    mod given_one_path {
        use super::*;

        #[tokio::test]
        async fn hands_its_path_to_the_declaration_inside() {
            let cipher = cipher().await;
            let (probe, seen) = Probe::new();

            let sealed = probe
                .path(segment!("users"))
                .encrypt(7u64, &cipher.default_keyset())
                .await;

            assert!(sealed.is_ok(), "the declaration should run");
            assert_eq!(
                seen.ciphertext(),
                [Some(text("users"))],
                "the path should be the ciphertext context"
            );
            assert_eq!(
                seen.term(),
                [Some(text("users"))],
                "the path should be the term context too"
            );
        }

        #[tokio::test]
        async fn walks_the_value_into_the_sink_of_the_declaration_inside() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let (probe, _) = Probe::new();

            let with_path = probe.path(segment!("users")).encrypt(7u64, &keyset).await;
            let alone = passthrough().encrypt(7u64, &keyset).await;

            assert_eq!(
                passthrough_frames(with_path.expect("the declaration should run")),
                passthrough_frames(alone.expect("a passthrough should run")),
                "a path should not change what the walk stages"
            );
        }
    }

    mod given_a_path_over_a_path {
        use super::*;

        #[tokio::test]
        async fn hands_the_paths_in_the_order_of_the_calls() {
            let cipher = cipher().await;
            let (probe, seen) = Probe::new();

            let sealed = probe
                .path(segment!("users"))
                .path(segment!("email"))
                .encrypt(7u64, &cipher.default_keyset())
                .await;

            assert!(sealed.is_ok(), "the declaration should run");
            assert_eq!(
                seen.ciphertext(),
                [Some(pair(text("users"), text("email")))],
                "the context should be `(users, email)`"
            );
        }
    }

    mod given_contexts_that_have_a_part {
        use super::*;

        #[tokio::test]
        async fn puts_its_path_before_that_part() {
            let cipher = cipher().await;
            let (probe, seen) = Probe::new();
            let handed = DeclarationContext::empty().preceded_by_path(text("email"));

            // Only what the probe is handed matters here. The walk staged
            // nothing, so the finishing step itself fails.
            let _ = Path(probe, segment!("users")).finish(
                Default::default(),
                &cipher.default_keyset(),
                handed,
            );

            assert_eq!(
                seen.ciphertext(),
                [Some(pair(text("users"), text("email")))],
                "the adapter's path should be before the part it was handed"
            );
        }
    }
}
