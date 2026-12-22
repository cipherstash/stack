//! The [`Path`] adapter.

use recipher_aead::{Node, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::{AtMostFour, Given, IntoPath, Labelled, OuterContext, PathSegment};
use crate::decrypt::{DecryptFold, DecryptionDeclaration, Decrypts};
use crate::encrypt::traits::StageError;
use crate::encrypt::{
    BindDeclaration, Ciphertext, Declaration, EncryptFold, EncryptionDeclaration, Encrypts,
    PartitionDeclaration,
};
use crate::{KeysetCipher, Pending, StackCipherText};

/// A declaration with a path. See [`Declaration::path`].
#[derive(Clone, Copy)]
pub struct Path<A, P>(pub(crate) A, pub(crate) P);

impl<A, P> Path<A, P>
where
    P: IntoPath,
{
    /// The declaration inside, and `outer` with this adapter's path
    /// added. Encryption and decryption both call it, so the two add the
    /// same component.
    pub(crate) fn inside(self, outer: OuterContext) -> (A, OuterContext) {
        (self.0, self.1.preceding(outer))
    }
}

impl<A, P> PrivateTrait for Path<A, P> {}

impl<A, P> Declaration for Path<A, P>
where
    A: Declaration,
    P: IntoPath,
    P::Given<A::GivenPaths>: AtMostFour,
{
    type GivenPartitions = A::GivenPartitions;
    type GivenBinds = A::GivenBinds;
    type GivenPaths = P::Given<A::GivenPaths>;

    #[cfg(feature = "dynamic")]
    fn to_dynamic(
        self,
        outer: OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        let (inside, outer) = self.inside(outer);
        inside.to_dynamic(outer)
    }
}

impl<A, P> EncryptFold for Path<A, P>
where
    A: EncryptFold,
    P: IntoPath,
    P::Given<A::GivenPaths>: AtMostFour,
{
    type StagedPlaintext = A::StagedPlaintext;
    type Sink<'s>
        = A::Sink<'s>
    where
        Self: 's;

    fn sink(&self) -> Self::Sink<'_> {
        self.0.sink()
    }

    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        let (inside, outer) = self.inside(outer);
        inside.fold_encrypt(staged, cipher, outer)
    }
}

/// A path changes the context only. So a declaration with a path
/// encrypts what the declaration inside encrypts.
impl<A, P, V> Encrypts<V> for Path<A, P>
where
    A: Encrypts<V>,
    P: IntoPath,
    P::Given<A::GivenPaths>: AtMostFour,
{
    fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError> {
        self.0.stage(value)
    }
}

/// It decrypts into what the declaration inside decrypts into.
impl<A, P, T> Decrypts<T> for Path<A, P>
where
    A: Decrypts<T>,
    P: IntoPath,
    P::Given<A::GivenPaths>: AtMostFour,
{
    type Opened = A::Opened;
}

impl<A, P> DecryptFold for Path<A, P>
where
    A: DecryptFold,
    P: IntoPath,
    P::Given<A::GivenPaths>: AtMostFour,
{
    type DecryptPartitions = A::DecryptPartitions;
    type DecryptBinds = A::DecryptBinds;

    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        let (inside, outer) = self.inside(outer);
        inside.fold_decrypt(encrypted, cipher, outer)
    }
}

/// A declaration that takes a path, with [`path`](Declaration::path):
/// [`ciphertext()`](crate::encrypt::ciphertext), and a declaration whose
/// last call was a path.
///
/// A [record](crate::encrypt::record()) takes its paths first: before its
/// partition, its bind and its fields.
///
/// This trait is the bound of that method. A declaration that does not
/// have it does not compile with `.path(..)`, and the text of the trait
/// is what the compiler says.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take a path",
    note = "the paths go first: before the partition and before the bind",
    note = "a value in the clear takes no path",
    note = "a record takes its paths first: before its partition, its bind and its fields",
    note = "a sequence takes no path: the path goes on the declaration inside `each(..)`"
)]
pub trait PathDeclaration: Declaration {}

/// A declaration whose next path segment can be a `Segment`: the segments
/// of a path are all of one kind.
///
/// | Kind | Example |
/// |---|---|
/// | Not a label | `segment!("users")` |
/// | A label | `label(segment!("users"))` |
/// | A segment that the caller gives | `label(given::<PathSegment>())` |
///
/// A [`ciphertext()`](crate::encrypt::ciphertext) takes a first segment
/// of any kind. A declaration with a path takes a next segment of the
/// kind of its last one only. A [record](crate::encrypt::record()) takes
/// a first segment that the caller does not give. Each field adds a
/// segment of its own after the path of the record. So the path of a
/// field would have segments of two kinds.
///
/// A declaration that takes no path has this trait for every segment. So
/// for a path on such a declaration, the compiler says only that it
/// takes no path.
#[diagnostic::on_unimplemented(
    message = "the segments of a path are all of one kind",
    label = "this segment differs from the segments before it",
    note = "label every segment of the path with `label(..)`, or none of them",
    note = "the caller gives every segment of a path, or none of them: `label(given::<PathSegment>())` for each segment",
    note = "a record takes no path segment from the caller"
)]
pub trait PathLabelling<Segment>: Declaration {}

/// A type that is never a path segment.
///
/// A declaration with a path has [`PathLabelling`] for the kind of its
/// last segment, and also for this type. With one impl only, the compiler
/// would take the type of the next segment from that impl. A segment of
/// the other kind would then be "mismatched types", and not the text of
/// `PathLabelling`.
#[doc(hidden)]
pub enum NotAPathSegment {}

/// A path can follow a path.
impl<A, P> PathDeclaration for Path<A, P>
where
    A: PathDeclaration,
    P: IntoPath,
    P::Given<A::GivenPaths>: AtMostFour,
{
}

// The next segment is a label when this one is, and only then. Each impl
// names its types, so a mix is a trait that is not implemented, and the
// compiler says the text of `PathLabelling`.

/// After a labelled segment, the next segment is labelled.
impl<A> PathLabelling<Labelled<PathSegment>> for Path<A, Labelled<PathSegment>> where A: Declaration {}

/// After a segment that is not labelled, the next segment is not labelled.
impl<A> PathLabelling<PathSegment> for Path<A, PathSegment> where A: Declaration {}

/// After a segment that the caller gives, the next segment is one that
/// the caller gives.
impl<A> PathLabelling<Labelled<Given<PathSegment>>> for Path<A, Labelled<Given<PathSegment>>>
where
    A: Declaration,
    (PathSegment, A::GivenPaths): AtMostFour,
{
}

// The second impl for each type. See `NotAPathSegment`.

impl<A> PathLabelling<NotAPathSegment> for Path<A, Labelled<PathSegment>> where A: Declaration {}

impl<A> PathLabelling<NotAPathSegment> for Path<A, PathSegment> where A: Declaration {}

impl<A> PathLabelling<NotAPathSegment> for Path<A, Labelled<Given<PathSegment>>>
where
    A: Declaration,
    (PathSegment, A::GivenPaths): AtMostFour,
{
}

// A partition or a bind needs a path before it. So the first declaration
// that takes one is a path over an operation, and not the operation.

/// A partition can follow the path of a ciphertext.
impl<P> PartitionDeclaration for Path<Ciphertext, P>
where
    P: IntoPath,
    P::Given<()>: AtMostFour,
{
}

/// A partition can follow a later path too.
impl<A, Q, P> PartitionDeclaration for Path<Path<A, Q>, P>
where
    Path<A, Q>: PartitionDeclaration,
    P: IntoPath,
    P::Given<<Path<A, Q> as Declaration>::GivenPaths>: AtMostFour,
{
}

/// A bind can follow the path of a ciphertext.
impl<P> BindDeclaration for Path<Ciphertext, P>
where
    P: IntoPath,
    P::Given<()>: AtMostFour,
{
}

/// A bind can follow a later path too, when the declaration inside takes
/// a bind.
impl<A, Q, P> BindDeclaration for Path<Path<A, Q>, P>
where
    Path<A, Q>: BindDeclaration,
    P: IntoPath,
    P::Given<<Path<A, Q> as Declaration>::GivenPaths>: AtMostFour,
{
}

/// A path is a component of the context of a ciphertext and of a term. So a
/// declaration with a path can encrypt.
impl<A, P> EncryptionDeclaration for Path<A, P>
where
    A: PathDeclaration + EncryptFold,
    P: IntoPath,
    P::Given<A::GivenPaths>: AtMostFour,
{
}

/// A declaration with a path can decrypt too, when the declaration inside
/// has the decrypt step.
impl<A, P> DecryptionDeclaration for Path<A, P>
where
    A: PathDeclaration + DecryptFold,
    P: IntoPath,
    P::Given<A::GivenPaths>: AtMostFour,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::{ciphertext, passthrough};
    use crate::tests::{cipher, open, pair, seal, sealed_node, text, with_paths};
    use crate::{segment, CipherText, Error};

    /// An outer context with the one component `email`, as an outer adapter
    /// hands it.
    fn email() -> OuterContext {
        with_paths(["email"])
    }

    mod given_contexts_with_no_component {
        use super::*;

        #[test]
        fn adds_its_path() {
            let path = Path(ciphertext(), segment!("users"));

            let (_, outer) = path.inside(OuterContext::empty());

            assert_eq!(
                outer.ciphertext(),
                Some(text("users")),
                "the path should be the whole ciphertext context"
            );
        }

        #[test]
        fn adds_its_path_over_a_declaration_that_is_not_a_ciphertext() {
            let path = Path(passthrough(), segment!("users"));

            let (_, outer) = path.inside(OuterContext::empty());

            assert_eq!(
                outer.ciphertext(),
                Some(text("users")),
                "the path should not depend on the declaration inside"
            );
        }
    }

    mod given_contexts_that_have_a_component {
        use super::*;

        #[test]
        fn puts_its_path_before_that_component() {
            let path = Path(ciphertext(), segment!("users"));

            let (_, outer) = path.inside(email());

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the adapter's path should be before the component it was handed"
            );
        }
    }

    mod given_a_path_over_a_path {
        use super::*;

        #[test]
        fn adds_the_paths_in_the_order_of_the_calls() {
            let chained = ciphertext().path(segment!("users")).path(segment!("email"));

            let (inner, outer) = chained.inside(OuterContext::empty());
            let (_, outer) = inner.inside(outer);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the context should be `(users, email)`"
            );
        }

        #[tokio::test]
        async fn seals_under_the_first_path_then_the_second() {
            let cipher = cipher().await;
            let chained = ciphertext().path(segment!("users")).path(segment!("email"));

            let encrypted = seal(&cipher, chained, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", "email"))
                .await;
            assert_eq!(
                opened.expect("`(users, email)` should open the ciphertext"),
                7,
                "the value should be sealed under `(users, email)`"
            );
        }
    }

    mod given_a_value_to_encrypt {
        use super::*;

        #[tokio::test]
        async fn walks_the_value_into_the_sink_of_the_declaration_inside() {
            let cipher = cipher().await;
            let frame = |encrypted: StackCipherText| match encrypted {
                CipherText::Map(mut outputs) => match outputs.pop() {
                    Some((_, CipherText::Passthrough(frame))) => Some(frame.0),
                    _ => None,
                },
                _ => None,
            };

            let with_path = Path(passthrough(), segment!("users"));
            let with_path = seal(&cipher, with_path, OuterContext::empty()).await;
            let alone = seal(&cipher, passthrough(), OuterContext::empty()).await;

            let alone = frame(alone);
            assert!(alone.is_some(), "a passthrough should keep a frame");
            assert_eq!(
                frame(with_path),
                alone,
                "a path should not change what the walk stages"
            );
        }

        #[tokio::test]
        async fn seals_under_its_path() {
            let cipher = cipher().await;
            let declaration = ciphertext().path(segment!("users"));

            let encrypted = seal(&cipher, declaration, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher.decrypt(sealed_node(encrypted), "users").await;
            assert_eq!(
                opened.expect("`users` should open the ciphertext"),
                7,
                "the value should be sealed under the path"
            );
        }

        #[tokio::test]
        async fn seals_under_its_path_then_the_component_it_is_handed() {
            let cipher = cipher().await;
            let declaration = ciphertext().path(segment!("users"));

            let encrypted = seal(&cipher, declaration, email()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", "email"))
                .await;
            assert_eq!(
                opened.expect("`(users, email)` should open the ciphertext"),
                7,
                "the value should be sealed under `(users, email)`"
            );
        }
    }

    mod given_a_segment_that_the_descriptor_escapes {
        use super::*;

        #[tokio::test]
        async fn seals_under_its_text() {
            let cipher = cipher().await;
            let declaration = ciphertext().path(segment!("users/email"));

            let encrypted = seal(&cipher, declaration, OuterContext::empty()).await;

            let opened: Result<u64, _> =
                cipher.decrypt(sealed_node(encrypted), "users/email").await;
            assert_eq!(
                opened.expect("the text `users/email` should open the ciphertext"),
                7,
                "the value should be sealed under the one segment `users/email`"
            );
        }

        #[tokio::test]
        async fn does_not_seal_under_the_two_segments_that_it_looks_like() {
            let cipher = cipher().await;
            let declaration = ciphertext().path(segment!("users/email"));

            let encrypted = seal(&cipher, declaration, OuterContext::empty()).await;

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", "email"))
                .await;
            assert!(
                matches!(opened, Err(Error::Aead)),
                "expected `Error::Aead` under `(users, email)`, got: {opened:?}"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;

        #[tokio::test]
        async fn opens_under_its_path() {
            let cipher = cipher().await;
            let users = || ciphertext().path(segment!("users"));
            let encrypted = seal(&cipher, users(), OuterContext::empty()).await;

            let opened = open(&cipher, users(), encrypted, OuterContext::empty()).await;

            assert_eq!(
                opened.expect("the path that sealed the value should open it"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn opens_under_its_path_then_the_component_it_is_handed() {
            let cipher = cipher().await;
            let users = || ciphertext().path(segment!("users"));
            let encrypted = seal(&cipher, users(), email()).await;

            let opened = open(&cipher, users(), encrypted, email()).await;

            assert_eq!(
                opened.expect("the same outer should open the value"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn does_not_open_under_another_path() {
            let cipher = cipher().await;
            let users = ciphertext().path(segment!("users"));
            let teams = ciphertext().path(segment!("teams"));
            let encrypted = seal(&cipher, users, OuterContext::empty()).await;

            let refused = open(&cipher, teams, encrypted, OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn does_not_open_without_the_component_it_was_sealed_with() {
            let cipher = cipher().await;
            let users = || ciphertext().path(segment!("users"));
            let encrypted = seal(&cipher, users(), email()).await;

            let refused = open(&cipher, users(), encrypted, OuterContext::empty())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }
}
