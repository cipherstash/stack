//! The [`Zip`] adapter.

use recipher_aead::plaintext::{Sink as _, Tee};
use recipher_aead::{Encrypt, Node, Plaintext};

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::{DecryptFold, Decrypts};
use crate::encrypt::{outputs, Declaration, EncryptFold, Encrypts, PathLabelling, WalkError};
use crate::{KeysetCipher, Pending, StackCipherText};

/// Two declarations that read one walk, under the same outer context. See
/// [`Declaration::zip`].
#[derive(Clone, Copy)]
pub struct Zip<A, B>(pub(crate) A, pub(crate) B);

impl<A, B> PrivateTrait for Zip<A, B> {}

/// Both sides are under the same outer context. So both sides declare the
/// same given components, and both take the same values from the caller.
impl<A, B> Declaration for Zip<A, B>
where
    A: Declaration,
    B: Declaration<GivenPartitions = A::GivenPartitions, GivenBinds = A::GivenBinds>,
{
    type GivenPartitions = A::GivenPartitions;
    type GivenBinds = A::GivenBinds;
}

/// A `Zip` takes no path. So only
/// [`PathDeclaration`](crate::encrypt::PathDeclaration) refuses one.
impl<A, B, Segment> PathLabelling<Segment> for Zip<A, B>
where
    A: Declaration,
    B: Declaration<GivenPartitions = A::GivenPartitions, GivenBinds = A::GivenBinds>,
{
}

/// A declaration that can be a side of a [`zip`](Declaration::zip).
///
/// A [`ciphertext()`](crate::encrypt::ciphertext) can. So can a path, a
/// partition or a bind over one, and a `zip` of two.
///
/// A [`passthrough()`](crate::encrypt::passthrough) cannot. A `zip` gives
/// one value to both of its sides. So the other side would seal the
/// value. The passthrough would keep the same value in the clear beside
/// it.
///
/// This trait is the bound of that method, for both sides. The text of
/// the trait is what the compiler says for a side that does not have it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be a side of a `zip`",
    note = "a `zip` gives one value to both sides. A value in the clear would be beside its own ciphertext",
    note = "a value in the clear has one output: use `passthrough()` alone"
)]
pub trait ZipDeclaration: Declaration {}

/// A `zip` can be a side of another `zip`.
impl<A, B> ZipDeclaration for Zip<A, B>
where
    A: ZipDeclaration,
    B: ZipDeclaration
        + Declaration<GivenPartitions = A::GivenPartitions, GivenBinds = A::GivenBinds>,
{
}

/// Both sides encrypt. The outputs of the second side follow the outputs
/// of the first.
impl<A, B> EncryptFold for Zip<A, B>
where
    A: EncryptFold,
    B: EncryptFold<GivenPartitions = A::GivenPartitions, GivenBinds = A::GivenBinds>,
{
    type StagedPlaintext = (A::StagedPlaintext, B::StagedPlaintext);
    type Sink<'s>
        = Tee<A::Sink<'s>, B::Sink<'s>>
    where
        Self: 's;

    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
        Tee(self.0.sink(&mut staged.0), self.1.sink(&mut staged.1))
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
        self.0
            .fold_encrypt(staged.0, cipher, outer.clone())
            .zip(self.1.fold_encrypt(staged.1, cipher, outer))
            .try_map(|(first, second)| outputs::join(first, second))
    }
}

/// A `zip` gives one value to both sides. So it encrypts a value that both
/// sides encrypt.
///
/// The bounds on the two sides are what the compiler checks. The walk is
/// one walk, into both sinks at once. So the value is walked as a value of
/// any shape, and each side's sink checks the shape again when the code
/// runs.
impl<A, B, V> Encrypts<V> for Zip<A, B>
where
    A: Encrypts<V>,
    B: Encrypts<V> + EncryptFold<GivenPartitions = A::GivenPartitions, GivenBinds = A::GivenBinds>,
    V: Encrypt,
{
    fn stage(&self, value: V, staged: &mut Self::StagedPlaintext) -> Result<(), WalkError> {
        value.visit(self.sink(staged).checked()).map(drop)
    }
}

/// The first side decrypts. So a `zip` decrypts into what its first side
/// decrypts into.
impl<A, B, T> Decrypts<T> for Zip<A, B>
where
    A: Decrypts<T>,
    B: Declaration<GivenPartitions = A::GivenPartitions, GivenBinds = A::GivenBinds>,
{
}

/// The first side decrypts. The second side is not opened. Its outputs
/// stay in the encrypted value. No key is requested for them.
impl<A, B> DecryptFold for Zip<A, B>
where
    A: DecryptFold,
    B: Declaration<GivenPartitions = A::GivenPartitions, GivenBinds = A::GivenBinds>,
{
    type DecryptPartitions = A::DecryptPartitions;
    type DecryptBinds = A::DecryptBinds;

    fn fold_decrypt<'a, K>(
        self,
        encrypted: &mut StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        self.0.fold_decrypt(encrypted, cipher, outer)
    }
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::Sink as _;

    use super::*;
    use crate::cipher::walk_opened;
    use crate::encrypt::{ciphertext, passthrough, EncryptionDeclaration as _, Passthrough};
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{CipherText, Error, StackCipher};

    // No type says that a `Zip` can encrypt or decrypt yet. So these tests
    // call the steps of a declaration themselves, under the context `users`.

    /// A stand-in for an operation that has no decrypt step, as a term
    /// operation has none. It writes what a passthrough writes, under the
    /// key `passthrough`. A passthrough is not a side of a `zip`. This
    /// module has no other operation.
    #[derive(Clone, Copy)]
    struct WritesOnly;

    fn writes_only() -> WritesOnly {
        WritesOnly
    }

    impl PrivateTrait for WritesOnly {}

    impl Declaration for WritesOnly {
        type GivenPartitions = ();
        type GivenBinds = ();
    }

    impl EncryptFold for WritesOnly {
        type StagedPlaintext = <Passthrough as EncryptFold>::StagedPlaintext;
        type Sink<'s> = <Passthrough as EncryptFold>::Sink<'s>;

        fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
            EncryptFold::sink(&Passthrough, staged)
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
            passthrough().fold_encrypt(staged, cipher, outer)
        }
    }

    impl ZipDeclaration for WritesOnly {}

    /// The outer context of a declaration with the one path `users`.
    fn users() -> OuterContext {
        with_paths(["users"])
    }

    /// Encrypt the value 7 as `zip` says.
    async fn seal<A, B>(cipher: &StackCipher<FakeDataKeySource>, zip: Zip<A, B>) -> StackCipherText
    where
        A: EncryptFold,
        B: EncryptFold<GivenPartitions = A::GivenPartitions, GivenBinds = A::GivenBinds>,
    {
        let mut staged = Default::default();
        let walked = 7u64.visit(zip.sink(&mut staged).checked()).is_ok();
        assert!(walked, "the walk should take the value");
        zip.fold_encrypt(staged, &cipher.default_keyset(), users())
            .await
            .expect("both sides should finish")
    }

    /// Each output of `encrypted` with its key, in order.
    fn entries(encrypted: StackCipherText) -> Vec<(String, StackCipherText)> {
        match encrypted {
            CipherText::Map(entries) => entries,
            other => panic!("expected a map of outputs, got: {other:?}"),
        }
    }

    /// The key of each output of `encrypted`, in order.
    fn keys(encrypted: StackCipherText) -> Vec<String> {
        entries(encrypted).into_iter().map(|(key, _)| key).collect()
    }

    mod given_a_value_to_encrypt {
        use super::*;

        #[tokio::test]
        async fn gives_the_outputs_of_the_first_side_then_the_second() {
            let cipher = cipher().await;

            let sealed_first = seal(&cipher, ciphertext().zip(writes_only())).await;
            let sealed_second = seal(&cipher, writes_only().zip(ciphertext())).await;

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
        async fn stages_a_value_that_both_sides_encrypt() {
            let cipher = cipher().await;
            let zip = ciphertext().zip(ciphertext());
            let mut staged = Default::default();

            let walked = zip.stage(7u64, &mut staged);
            let encrypted = zip
                .fold_encrypt(staged, &cipher.default_keyset(), users())
                .await
                .expect("both sides should finish");

            assert!(walked.is_ok(), "the walk should take a scalar");
            assert_eq!(
                keys(encrypted),
                ["c", "c"],
                "one walk should stage the value for both sides"
            );
        }

        #[tokio::test]
        async fn encrypts_two_values_with_one_zip() {
            let cipher = cipher().await;
            let zip = ciphertext().zip(writes_only());

            let first = seal(&cipher, zip).await;
            let second = seal(&cipher, zip).await;

            assert_eq!(
                keys(first),
                ["c", "passthrough"],
                "the first call should give both outputs"
            );
            assert_eq!(
                keys(second),
                ["c", "passthrough"],
                "the second call should give both outputs with the same zip"
            );
        }

        #[tokio::test]
        async fn seals_both_sides_under_the_contexts_it_is_handed() {
            let cipher = cipher().await;

            let encrypted = seal(&cipher, ciphertext().zip(ciphertext())).await;

            for (_, sealed) in entries(encrypted) {
                let opened: Result<u64, _> = cipher.decrypt(sealed, "users").await;
                assert_eq!(
                    opened.expect("`users` opens the ciphertext of each side"),
                    7,
                    "each side should seal the whole value"
                );
            }
        }

        #[tokio::test]
        async fn walks_the_value_into_both_sides() {
            let cipher = cipher().await;
            let frames = |encrypted| -> Vec<Vec<u8>> {
                entries(encrypted)
                    .into_iter()
                    .filter_map(|(_, node)| match node {
                        CipherText::Passthrough(frame) => Some(frame.0),
                        _ => None,
                    })
                    .collect()
            };

            let both = seal(&cipher, writes_only().zip(writes_only())).await;
            let alone = passthrough()
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("a passthrough should run");

            let frame = frames(alone).remove(0);
            assert_eq!(
                frames(both),
                [frame.clone(), frame],
                "each side should stage the whole value"
            );
        }
    }

    mod given_an_encrypted_value {
        use super::*;

        /// What `zip` opens from `encrypted` under `outer`, as the
        /// value that was sealed.
        async fn open<A, B>(
            cipher: &StackCipher<FakeDataKeySource>,
            zip: Zip<A, B>,
            encrypted: &mut StackCipherText,
            outer: OuterContext,
        ) -> Result<u64, Error>
        where
            A: DecryptFold,
            B: Declaration<GivenPartitions = A::GivenPartitions, GivenBinds = A::GivenBinds>,
        {
            let opened = zip.fold_decrypt(encrypted, cipher.into(), outer).await?;
            walk_opened(opened)
        }

        #[tokio::test]
        async fn opens_what_the_first_side_opens() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, ciphertext().zip(writes_only())).await;

            let zip = ciphertext().zip(writes_only());
            let opened = open(&cipher, zip, &mut encrypted, users()).await;

            assert_eq!(
                opened.expect("the first side should open its output"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn leaves_the_outputs_of_the_second_side() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, ciphertext().zip(writes_only())).await;

            let zip = ciphertext().zip(writes_only());
            let _ = open(&cipher, zip, &mut encrypted, users()).await;

            assert_eq!(
                keys(encrypted),
                ["passthrough"],
                "only the first side should take its output"
            );
        }

        #[tokio::test]
        async fn does_not_open_the_second_side() {
            let cipher = cipher().await;
            // The encrypted value has one `c`. The first side takes it. A
            // second side that was opened would find no `c`, and refuse.
            let mut encrypted = seal(&cipher, ciphertext().zip(writes_only())).await;

            let zip = ciphertext().zip(ciphertext());
            let opened = open(&cipher, zip, &mut encrypted, users()).await;

            assert_eq!(
                opened.expect("the first side alone should open the one `c`"),
                7,
                "the second side should not look for an output"
            );
        }

        #[tokio::test]
        async fn does_not_open_under_another_context() {
            let cipher = cipher().await;
            let mut encrypted = seal(&cipher, ciphertext().zip(writes_only())).await;

            let zip = ciphertext().zip(writes_only());
            let refused = open(&cipher, zip, &mut encrypted, with_paths(["teams"]))
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Aead)),
                "expected `Error::Aead`, got: {refused:?}"
            );
        }
    }
}
