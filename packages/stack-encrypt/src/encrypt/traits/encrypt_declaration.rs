//! The [`EncryptDeclaration`] trait.

use recipher_aead::plaintext::Sink;
use recipher_aead::{EncryptError, Unencryptable};

use crate::context::DeclarationContext;
use crate::encrypt::{Complete, Declaration};
use crate::error::refusal::{self, Reason};
use crate::{Encrypt, Error, KeysetCipher, Pending, StackCipherText, Unspecified};

/// The error of the walk. Every sink of a declaration reports this type,
/// so that two sinks can read one walk.
pub type WalkError = EncryptError<Unspecified>;

/// A declaration that encrypts.
///
/// [`encrypt`](Self::encrypt) is the call. A declaration can make it when
/// it is [`Complete`].
///
/// [`fold_encrypt`](Self::fold_encrypt) is the step that each adapter and
/// each operation implements.
pub trait EncryptDeclaration: Declaration {
    /// The plaintext that one walk leaves, in the form that the
    /// declaration needs. Nothing in it is sealed.
    ///
    /// A plaintext in it is wiped when the value is dropped.
    type StagedPlaintext: Default + 'static;

    /// The sink that a value is walked into. It writes to a
    /// [`StagedPlaintext`](Self::StagedPlaintext).
    type Sink<'s>: Sink<Error = WalkError>
    where
        Self: 's;

    /// The sink that stages a value in `staged`.
    fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s>;

    /// Fold this declaration into the pending encryption of what the walk
    /// staged, under `contexts`.
    ///
    /// This method sends nothing. It returns a [`Pending`]. The `Pending`
    /// has the key requests, and the step that seals the staged value when
    /// the keys arrive.
    ///
    /// | Declaration | What its `fold_encrypt` does |
    /// |---|---|
    /// | An adapter | Adds its own part to `contexts`, and calls `fold_encrypt` of the declaration inside it |
    /// | An operation | Reads its context from `contexts`, and makes one key request for each leaf of the staged value |
    ///
    /// A refusal that `fold_encrypt` finds is in the `Pending`. Awaiting
    /// that `Pending` gives the refusal, and sends nothing.
    ///
    /// Only an adapter calls this method, and [`encrypt`](Self::encrypt)
    /// starts the fold with no part in `contexts`. Only this crate makes a
    /// [`DeclarationContext`] or adds a part to one.
    ///
    /// The fold of the [`path`](super::PathDeclaration::path) adapter:
    ///
    /// ```text
    /// fn fold_encrypt(self, staged, cipher, contexts) -> Pending<StackCipherText, K> {
    ///     // Add this adapter's path to the contexts.
    ///     let (inside, contexts) = self.inside(contexts);
    ///     // Fold the declaration inside, under those contexts.
    ///     inside.fold_encrypt(staged, cipher, contexts)
    /// }
    /// ```
    fn fold_encrypt<'a, K: 'static>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        contexts: DeclarationContext,
    ) -> Pending<'a, StackCipherText, K>;

    /// Encrypt `value` as this declaration says.
    ///
    /// The result is a map of each output under its key.
    ///
    /// | When | What happens |
    /// |---|---|
    /// | `encrypt` is called | The value is walked once into the declaration's sink. Then [`fold_encrypt`](Self::fold_encrypt) starts with no part in the contexts: each adapter adds its part, and each operation makes its key requests |
    /// | The [`Pending`] is awaited | The keys are requested, as one batch. Each operation then seals what the walk staged |
    ///
    /// ```
    /// use stack_encrypt::encrypt::{ciphertext, EncryptDeclaration as _, PathDeclaration as _};
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::{segment, CipherText, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let email = ciphertext().path(segment!("users")).path(segment!("email"));
    ///
    /// // The value is walked. The context is `(users, email)`, and one key
    /// // request is made. Nothing is sent.
    /// let pending = email.encrypt("ada@example.com", &keyset);
    ///
    /// // Now the key is requested, and the value is sealed.
    /// let encrypted = pending.await?;
    /// assert!(matches!(&encrypted, CipherText::Map(outputs) if outputs[0].0 == "c"));
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// The returned [`Pending`] resolves to:
    ///
    /// - [`Error::Input`] when the walk refuses the value. The refusal is
    ///   the one that a record described as data gives. What the walk
    ///   staged is dropped, and that wipes it:
    ///
    ///   | The walk's refusal | The error |
    ///   |---|---|
    ///   | The value's own error | `SourceFailed`. The value's error is its cause |
    ///   | A map with a key twice | The reason `repeated_key` |
    ///   | Any other value that cannot be encrypted | The reason `unframeable` |
    ///
    /// - any error of [`fold_encrypt`](Self::fold_encrypt).
    fn encrypt<'a, K: 'static>(
        self,
        value: impl Encrypt,
        cipher: &'a KeysetCipher<'_, K>,
    ) -> Pending<'a, StackCipherText, K>
    where
        Self: Complete,
    {
        let mut staged = Self::StagedPlaintext::default();
        // The sink borrows the declaration and `staged`, and the walk's
        // `Ok` value can borrow them too. So that value is dropped here,
        // before the declaration and `staged` move.
        let walked = value.visit(self.sink(&mut staged)).map(drop);
        match walked {
            Ok(()) => self.fold_encrypt(staged, cipher, DeclarationContext::empty()),
            Err(error) => Pending::failed(cipher, walk_refusal(error)),
        }
    }
}

/// The error of a walk, as the refusal that a record described as data
/// gives for the same value.
fn walk_refusal(error: WalkError) -> Error {
    let refused = match error {
        EncryptError::Source(cause) => refusal::Error::SourceFailed {
            field: None,
            row: None,
            cause,
        },
        EncryptError::Shape(shape) => refusal::Error::bad_source(match shape.reason() {
            Unencryptable::DuplicateKey => Reason::RepeatedKey,
            _ => Reason::Unframeable,
        }),
        // A walk uses no cipher. So a walk does not give this error.
        EncryptError::Cipher(Unspecified) => return Error::Aead,
    };
    refused.into_crate()
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::{Error as _, MapSink as _, Sink, SourceError};

    use super::*;
    use crate::encrypt::{ciphertext, outputs, passthrough, PathDeclaration as _};
    use crate::tests::cipher;
    use crate::{segment, CipherText};

    /// A value whose walk fails before it writes anything.
    struct Fails;

    impl Encrypt for Fails {
        fn visit<S: Sink>(self, _: S) -> Result<S::Ok, S::Error> {
            Err(S::Error::source(SourceError::msg("the source failed")))
        }
    }

    /// A map that gives the key `a` twice.
    struct RepeatsAKey;

    impl Encrypt for RepeatsAKey {
        fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(2))?;
            1u64.visit(map.entry("a")?)?;
            2u64.visit(map.entry("a")?)?;
            map.end()
        }
    }

    /// A map that takes the sink of an entry and writes no value into it.
    struct DropsAnEntry;

    impl Encrypt for DropsAnEntry {
        fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(1))?;
            drop(map.entry("a")?);
            map.end()
        }
    }

    /// A declaration that is complete whatever is inside it.
    struct Unchecked<A>(A);

    impl<A> crate::encrypt::traits::Sealed for Unchecked<A> {}

    impl<A: Declaration> Declaration for Unchecked<A> {}

    impl<A: EncryptDeclaration> EncryptDeclaration for Unchecked<A> {
        type StagedPlaintext = A::StagedPlaintext;
        type Sink<'s>
            = A::Sink<'s>
        where
            Self: 's;

        fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
            self.0.sink(staged)
        }

        fn fold_encrypt<'a, K: 'static>(
            self,
            staged: Self::StagedPlaintext,
            cipher: &'a KeysetCipher<'_, K>,
            contexts: DeclarationContext,
        ) -> Pending<'a, StackCipherText, K> {
            self.0.fold_encrypt(staged, cipher, contexts)
        }
    }

    impl<A: Declaration> Complete for Unchecked<A> {}

    /// The refusal of the caller's input in `result`.
    fn refusal_of<T>(result: &Result<T, Error>) -> Option<&refusal::Error> {
        match result {
            Err(Error::Input(refusal)) => Some(refusal),
            _ => None,
        }
    }

    mod given_a_value_that_the_walk_takes {
        use super::*;

        #[tokio::test]
        async fn gives_the_outputs_of_the_declaration() {
            let cipher = cipher().await;

            let encrypted = passthrough()
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("a passthrough should run");

            let keys: Vec<&str> = match &encrypted {
                CipherText::Map(outputs) => outputs.iter().map(|(key, _)| key.as_str()).collect(),
                _ => Vec::new(),
            };
            assert_eq!(
                keys,
                ["passthrough"],
                "the result should be the map of the declaration's outputs"
            );
        }

        #[tokio::test]
        async fn starts_with_no_part_in_the_contexts() {
            let cipher = cipher().await;

            let mut encrypted = ciphertext()
                .path(segment!("users"))
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the declaration should run");

            // A part that `encrypt` added would make the context a pair.
            // Then `users` alone would not open the ciphertext.
            let sealed = outputs::take_ciphertext(&mut encrypted).expect("a node under `c`");
            let opened: Result<u64, _> = cipher.decrypt(sealed, "users").await;
            assert_eq!(
                opened.expect("`users` alone should open the ciphertext"),
                7,
                "the path should be the whole context"
            );
        }
    }

    mod given_a_value_whose_walk_returns_its_own_error {
        use super::*;

        #[tokio::test]
        async fn is_a_source_failure_with_the_cause() {
            let cipher = cipher().await;

            let refused = passthrough().encrypt(Fails, &cipher.default_keyset()).await;

            let cause = match refusal_of(&refused) {
                Some(refusal::Error::SourceFailed { cause, .. }) => Some(cause.to_string()),
                _ => None,
            };
            assert_eq!(
                cause.as_deref(),
                Some("the source failed"),
                "the value's error should be the cause, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn names_no_field_and_no_row() {
            let cipher = cipher().await;

            let refused = passthrough().encrypt(Fails, &cipher.default_keyset()).await;

            assert!(
                matches!(
                    refusal_of(&refused),
                    Some(refusal::Error::SourceFailed {
                        field: None,
                        row: None,
                        ..
                    })
                ),
                "one value has no field and no row, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn does_not_fold_the_declaration() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();

            // The fold of a ciphertext with no context gives an
            // `EmptyError`. So a source failure here is the walk's refusal.
            let refused = Unchecked(ciphertext()).encrypt(Fails, &keyset).await;

            assert!(
                matches!(
                    refusal_of(&refused),
                    Some(refusal::Error::SourceFailed { .. })
                ),
                "expected the walk's refusal, got: {refused:?}"
            );
        }
    }

    mod given_a_map_that_repeats_a_key {
        use super::*;

        #[tokio::test]
        async fn is_refused_as_a_repeated_key() {
            let cipher = cipher().await;

            let refused = ciphertext()
                .path(segment!("users"))
                .encrypt(RepeatsAKey, &cipher.default_keyset())
                .await;

            assert_eq!(
                refusal_of(&refused).and_then(refusal::Error::reason),
                Some(Reason::RepeatedKey),
                "expected the reason `repeated_key`, got: {refused:?}"
            );
        }
    }

    mod given_a_value_that_cannot_be_encrypted_for_another_reason {
        use super::*;

        #[tokio::test]
        async fn is_refused_as_unframeable() {
            let cipher = cipher().await;

            let refused = ciphertext()
                .path(segment!("users"))
                .encrypt(DropsAnEntry, &cipher.default_keyset())
                .await;

            assert_eq!(
                refusal_of(&refused).and_then(refusal::Error::reason),
                Some(Reason::Unframeable),
                "expected the reason `unframeable`, got: {refused:?}"
            );
        }
    }

    mod given_the_cipher_error_of_a_walk {
        use super::*;

        #[test]
        fn is_an_aead_error() {
            let error = walk_refusal(EncryptError::Cipher(Unspecified));

            assert!(
                matches!(error, Error::Aead),
                "expected `Error::Aead`, got: {error:?}"
            );
        }
    }
}
