//! The [`EncryptionDeclaration`] trait.

use crate::encrypt::{EncryptCall, EncryptFold, Encrypts};
use crate::KeysetCipher;

/// A declaration that can encrypt: each ciphertext in it has a context.
///
/// [`encrypt`](Self::encrypt) is the call.
///
/// A declaration implements this trait only when its type says that it can
/// encrypt. So a ciphertext with no context does not encrypt, and the
/// compiler says so:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, EncryptionDeclaration as _};
/// use stack_encrypt::KeysetCipher;
///
/// fn seal<K>(cipher: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let pending = ciphertext().encrypt("ada@example.com", cipher);
/// }
/// ```
///
/// With a path, it compiles:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, KeysetCipher};
///
/// fn seal<K>(cipher: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let pending = ciphertext()
///         .path(segment!("users"))
///         .encrypt("ada@example.com", cipher);
/// #   let _ = pending;
/// }
/// ```
///
/// | Declaration | Can encrypt |
/// |---|---|
/// | [`ciphertext()`](crate::encrypt::ciphertext) | No: it has no context |
/// | [`passthrough()`](crate::encrypt::passthrough) | Yes: it has no context to need |
/// | `a` with a path, and then a partition or a bind | Yes: each one is a component of the context |
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot encrypt: a ciphertext in it has no context",
    note = "give the declaration a path: `.path(segment!(\"users\"))`"
)]
pub trait EncryptionDeclaration: EncryptFold {
    /// Encrypt `value` as this declaration says.
    ///
    /// The value has the shape that the declaration takes: the bound is
    /// [`Encrypts<V>`](Encrypts). A value of another shape does not
    /// compile. A query of `op::Between` takes a pair of bounds, so the
    /// value need not be an [`Encrypt`](crate::Encrypt). A declaration that
    /// refuses the value in [`stage`](Encrypts::stage) wipes it there.
    ///
    /// The result is a map of each output under its key.
    ///
    /// The method returns an [`EncryptCall`]. A declaration with a
    /// [`given`](crate::context::given()) component takes its values on that
    /// call, with [`with_partition`](EncryptCall::with_partition),
    /// [`with_bind`](EncryptCall::with_bind), and
    /// [`with_path`](EncryptCall::with_path).
    ///
    /// | When | What happens |
    /// |---|---|
    /// | `encrypt` is called | The value is walked once into the declaration's [`sink`](EncryptFold::sink) |
    /// | The call has every given value, and it is awaited or made a [`Pending`](crate::Pending) | [`fold_encrypt`](EncryptFold::fold_encrypt) starts with no component in the outer context. Each adapter adds its component. A record or a sequence folds each declaration inside it. Each [`ciphertext()`](crate::encrypt::ciphertext) makes its key request, and a [`passthrough()`](crate::encrypt::passthrough) makes none |
    /// | The `Pending` is awaited | The keys are requested, as one batch. Each `ciphertext()` then seals what the walk staged |
    ///
    /// ```
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::{segment, CipherText, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // `with_detected_credentials` reads the credentials from the environment,
    /// // or from the profile that `npx stash auth login` writes.
    /// # #[cfg(feature = "http")]
    /// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
    /// let cipher = StackCipher::with_detected_credentials().await?;
    /// # drop(cipher); Ok(()) }
    /// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
    /// let keyset = cipher.default_keyset();
    /// let email = ciphertext().path(segment!("users")).path(segment!("email"));
    ///
    /// // The value is walked. Nothing is sent.
    /// let call = email.encrypt("ada@example.com", &keyset);
    ///
    /// // The declaration is folded: the context is `(users, email)`, and
    /// // one key request is made. Then the key is requested, and the value
    /// // is sealed.
    /// let encrypted = call.await?;
    /// assert!(matches!(&encrypted, CipherText::Map(outputs) if outputs[0].0 == "c"));
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// The call resolves to:
    ///
    /// - [`Error::Input`](crate::Error::Input) when the walk refuses the value. The refusal is
    ///   the one that a record described as data gives. What the walk
    ///   staged is dropped, and that wipes it:
    ///
    ///   | The walk's refusal | The error |
    ///   |---|---|
    ///   | The value's own error | `SourceFailed`. The value's error is its cause |
    ///   | A map with a key twice | The reason `repeated_key` |
    ///   | Any other value that cannot be encrypted | The reason `unframeable` |
    ///
    /// - [`Error::PathSegment`](crate::Error::PathSegment) when a path
    ///   segment that the caller gave to
    ///   [`with_path`](EncryptCall::with_path) breaks the rule of a
    ///   segment. No key is requested;
    /// - [`Error::DescriptorTooLong`](crate::Error::DescriptorTooLong) when the context, with the values that
    ///   the caller gave, is too long for a key descriptor. No key is
    ///   requested;
    /// - any error of [`fold_encrypt`](EncryptFold::fold_encrypt).
    fn encrypt<'a, V, K>(
        self,
        value: V,
        cipher: &'a KeysetCipher<'_, K>,
    ) -> EncryptCall<'a, Self, K, Self::GivenPartitions, Self::GivenBinds, Self::GivenPaths>
    where
        Self: Encrypts<V>,
        K: 'static,
    {
        walk(self, value, cipher)
    }
}

/// The call of `encrypt`: `value` walked once into the sink of
/// `declaration`, with [`stage`](Encrypts::stage).
fn walk<'a, D, V, K>(
    declaration: D,
    value: V,
    cipher: &'a KeysetCipher<'_, K>,
) -> EncryptCall<'a, D, K, D::GivenPartitions, D::GivenBinds, D::GivenPaths>
where
    D: Encrypts<V>,
    K: 'static,
{
    let staged = declaration.stage(value).map_err(crate::Error::from);
    EncryptCall::new(declaration, staged, cipher)
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::{
        AnySink, Error as _, Logical, MapSink as _, Physical, SeqSink as _, SourceError, Step,
        TakesScalar, TakesSeq,
    };
    use recipher_aead::{EncryptError, EncryptSeq, Scalar, Unencryptable};

    use super::*;
    use crate::context::OuterContext;
    use crate::encrypt::traits::{stage_any_shape, StageError};
    use crate::encrypt::{
        ciphertext, passthrough, record, sequence, Declaration, RecordDeclaration as _, WalkError,
    };
    use crate::error::refusal::{self, Reason};
    use crate::tests::cipher;
    use crate::{segment, CipherText, Encrypt, Error, Unspecified};
    use crate::{Pending, StackCipherText};

    /// The error of a call that was not reading a row of a batch.
    fn stage_error_of(error: WalkError) -> Error {
        Error::from(StageError::of(error))
    }

    /// The error of a call that read a batch.
    fn stage_error_of_batch(error: WalkError) -> Error {
        Error::from(StageError::of_batch(error))
    }

    /// A value whose walk fails before it writes anything.
    struct Fails;

    impl Encrypt for Fails {
        fn visit<S>(self, _: S) -> Result<S::Ok, S::Error>
        where
            S: AnySink,
        {
            Err(S::Error::source(SourceError::msg("the source failed")))
        }
    }

    impl crate::EncryptNull for Fails {}

    /// A map that gives the key `a` twice.
    struct RepeatsAKey;

    impl Encrypt for RepeatsAKey {
        fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: AnySink,
        {
            let mut map = sink.map(Some(2))?;
            1u64.visit(map.entry("a")?)?;
            2u64.visit(map.entry("a")?)?;
            map.end()
        }
    }

    impl crate::EncryptNull for RepeatsAKey {}

    /// Text that says it is a date. The text is not a valid date.
    struct NotADate;

    impl Encrypt for NotADate {
        fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: AnySink,
        {
            self.visit_scalar(sink)
        }
    }

    impl crate::EncryptNull for NotADate {}

    impl Scalar for NotADate {
        fn visit_scalar<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: TakesScalar,
        {
            sink.scalar(Some(Logical::Date), Physical::Text("not a date"))
        }
    }

    /// A value that is stored in the clear: a passthrough.
    struct InTheClear;

    impl Encrypt for InTheClear {
        fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: AnySink,
        {
            7u64.visit(sink.passthrough()?)
        }
    }

    impl crate::EncryptNull for InTheClear {}

    /// A map that takes the sink of an entry and writes no value into it.
    struct DropsAnEntry;

    impl Encrypt for DropsAnEntry {
        fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: AnySink,
        {
            let mut map = sink.map(Some(1))?;
            drop(map.entry("a")?);
            map.end()
        }
    }

    impl crate::EncryptNull for DropsAnEntry {}

    /// A sequence of three values that takes the sink of the second element
    /// and writes no value into it.
    struct DropsTheSecondElement;

    impl Encrypt for DropsTheSecondElement {
        fn visit<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: AnySink,
        {
            self.visit_seq(sink)
        }
    }

    impl EncryptSeq for DropsTheSecondElement {
        fn visit_seq<S>(self, sink: S) -> Result<S::Ok, S::Error>
        where
            S: TakesSeq,
        {
            let mut seq = sink.seq(Some(3))?;
            7u64.visit(seq.element()?).map(drop)?;
            drop(seq.element()?);
            7u64.visit(seq.element()?).map(drop)?;
            seq.end()
        }
    }

    impl crate::EncryptNull for DropsTheSecondElement {}

    /// A declaration that can encrypt whatever is inside it, and that takes
    /// a value of any shape.
    struct Unchecked<A>(A);

    impl<A> crate::__private::PrivateTrait for Unchecked<A> {}

    impl<A> Declaration for Unchecked<A>
    where
        A: Declaration,
    {
        type GivenPartitions = A::GivenPartitions;
        type GivenBinds = A::GivenBinds;
        type GivenPaths = A::GivenPaths;
    }

    impl<A> EncryptFold for Unchecked<A>
    where
        A: EncryptFold,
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
            self.0.fold_encrypt(staged, cipher, outer)
        }
    }

    impl<A> EncryptionDeclaration for Unchecked<A> where A: EncryptFold {}

    /// `Unchecked` takes a value of any shape, as a declaration that is data
    /// does.
    impl<A, V> Encrypts<V> for Unchecked<A>
    where
        A: EncryptFold,
        V: Encrypt,
    {
        fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError> {
            stage_any_shape(self, value)
        }
    }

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
        async fn starts_with_no_component_in_the_contexts() {
            let cipher = cipher().await;

            let encrypted = ciphertext()
                .path(segment!("users"))
                .encrypt(7u64, &cipher.default_keyset())
                .await
                .expect("the declaration should run");

            // A component that `encrypt` added would make the context a pair.
            // Then `users` alone would not open the ciphertext.
            let sealed = crate::tests::sealed_node(encrypted);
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
                        place,
                        row: None,
                        ..
                    }) if place.steps().is_empty()
                ),
                "one value has no place and no row, got: {refused:?}"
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
        async fn is_refused_as_a_repeated_key_by_a_record() {
            let cipher = cipher().await;
            let record = record()
                .path(segment!("users"))
                .field("a", ciphertext().path(segment!("a")));

            // The value is not an `EncryptMap`, so the compiler refuses it
            // for a record. `Unchecked` skips that check.
            let refused = Unchecked(record)
                .encrypt(RepeatsAKey, &cipher.default_keyset())
                .await;

            assert_eq!(
                refusal_of(&refused).and_then(refusal::Error::reason),
                Some(Reason::RepeatedKey),
                "expected the reason `repeated_key`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn is_refused_as_not_a_scalar_by_a_ciphertext() {
            let cipher = cipher().await;

            // A ciphertext does not encrypt a map, so the compiler refuses
            // this value. `Unchecked` skips that check. The ciphertext then
            // refuses the map before the ciphertext reads a key.
            let refused = Unchecked(ciphertext().path(segment!("users")))
                .encrypt(RepeatsAKey, &cipher.default_keyset())
                .await;

            assert_eq!(
                refusal_of(&refused).and_then(refusal::Error::reason),
                Some(Reason::NotAScalar),
                "expected the reason `not_a_scalar`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn is_refused_as_a_repeated_key_by_a_passthrough() {
            let cipher = cipher().await;

            let refused = passthrough()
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

            // The value is text that says it is a date.
            let refused = ciphertext()
                .path(segment!("users"))
                .encrypt(NotADate, &cipher.default_keyset())
                .await;

            assert_eq!(
                refusal_of(&refused).and_then(refusal::Error::reason),
                Some(Reason::Unframeable),
                "expected the reason `unframeable`, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn is_refused_as_unframeable_in_its_row_by_a_sequence() {
            let cipher = cipher().await;

            let refused = sequence()
                .each(ciphertext().path(segment!("tags")))
                .encrypt(DropsTheSecondElement, &cipher.default_keyset())
                .await;

            assert_eq!(
                refusal_of(&refused).map(|refusal| (refusal.reason(), refusal.row())),
                Some((Some(Reason::Unframeable), Some(1))),
                "expected the reason `unframeable` in row 1, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn is_refused_as_unframeable_by_a_passthrough() {
            let cipher = cipher().await;

            let refused = passthrough()
                .encrypt(DropsAnEntry, &cipher.default_keyset())
                .await;

            assert_eq!(
                refusal_of(&refused).and_then(refusal::Error::reason),
                Some(Reason::Unframeable),
                "expected the reason `unframeable`, got: {refused:?}"
            );
        }
    }

    mod given_a_ciphertext_and_a_value_that_is_not_one_scalar {
        use super::*;

        /// Why a ciphertext refuses `value`, if it does.
        ///
        /// The compiler refuses each of these values for a ciphertext.
        /// `Unchecked` skips that check, as a record does for the value of
        /// a field.
        async fn reason_for(value: impl Encrypt) -> Option<Reason> {
            let cipher = cipher().await;
            let refused = Unchecked(ciphertext().path(segment!("users")))
                .encrypt(value, &cipher.default_keyset())
                .await;
            refusal_of(&refused).and_then(refusal::Error::reason)
        }

        #[tokio::test]
        async fn refuses_a_sequence_as_not_a_scalar() {
            assert_eq!(reason_for(vec![1u64, 2]).await, Some(Reason::NotAScalar));
        }

        #[tokio::test]
        async fn refuses_a_sequence_with_no_element_as_not_a_scalar() {
            assert_eq!(
                reason_for(Vec::<u64>::new()).await,
                Some(Reason::NotAScalar)
            );
        }

        #[tokio::test]
        async fn refuses_a_map_as_not_a_scalar() {
            let map = std::collections::BTreeMap::from([("a", 1u64)]);

            assert_eq!(reason_for(map).await, Some(Reason::NotAScalar));
        }

        #[tokio::test]
        async fn refuses_a_value_in_the_clear_as_not_a_scalar() {
            assert_eq!(reason_for(InTheClear).await, Some(Reason::NotAScalar));
        }

        #[tokio::test]
        async fn takes_a_null() {
            let cipher = cipher().await;

            let encrypted = Unchecked(ciphertext().path(segment!("users")))
                .encrypt(None::<u64>, &cipher.default_keyset())
                .await;

            assert!(
                encrypted.is_ok(),
                "a null should be sealed, got: {encrypted:?}"
            );
        }
    }

    mod given_one_declaration_and_two_values {
        use super::*;
        use crate::context::{TenantId, UniqueId};
        use crate::nonempty;

        #[tokio::test]
        async fn encrypts_both_with_a_ciphertext_and_each_kind_of_component() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let declaration = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(nonempty!("acme")))
                .bind(UniqueId(42u64));

            let first = declaration.encrypt(7u64, &keyset).await.err();
            let second = declaration.encrypt(9u64, &keyset).await.err();

            assert!(first.is_none(), "the first call should run, got: {first:?}");
            assert!(
                second.is_none(),
                "the second call should run with the same declaration, got: {second:?}"
            );
        }

        #[tokio::test]
        async fn encrypts_both_with_a_passthrough() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let declaration = passthrough();

            let first = declaration.encrypt(7u64, &keyset).await.err();
            let second = declaration.encrypt(9u64, &keyset).await.err();

            assert!(first.is_none(), "the first call should run, got: {first:?}");
            assert!(
                second.is_none(),
                "the second call should run with the same declaration, got: {second:?}"
            );
        }
    }

    mod given_a_value_that_is_not_a_sequence {
        use recipher_aead::plaintext::Path;
        use recipher_aead::Refusal;

        use super::*;

        #[test]
        fn is_refused_as_not_an_array() {
            let error = stage_error_of(EncryptError::Shape(Refusal::new(
                Unencryptable::NotASequence,
                Path::new(Vec::new()),
            )));
            let refused: Result<(), Error> = Err(error);

            assert_eq!(
                refusal_of(&refused).and_then(refusal::Error::reason),
                Some(Reason::NotAnArray),
                "expected the reason `not_an_array`, got: {refused:?}"
            );
        }
    }

    mod given_a_refusal_of_the_shape_of_a_value {
        use recipher_aead::plaintext::Path;
        use recipher_aead::Refusal;

        use super::*;

        /// The reason and the field of the error for `reason` at `steps`.
        fn refused(reason: Unencryptable, steps: Vec<Step>) -> (Option<Reason>, Option<String>) {
            let error = stage_error_of(EncryptError::Shape(Refusal::new(reason, Path::new(steps))));
            let refused: Result<(), Error> = Err(error);
            let refusal = refusal_of(&refused);
            (
                refusal.and_then(refusal::Error::reason),
                refusal.and_then(refusal::Error::field).map(str::to_owned),
            )
        }

        fn in_email() -> Vec<Step> {
            vec![Step::Key(String::from("email"))]
        }

        #[test]
        fn names_the_field_whose_value_is_not_a_scalar() {
            assert_eq!(
                refused(Unencryptable::NotAScalar, in_email()),
                (Some(Reason::NotAScalar), Some(String::from("email")))
            );
        }

        #[test]
        fn names_the_field_whose_value_is_not_a_sequence() {
            assert_eq!(
                refused(Unencryptable::NotASequence, in_email()),
                (Some(Reason::NotAnArray), Some(String::from("email")))
            );
        }

        #[test]
        fn names_the_field_whose_value_is_not_a_map() {
            assert_eq!(
                refused(Unencryptable::NotAMap, in_email()),
                (Some(Reason::NotAnObject), Some(String::from("email")))
            );
        }

        #[test]
        fn names_no_field_for_a_value_that_is_not_in_a_field() {
            assert_eq!(
                refused(Unencryptable::NotAScalar, Vec::new()),
                (Some(Reason::NotAScalar), None)
            );
        }

        #[test]
        fn names_the_field_for_every_reason_at_a_key() {
            assert_eq!(
                refused(Unencryptable::InvalidValue, in_email()),
                (Some(Reason::Unframeable), Some(String::from("email"))),
                "the first step of the place is a field, for every reason"
            );
        }

        #[test]
        fn names_the_outer_field_of_a_record_in_a_record() {
            let in_profile = vec![
                Step::Key(String::from("profile")),
                Step::Key(String::from("nickname")),
            ];

            assert_eq!(
                refused(Unencryptable::MissingKey, in_profile),
                (Some(Reason::FieldMissing), Some(String::from("profile"))),
                "the field is the first step of the place"
            );
        }

        #[test]
        fn keeps_each_step_of_the_place() {
            let steps = vec![Step::Key(String::from("tags")), Step::Index(0)];
            let error = stage_error_of(EncryptError::Shape(Refusal::new(
                Unencryptable::NotAScalar,
                Path::new(steps.clone()),
            )));
            let refused: Result<(), Error> = Err(error);

            assert_eq!(
                refusal_of(&refused)
                    .and_then(refusal::Error::place)
                    .map(Path::steps),
                Some(&steps[..]),
                "the place should be the path of the refusal"
            );
        }
    }

    mod given_a_walk_that_stopped_in_a_row {
        use recipher_aead::plaintext::Path;
        use recipher_aead::Refusal;

        use super::*;

        /// The row, the field, and the steps of the place of the error
        /// for `error`, when `batch` says whether the call read a batch.
        fn placed(error: WalkError, batch: bool) -> (Option<usize>, Option<String>, Vec<Step>) {
            let error = match batch {
                true => stage_error_of_batch(error),
                false => stage_error_of(error),
            };
            let refused: Result<(), Error> = Err(error);
            let refusal = refusal_of(&refused);
            (
                refusal.and_then(refusal::Error::row),
                refusal.and_then(refusal::Error::field).map(str::to_owned),
                refusal
                    .and_then(refusal::Error::place)
                    .map(|place| place.steps().to_vec())
                    .unwrap_or_default(),
            )
        }

        fn shape(reason: Unencryptable, steps: Vec<Step>) -> WalkError {
            EncryptError::Shape(Refusal::new(reason, Path::new(steps)))
        }

        #[test]
        fn names_the_row_of_a_value_with_the_wrong_shape() {
            assert_eq!(
                placed(shape(Unencryptable::NotAMap, vec![Step::Index(2)]), true),
                (Some(2), None, Vec::new()),
                "a row that is not a map should be named"
            );
        }

        #[test]
        fn names_the_row_and_the_field() {
            let in_email = vec![Step::Index(2), Step::Key(String::from("email"))];

            assert_eq!(
                placed(shape(Unencryptable::MissingKey, in_email), true),
                (
                    Some(2),
                    Some(String::from("email")),
                    vec![Step::Key(String::from("email"))]
                ),
                "a field that a row lacks should be named with its row"
            );
        }

        #[test]
        fn names_the_row_and_each_step_inside_it() {
            let in_tags = vec![
                Step::Index(1),
                Step::Key(String::from("tags")),
                Step::Index(0),
            ];

            assert_eq!(
                placed(shape(Unencryptable::DroppedChild, in_tags), true),
                (
                    Some(1),
                    Some(String::from("tags")),
                    vec![Step::Key(String::from("tags")), Step::Index(0)]
                ),
                "the place should start inside the row"
            );
        }

        #[test]
        fn names_no_row_for_an_error_of_the_value() {
            let error = WalkError::source(SourceError::msg("the source failed"));

            assert_eq!(
                placed(error, true),
                (None, None, Vec::new()),
                "a value can fail between two rows, so its error names no row"
            );
        }

        #[test]
        fn names_no_row_when_the_walk_read_no_batch() {
            assert_eq!(
                placed(
                    shape(Unencryptable::NotAScalar, vec![Step::Index(2)]),
                    false
                ),
                (None, None, vec![Step::Index(2)]),
                "a walk of one value has no row to name, so the element stays in the place"
            );
        }
    }

    mod given_the_cipher_error_of_a_walk {
        use super::*;

        #[test]
        fn is_an_aead_error() {
            let error = stage_error_of(EncryptError::Cipher(Unspecified));

            assert!(
                matches!(error, Error::Aead),
                "expected `Error::Aead`, got: {error:?}"
            );
        }
    }
}
