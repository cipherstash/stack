//! The [`EncryptionDeclaration`] trait.

use recipher_aead::plaintext::Step;
use recipher_aead::{EncryptError, Unencryptable};

use crate::encrypt::{EncryptCall, EncryptFold, Encrypts, WalkError};
use crate::error::refusal::{self, Reason};
use crate::{Encrypt, Error, KeysetCipher, Unspecified};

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
    /// compile. Every value with a shape is an [`Encrypt`], and a
    /// declaration that refuses the call walks the value into a sink that
    /// keeps nothing, so that it is wiped as a walk wipes it.
    ///
    /// The result is a map of each output under its key.
    ///
    /// The method returns an [`EncryptCall`]. A declaration with a
    /// [`given`](crate::context::given()) component takes its values on that
    /// call, with [`with_partition`](EncryptCall::with_partition) and
    /// [`with_bind`](EncryptCall::with_bind).
    ///
    /// | When | What happens |
    /// |---|---|
    /// | `encrypt` is called | The value is walked once into the declaration's sink, with [`stage`](Encrypts::stage) |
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
    /// - [`Error::DescriptorTooLong`] when the context, with the values that
    ///   the caller gave, is too long for a key descriptor. No key is
    ///   requested;
    /// - any error of [`fold_encrypt`](EncryptFold::fold_encrypt).
    fn encrypt<'a, V, K>(
        self,
        value: V,
        cipher: &'a KeysetCipher<'_, K>,
    ) -> EncryptCall<'a, Self, K, Self::GivenPartitions, Self::GivenBinds, V>
    where
        Self: Encrypts<V>,
        V: Encrypt,
        K: 'static,
    {
        walk(self, value, cipher)
    }
}

/// The call of `encrypt`: `value` walked once into the sink of
/// `declaration`, with [`stage`](Encrypts::stage).
pub(crate) fn walk<'a, D, V, K>(
    declaration: D,
    value: V,
    cipher: &'a KeysetCipher<'_, K>,
) -> EncryptCall<'a, D, K, D::GivenPartitions, D::GivenBinds, V>
where
    D: Encrypts<V>,
    K: 'static,
{
    let mut staged = D::StagedPlaintext::default();
    let staged = match declaration.stage(value, &mut staged) {
        Ok(()) => Ok(staged),
        Err(error) => Err(walk_refusal(error, D::row_in_progress(&staged))),
    };
    EncryptCall::new(declaration, staged, cipher)
}

/// The error of a walk, as the refusal that a record described as data
/// gives for the same value.
///
/// A refusal of a record names the field that it is about: an entry that
/// no field takes, or a field that the value lacks.
///
/// `row` is the row of a batch that the call was reading when the call
/// stopped. When the call refused the value for its shape, the error
/// names that row. A value's own error names no row, because the value
/// can fail between two rows.
pub(crate) fn walk_refusal(error: WalkError, row: Option<usize>) -> Error {
    let refused = match error {
        EncryptError::Source(cause) => refusal::Error::SourceFailed {
            field: None,
            row: None,
            cause,
        },
        EncryptError::Shape(shape) => {
            let (reason, names_a_field) = match shape.reason() {
                Unencryptable::DuplicateKey => (Reason::RepeatedKey, false),
                Unencryptable::UnknownKey => (Reason::UnknownField, true),
                Unencryptable::MissingKey => (Reason::FieldMissing, true),
                // A record, a sequence, and a ciphertext do not know the
                // name of a field. `InField` adds the name when the whole
                // value of a field has the wrong shape.
                Unencryptable::NotAMap => (Reason::NotAnObject, true),
                Unencryptable::NotASequence => (Reason::NotAnArray, true),
                Unencryptable::NotAScalar => (Reason::NotAScalar, true),
                _ => (Reason::Unframeable, false),
            };
            let refused = refusal::Error::bad_source(reason);
            let refused = match shape.path().steps().last() {
                Some(Step::Key(field)) if names_a_field => refused.in_field(field),
                _ => refused,
            };
            match row {
                Some(row) => refused.in_row(row),
                None => refused,
            }
        }
        // A walk uses no cipher. So a walk does not give this error.
        EncryptError::Cipher(Unspecified) => return Error::Aead,
    };
    refused.into_crate()
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::{
        AnySink, Error as _, Logical, MapSink as _, Physical, SourceError, TakesScalar,
    };
    use recipher_aead::Scalar;

    use super::*;
    use crate::context::OuterContext;
    use crate::encrypt::traits::stage_any_shape;
    use crate::encrypt::{ciphertext, passthrough, record, Declaration, RecordDeclaration as _};
    use crate::tests::cipher;
    use crate::{segment, CipherText, Encrypt};
    use crate::{Pending, StackCipherText};

    /// The error of a call that was not reading a row of a batch.
    fn walk_refusal_of(error: WalkError) -> Error {
        walk_refusal(error, None)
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

        fn sink<'s>(&'s self, staged: &'s mut Self::StagedPlaintext) -> Self::Sink<'s> {
            self.0.sink(staged)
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

        fn is_omitted(staged: &Self::StagedPlaintext) -> bool {
            A::is_omitted(staged)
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
        type Encrypted = StackCipherText;

        fn stage(&self, value: V, staged: &mut Self::StagedPlaintext) -> Result<(), WalkError> {
            stage_any_shape(self, value, staged)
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
            let error = walk_refusal_of(EncryptError::Shape(Refusal::new(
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
            let error =
                walk_refusal_of(EncryptError::Shape(Refusal::new(reason, Path::new(steps))));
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
        fn names_no_field_for_another_reason_at_a_key() {
            assert_eq!(
                refused(Unencryptable::InvalidValue, in_email()),
                (Some(Reason::Unframeable), None),
                "a key of another refusal can be a key of the value, and not a field"
            );
        }
    }

    mod given_a_walk_that_stopped_in_a_row {
        use recipher_aead::plaintext::Path;
        use recipher_aead::Refusal;

        use super::*;

        /// The row and the field of the error for `error`, when the call
        /// stopped in row 2.
        fn in_row_2(error: WalkError) -> (Option<usize>, Option<String>) {
            let refused: Result<(), Error> = Err(walk_refusal(error, Some(2)));
            let refusal = refusal_of(&refused);
            (
                refusal.and_then(refusal::Error::row),
                refusal.and_then(refusal::Error::field).map(str::to_owned),
            )
        }

        fn shape(reason: Unencryptable, steps: Vec<Step>) -> WalkError {
            EncryptError::Shape(Refusal::new(reason, Path::new(steps)))
        }

        #[test]
        fn names_the_row_of_a_value_with_the_wrong_shape() {
            assert_eq!(
                in_row_2(shape(Unencryptable::NotAMap, Vec::new())),
                (Some(2), None),
                "a row that is not a map should be named"
            );
        }

        #[test]
        fn names_the_row_and_the_field() {
            let in_email = vec![Step::Key(String::from("email"))];

            assert_eq!(
                in_row_2(shape(Unencryptable::MissingKey, in_email)),
                (Some(2), Some(String::from("email"))),
                "a field that a row lacks should be named with its row"
            );
        }

        #[test]
        fn names_no_row_for_an_error_of_the_value() {
            let error = WalkError::source(SourceError::msg("the source failed"));

            assert_eq!(
                in_row_2(error),
                (None, None),
                "a value can fail between two rows, so its error names no row"
            );
        }

        #[test]
        fn names_no_row_when_the_walk_read_no_row() {
            let error = walk_refusal(shape(Unencryptable::NotAMap, Vec::new()), None);
            let refused: Result<(), Error> = Err(error);

            assert_eq!(
                refusal_of(&refused).and_then(refusal::Error::row),
                None,
                "a walk of one record has no row to name"
            );
        }
    }

    mod given_the_cipher_error_of_a_walk {
        use super::*;

        #[test]
        fn is_an_aead_error() {
            let error = walk_refusal_of(EncryptError::Cipher(Unspecified));

            assert!(
                matches!(error, Error::Aead),
                "expected `Error::Aead`, got: {error:?}"
            );
        }
    }
}
