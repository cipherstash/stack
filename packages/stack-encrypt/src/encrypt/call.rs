//! The [`EncryptCall`]: one call of `encrypt`, before it is awaited.

use std::future::IntoFuture;
use std::marker::PhantomData;

use crate::context::{GivenValues, OuterContext};
use crate::encrypt::{EncryptFold, StartsAs, TypedEncryptCall};
use crate::{Error, KeysetCipher, Pending, StackCipherText};

/// One call of
/// [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt), before it
/// is awaited.
///
/// The value has been walked. Nothing is sent. The call waits for the
/// values of the [`given`](crate::context::given()) components of the
/// declaration:
///
/// | The declaration has | The call needs |
/// |---|---|
/// | A given partition | [`with_partition`](Self::with_partition) |
/// | A given bind | [`with_bind`](Self::with_bind) |
/// | No given component | Nothing |
///
/// A call that has every value can be awaited:
///
/// ```
/// use stack_encrypt::context::{given, TenantId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, StackCipher};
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
///
/// // The value is walked. Nothing is sent.
/// let call = ciphertext()
///     .path(segment!("users"))
///     .partition(given::<TenantId<u64>>())
///     .encrypt("ada@example.com", &keyset);
///
/// // The call has the tenant now, so it can be awaited. The key is
/// // requested, and the value is sealed.
/// let encrypted = call.with_partition(TenantId(42)).await?;
/// # let _ = encrypted;
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// A call that lacks a value cannot be awaited, and the compiler says so:
///
/// ```compile_fail
/// use stack_encrypt::context::{given, TenantId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, StackCipher};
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
/// let encrypted = ciphertext()
///     .path(segment!("users"))
///     .partition(given::<TenantId<u64>>())
///     .encrypt("ada@example.com", &keyset)
///     .await?;
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// `P` and `B` are the lists of the partitions and the binds that the call
/// still needs. Each is `()` when the call needs none.
#[must_use = "an `EncryptCall` does nothing until it is awaited, or until its `Pending` is"]
pub struct EncryptCall<'a, D, K, P, B>
where
    D: EncryptFold,
{
    declaration: D,
    /// What the walk staged, or why the walk refused the value.
    pub(crate) staged: Result<D::StagedPlaintext, Error>,
    cipher: &'a KeysetCipher<'a, K>,
    /// The values that the caller has given so far.
    outer: OuterContext,
    needs: PhantomData<fn() -> (P, B)>,
}

impl<'a, D, K> EncryptCall<'a, D, K, D::GivenPartitions, D::GivenBinds>
where
    D: EncryptFold,
{
    /// A call that has no value from the caller yet.
    pub(crate) fn new(
        declaration: D,
        staged: Result<D::StagedPlaintext, Error>,
        cipher: &'a KeysetCipher<'_, K>,
    ) -> Self {
        Self {
            declaration,
            staged,
            cipher,
            outer: OuterContext::empty(),
            needs: PhantomData,
        }
    }

    /// This call as a [`TypedEncryptCall`]: a call that returns the typed
    /// output of the declaration. For a declaration that seals a value, the
    /// output is an [`Encrypted`](crate::output::Encrypted) whose type lists
    /// its terms and its labels.
    ///
    /// The caller gives the values of the `given` components to the typed
    /// call, after this method. The output has each label in the order of
    /// the declaration, and each labelled path segment. A partition, a bind,
    /// or a path segment that is not a label is in the context only. The
    /// key descriptor and the AAD are the ones of this call.
    ///
    /// For a query, the output is an
    /// [`EncryptedQuery`](crate::output::EncryptedQuery): the labelled path,
    /// and each term of the query as its own type. The output has no sealed
    /// value and no label. See [`IndexQuery`](crate::encrypt::IndexQuery).
    ///
    /// Each index adds its term, as its own type, in the order of the
    /// declaration. The module [`output`](crate::output) has an example
    /// that reads a term by its type.
    ///
    /// A [`record()`](crate::encrypt::record()) returns a
    /// [`Map`](crate::output::Map) of its fields, with what the record
    /// states stored once in an
    /// [`UnderContext`](crate::output::UnderContext) around it.
    /// A [`sequence()`](crate::encrypt::sequence()) returns a `Vec` of its
    /// elements. See
    /// [the typed output of a record](crate::encrypt::record()#the-typed-output)
    /// for an example, and for what it costs.
    ///
    /// ```
    /// use stack_encrypt::context::{given, label, TenantId, UniqueId};
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::output::{Encrypted, HList, HNil};
    /// use stack_encrypt::{segment, StackCipher};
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
    ///
    /// let encrypted: Encrypted<String, HNil, HList![TenantId<u64>, UniqueId<u64>]> = ciphertext()
    ///     .of::<String>()
    ///     .path(segment!("users"))
    ///     .partition(label(TenantId(42u64)))
    ///     .bind(label(given::<UniqueId<u64>>()))
    ///     .encrypt("ada@example.com", &keyset)
    ///     .typed()
    ///     .with_bind(UniqueId(7))
    ///     .await?;
    ///
    /// // The caller reads each label by its type.
    /// let tenant: &TenantId<u64> = encrypted.label();
    /// let user: &UniqueId<u64> = encrypted.label();
    /// assert_eq!(tenant, &TenantId(42), "the output should have the tenant of the declaration");
    /// assert_eq!(user, &UniqueId(7), "the output should have the unique ID that the caller gave");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    pub fn typed(
        self,
    ) -> TypedEncryptCall<
        'a,
        D,
        K,
        <D::GivenPartitions as StartsAs>::Start,
        <D::GivenBinds as StartsAs>::Start,
    >
    where
        D: crate::encrypt::DeclaredOutput<crate::output::HNil, crate::output::HNil>,
        D::GivenPartitions: StartsAs,
        D::GivenBinds: StartsAs,
    {
        TypedEncryptCall::new(
            self.declaration,
            self.staged,
            self.cipher,
            D::GivenPartitions::start(),
            D::GivenBinds::start(),
        )
        .with_outer(|_| self.outer)
    }
}

impl<'a, D, K, P, B> EncryptCall<'a, D, K, P, B>
where
    D: EncryptFold,
{
    /// Give the partition that the declaration takes from the caller.
    ///
    /// A partition splits data into groups. A value that is encrypted for
    /// one group does not decrypt for another.
    ///
    /// # The tenant of a request
    ///
    /// The declaration says the type of the partition, and each request
    /// gives its tenant:
    ///
    /// ```
    /// use stack_encrypt::context::{given, TenantId};
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::{segment, StackCipher};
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
    ///
    /// // The context is `((users, email), (tenant_id, 42))`.
    /// let encrypted = ciphertext()
    ///     .path(segment!("users"))
    ///     .path(segment!("email"))
    ///     .partition(given::<TenantId<u64>>())
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(TenantId(42))
    ///     .await?;
    /// # let _ = encrypted;
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # What the compiler refuses
    ///
    /// The value must match the declaration in type. A declaration with
    /// no given partition takes none:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::{segment, StackCipher};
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
    /// let call = ciphertext()
    ///     .path(segment!("users"))
    ///     .partition(TenantId(42u64))
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(TenantId(42u64));
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// A value with no name:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::{given, TenantId};
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::{segment, StackCipher};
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
    /// let call = ciphertext()
    ///     .path(segment!("users"))
    ///     .partition(given::<TenantId<u64>>())
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(42u64);
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// A value from the caller is never empty. The type of a `given`
    /// component cannot be empty, so an empty value does not compile. See
    /// [`given`](crate::context::given()).
    ///
    /// # What is refused when the call runs
    ///
    /// One check of the context still runs when the call runs. The check
    /// runs after the value is walked, before any key is requested. A
    /// context that is too long for a key descriptor
    /// ([`Descriptor::MAX_LEN`](crate::Descriptor::MAX_LEN) bytes) is
    /// refused with [`Error::DescriptorTooLong`]. A long value from the
    /// caller can make it too long.
    ///
    /// The value of a label needs a form beside the ciphertext. The
    /// compiler checks that, with [`LabelValue`](crate::context::LabelValue).
    /// So no call is refused for it when the call runs.
    pub fn with_partition<V>(self, values: V) -> EncryptCall<'a, D, K, (), B>
    where
        V: GivenValues<P>,
    {
        self.with_outer(|outer| outer.with_given_partitions(values.into_components()))
    }

    /// Give the bind that the declaration takes from the caller.
    ///
    /// A bind ties one ciphertext to one value. A ciphertext that is
    /// copied to the place of another value does not decrypt there.
    ///
    /// # The unique ID of a record
    ///
    /// ```
    /// use stack_encrypt::context::{given, UniqueId};
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::{segment, Error, StackCipher};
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
    /// let email = ciphertext()
    ///     .path(segment!("users"))
    ///     .path(segment!("email"))
    ///     .bind(given::<UniqueId<u128>>());
    ///
    /// // The email of the record 7.
    /// let encrypted = email
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_bind(UniqueId(7))
    ///     .await?;
    ///
    /// // It does not decrypt as the email of the record 8.
    /// let moved: Result<String, _> = email
    ///     .decrypt(encrypted, &cipher)
    ///     .with_bind(UniqueId(8))
    ///     .await;
    /// assert!(matches!(moved, Err(Error::Aead)));
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # A partition and a bind
    ///
    /// The two calls can be in either order. Here the context is
    /// `((users, (tenant_id, 42)), (unique_id, 7))`:
    ///
    /// ```
    /// use stack_encrypt::context::{given, TenantId, UniqueId};
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::{segment, StackCipher};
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
    ///
    /// let encrypted = ciphertext()
    ///     .path(segment!("users"))
    ///     .partition(given::<TenantId<u64>>())
    ///     .bind(given::<UniqueId<u128>>())
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_bind(UniqueId(7))
    ///     .with_partition(TenantId(42))
    ///     .await?;
    /// # let _ = encrypted;
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// The compiler refuses the same calls as for
    /// [`with_partition`](Self::with_partition). One is a value that does
    /// not match the declaration. The other is a value for a declaration
    /// with no given bind.
    pub fn with_bind<V>(self, values: V) -> EncryptCall<'a, D, K, P, ()>
    where
        V: GivenValues<B>,
    {
        self.with_outer(|outer| outer.with_given_binds(values.into_components()))
    }

    /// This call with the values from the caller changed by `change`, and
    /// with the lists `P2` and `B2` of what it still needs.
    pub(crate) fn with_outer<P2, B2>(
        self,
        change: impl FnOnce(OuterContext) -> OuterContext,
    ) -> EncryptCall<'a, D, K, P2, B2> {
        EncryptCall {
            declaration: self.declaration,
            staged: self.staged,
            cipher: self.cipher,
            outer: change(self.outer),
            needs: PhantomData,
        }
    }
}

impl<'a, D, K> EncryptCall<'a, D, K, (), ()>
where
    D: EncryptFold,
    K: 'static,
{
    /// This call as a [`Pending`], to merge with other calls.
    ///
    /// The call has every value that it needs, so the declaration is
    /// folded now: each [`ciphertext()`](crate::encrypt::ciphertext) in it
    /// makes its key request. Nothing is sent until the `Pending` is
    /// awaited.
    ///
    /// Two calls that are merged make one key request:
    ///
    /// ```
    /// use stack_encrypt::context::{given, TenantId};
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::{segment, StackCipher};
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
    /// let email = ciphertext()
    ///     .path(segment!("users"))
    ///     .partition(given::<TenantId<u64>>());
    ///
    /// let ada = email
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(TenantId(1))
    ///     .pending();
    /// let grace = email
    ///     .encrypt("grace@example.com", &keyset)
    ///     .with_partition(TenantId(2))
    ///     .pending();
    ///
    /// // One key request for the two values.
    /// let (ada, grace) = ada.zip(grace).await?;
    /// # let _ = (ada, grace);
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    pub fn pending(self) -> Pending<'a, StackCipherText, K> {
        match self.staged {
            Ok(staged) => self
                .declaration
                .fold_encrypt(staged, self.cipher, self.outer),
            Err(error) => Pending::failed(self.cipher, error),
        }
    }
}

/// A call that has every value can be awaited.
impl<'a, D, K> IntoFuture for EncryptCall<'a, D, K, (), ()>
where
    D: EncryptFold,
    K: 'static,
    Pending<'a, StackCipherText, K>: IntoFuture,
{
    type Output = <Pending<'a, StackCipherText, K> as IntoFuture>::Output;
    type IntoFuture = <Pending<'a, StackCipherText, K> as IntoFuture>::IntoFuture;

    fn into_future(self) -> Self::IntoFuture {
        self.pending().into_future()
    }
}

#[cfg(test)]
mod tests {
    use crate::context::{given, TenantId, UniqueId};
    use crate::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    use crate::tests::{cipher, sealed_node};
    use crate::{segment, Error};

    mod given_a_partition_from_the_caller {
        use super::*;

        #[tokio::test]
        async fn seals_under_the_named_value_that_the_caller_gives() {
            let cipher = cipher().await;

            let encrypted = ciphertext()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .encrypt(7u64, &cipher.default_keyset())
                .with_partition(TenantId(42))
                .await
                .expect("the call should run");

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", ("tenant_id", 42u64)))
                .await;
            assert_eq!(
                opened.expect("`(users, (tenant_id, 42))` should open the ciphertext"),
                7,
                "the value should be sealed under `(users, (tenant_id, 42))`"
            );
        }

        #[tokio::test]
        async fn gives_the_ciphertext_of_a_partition_in_the_declaration() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();

            let from_the_caller = ciphertext()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .encrypt(7u64, &keyset)
                .with_partition(TenantId(42))
                .await
                .expect("the call should run");

            let opened: Result<u64, _> = crate::decrypt::DecryptionDeclaration::decrypt(
                ciphertext()
                    .path(segment!("users"))
                    .partition(TenantId(42u64)),
                from_the_caller,
                &cipher,
            )
            .await;
            assert_eq!(
                opened.expect("`.partition(TenantId(42u64))` should open it"),
                7,
                "a given value and a value in the declaration should give one context"
            );
        }
    }

    mod given_a_partition_and_a_bind_from_the_caller {
        use super::*;

        #[tokio::test]
        async fn seals_under_the_partition_then_the_bind() {
            let cipher = cipher().await;

            let encrypted = ciphertext()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u64>>())
                .encrypt(7u64, &cipher.default_keyset())
                .with_partition(TenantId(42))
                .with_bind(UniqueId(9))
                .await
                .expect("the call should run");

            let opened: Result<u64, _> = cipher
                .decrypt(
                    sealed_node(encrypted),
                    (("users", ("tenant_id", 42u64)), ("unique_id", 9u64)),
                )
                .await;
            assert_eq!(
                opened.expect("the three components in order should open the ciphertext"),
                7,
                "the context should be `((users, (tenant_id, 42)), (unique_id, 9))`"
            );
        }

        #[tokio::test]
        async fn takes_the_bind_before_the_partition() {
            let cipher = cipher().await;

            let encrypted = ciphertext()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u64>>())
                .encrypt(7u64, &cipher.default_keyset())
                .with_bind(UniqueId(9))
                .with_partition(TenantId(42))
                .await
                .expect("the call should run");

            let opened: Result<u64, _> = cipher
                .decrypt(
                    sealed_node(encrypted),
                    (("users", ("tenant_id", 42u64)), ("unique_id", 9u64)),
                )
                .await;
            assert_eq!(
                opened.expect("the three components in order should open the ciphertext"),
                7,
                "the order of the two calls should not change the context"
            );
        }

        #[tokio::test]
        async fn keeps_the_partition_and_the_bind_apart_when_their_values_are_equal() {
            let cipher = cipher().await;

            let encrypted = ciphertext()
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u64>>())
                .encrypt(7u64, &cipher.default_keyset())
                .with_partition(TenantId(1))
                .with_bind(UniqueId(2))
                .await
                .expect("the call should run");

            let swapped: Result<u64, _> = cipher
                .decrypt(
                    sealed_node(encrypted),
                    (("users", ("tenant_id", 2u64)), ("unique_id", 1u64)),
                )
                .await;
            assert!(
                matches!(swapped, Err(Error::Aead)),
                "the two values should not change places, got: {swapped:?}"
            );
        }
    }

    mod given_a_call_with_every_value {
        use super::*;

        #[tokio::test]
        async fn is_a_pending_that_merges_with_another() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let tenant = |tenant: u64| {
                ciphertext()
                    .path(segment!("users"))
                    .partition(given::<TenantId<u64>>())
                    .encrypt(7u64, &keyset)
                    .with_partition(TenantId(tenant))
                    .pending()
            };

            let (first, second) = tenant(1)
                .zip(tenant(2))
                .await
                .expect("the two calls should run as one");

            let first: Result<u64, _> = cipher
                .decrypt(sealed_node(first), ("users", ("tenant_id", 1u64)))
                .await;
            let second: Result<u64, _> = cipher
                .decrypt(sealed_node(second), ("users", ("tenant_id", 2u64)))
                .await;
            assert_eq!(
                (first.ok(), second.ok()),
                (Some(7), Some(7)),
                "each call should keep its own value from the caller"
            );
        }
    }
}
