//! The [`EncryptCall`]: one call of `encrypt`, before it is awaited.

use std::future::IntoFuture;
use std::marker::PhantomData;

use crate::context::{GivenValues, OuterContext};
use crate::encrypt::EncryptFold;
use crate::{Error, KeysetCipher, Pending, StackCipherText};

/// One call of
/// [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt), before it
/// is awaited.
///
/// The value has been walked. Nothing is sent. The call waits for the
/// values of the [`given`](crate::context::given()) parts of the
/// declaration:
///
/// | The declaration has | The call needs |
/// |---|---|
/// | A given partition | [`with_partition`](Self::with_partition) |
/// | A given bind | [`with_bind`](Self::with_bind) |
/// | No given part | Nothing |
///
/// A call that has every value can be awaited:
///
/// ```
/// use stack_encrypt::context::given;
/// use stack_encrypt::encrypt::{
///     ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _, PathDeclaration as _,
/// };
/// use stack_encrypt::kms::FakeDataKeySource;
/// use stack_encrypt::{segment, StackCipher};
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// let cipher = StackCipher::builder()
///     .kms(FakeDataKeySource::new())
///     .init()
///     .await?;
/// let keyset = cipher.default_keyset();
///
/// // The value is walked. Nothing is sent.
/// let call = ciphertext()
///     .path(segment!("users"))
///     .partition(given::<u64>())
///     .encrypt("ada@example.com", &keyset);
///
/// // The call has the tenant now, so it can be awaited. The key is
/// // requested, and the value is sealed.
/// let encrypted = call.with_partition(42u64).await?;
/// # let _ = encrypted;
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// A call that lacks a value cannot be awaited, and the compiler says so:
///
/// ```compile_fail
/// use stack_encrypt::context::given;
/// use stack_encrypt::encrypt::{ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _};
/// use stack_encrypt::kms::FakeDataKeySource;
/// use stack_encrypt::StackCipher;
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// let cipher = StackCipher::builder()
///     .kms(FakeDataKeySource::new())
///     .init()
///     .await?;
/// let keyset = cipher.default_keyset();
/// let encrypted = ciphertext()
///     .partition(given::<u64>())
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
    staged: Result<D::StagedPlaintext, Error>,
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
}

impl<'a, D, K, P, B> EncryptCall<'a, D, K, P, B>
where
    D: EncryptFold,
{
    /// Give the partitions that the declaration takes from the caller.
    ///
    /// A partition splits data into groups. A value that is encrypted for
    /// one group does not decrypt for another.
    ///
    /// # One partition: the tenant of a request
    ///
    /// The declaration says the type, and each request gives its tenant.
    /// `TenantId` is a type of the application:
    ///
    /// ```
    /// use stack_encrypt::context::given;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _, PathDeclaration as _,
    /// };
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::{segment, ContextPiece, IntoContext, MaybeEmpty, StackCipher};
    ///
    /// /// The ID of a tenant.
    /// struct TenantId(u64);
    ///
    /// impl MaybeEmpty for TenantId {
    ///     fn is_empty(&self) -> bool {
    ///         false
    ///     }
    /// }
    ///
    /// impl<'a> IntoContext<'a> for TenantId {
    ///     fn into_context(self) -> ContextPiece<'a> {
    ///         self.0.into_context()
    ///     }
    /// }
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    ///
    /// // The context is `((users, email), 42)`.
    /// let encrypted = ciphertext()
    ///     .path(segment!("users"))
    ///     .path(segment!("email"))
    ///     .partition(given::<TenantId>())
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(TenantId(42))
    ///     .await?;
    /// # let _ = encrypted;
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Several partitions: a tuple
    ///
    /// Several [`given`](crate::context::given()) partitions take a tuple,
    /// in the order of the declaration. Here the context is
    /// `((users, eu), 42)`:
    ///
    /// ```
    /// use stack_encrypt::context::given;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _, PathDeclaration as _,
    /// };
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::{segment, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let region = String::from("eu");
    /// let tenant = 42u64;
    ///
    /// let encrypted = ciphertext()
    ///     .path(segment!("users"))
    ///     .partition(given::<String>())
    ///     .partition(given::<u64>())
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition((region, tenant))
    ///     .await?;
    /// # let _ = encrypted;
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// A partition that the declaration fixes takes no value. Only the
    /// given ones are in the tuple:
    ///
    /// ```
    /// use stack_encrypt::context::given;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _,
    /// };
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::{nonempty, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    ///
    /// // The context is `(production, 42)`.
    /// let encrypted = ciphertext()
    ///     .partition(nonempty!("production"))
    ///     .partition(given::<u64>())
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(42u64)
    ///     .await?;
    /// # let _ = encrypted;
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # What the compiler refuses
    ///
    /// The values must match the declaration in number, in type and in
    /// order. A declaration with no given partition takes none:
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _};
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::StackCipher;
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let call = ciphertext()
    ///     .partition(42u64)
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(42u64);
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// A value of another type than the declaration says:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::given;
    /// use stack_encrypt::encrypt::{ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _};
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::StackCipher;
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let call = ciphertext()
    ///     .partition(given::<u64>())
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition("tenant-a");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # An empty value
    ///
    /// A value from the caller can be empty, such as an empty `String`. The
    /// call is then refused when it runs, with
    /// [`PlanError::EmptyPart`](crate::PlanError::EmptyPart). No key is
    /// requested.
    pub fn with_partition<V>(self, values: V) -> EncryptCall<'a, D, K, (), B>
    where
        V: GivenValues<P>,
    {
        self.with_outer(|outer| outer.with_given_partitions(values.into_parts()))
    }

    /// Give the binds that the declaration takes from the caller.
    ///
    /// A bind ties one ciphertext to one record. A ciphertext that is
    /// copied to another record does not decrypt there.
    ///
    /// # One bind: the ID of a record
    ///
    /// ```
    /// use stack_encrypt::context::given;
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, BindDeclaration as _, EncryptionDeclaration as _, PathDeclaration as _,
    /// };
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::{segment, Error, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let email = || {
    ///     ciphertext()
    ///         .path(segment!("users"))
    ///         .path(segment!("email"))
    ///         .bind(given::<u128>())
    /// };
    ///
    /// // The email of the record 7.
    /// let encrypted = email()
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_bind(7u128)
    ///     .await?;
    ///
    /// // It does not decrypt as the email of the record 8.
    /// let moved: Result<String, _> = email()
    ///     .decrypt(encrypted, &cipher)
    ///     .with_bind(8u128)
    ///     .await;
    /// assert!(matches!(moved, Err(Error::Aead)));
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # A partition and a bind
    ///
    /// The two calls can be in either order. Here the context is
    /// `((users, 42), 7)`:
    ///
    /// ```
    /// use stack_encrypt::context::given;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, BindDeclaration as _, EncryptionDeclaration as _, PartitionDeclaration as _,
    ///     PathDeclaration as _,
    /// };
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::{segment, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let tenant = 42u64;
    /// let record = 7u128;
    ///
    /// let encrypted = ciphertext()
    ///     .path(segment!("users"))
    ///     .partition(given::<u64>())
    ///     .bind(given::<u128>())
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(tenant)
    ///     .with_bind(record)
    ///     .await?;
    /// # let _ = encrypted;
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Several binds: a tuple
    ///
    /// Several given binds take a tuple, in the order of the declaration,
    /// as [`with_partition`](Self::with_partition) does. Here a value is
    /// tied to a record and to one version of it:
    ///
    /// ```
    /// use stack_encrypt::context::given;
    /// use stack_encrypt::encrypt::{ciphertext, BindDeclaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::StackCipher;
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let record = 7u128;
    /// let version = 3u32;
    ///
    /// let encrypted = ciphertext()
    ///     .bind(given::<u128>())
    ///     .bind(given::<u32>())
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_bind((record, version))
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
        self.with_outer(|outer| outer.with_given_binds(values.into_parts()))
    }

    /// This call with the values from the caller changed by `change`, and
    /// with the lists `P2` and `B2` of what it still needs.
    fn with_outer<P2, B2>(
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
    /// folded now: each operation makes its key requests. Nothing is sent
    /// until the `Pending` is awaited.
    ///
    /// Two calls that are merged make one key request:
    ///
    /// ```
    /// use stack_encrypt::context::given;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _, PathDeclaration as _,
    /// };
    /// use stack_encrypt::kms::FakeDataKeySource;
    /// use stack_encrypt::{segment, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// let cipher = StackCipher::builder()
    ///     .kms(FakeDataKeySource::new())
    ///     .init()
    ///     .await?;
    /// let keyset = cipher.default_keyset();
    /// let email = || {
    ///     ciphertext()
    ///         .path(segment!("users"))
    ///         .partition(given::<u64>())
    /// };
    ///
    /// let ada = email()
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(1u64)
    ///     .pending();
    /// let grace = email()
    ///     .encrypt("grace@example.com", &keyset)
    ///     .with_partition(2u64)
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
    use crate::context::given;
    use crate::encrypt::{
        ciphertext, BindDeclaration as _, EncryptionDeclaration as _, PartitionDeclaration as _,
        PathDeclaration as _,
    };
    use crate::plan::PlanError;
    use crate::tests::{cipher, sealed_node};
    use crate::{segment, Error};

    mod given_one_partition_from_the_caller {
        use super::*;

        #[tokio::test]
        async fn seals_under_the_value_that_the_caller_gives() {
            let cipher = cipher().await;

            let encrypted = ciphertext()
                .path(segment!("users"))
                .partition(given::<u64>())
                .encrypt(7u64, &cipher.default_keyset())
                .with_partition(42u64)
                .await
                .expect("the call should run");

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), ("users", 42u64))
                .await;
            assert_eq!(
                opened.expect("`(users, 42)` should open the ciphertext"),
                7,
                "the value should be sealed under `(users, 42)`"
            );
        }

        #[tokio::test]
        async fn gives_the_ciphertext_of_a_partition_in_the_declaration() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();

            let from_the_caller = ciphertext()
                .partition(given::<u64>())
                .encrypt(7u64, &keyset)
                .with_partition(42u64)
                .await
                .expect("the call should run");

            let opened: Result<u64, _> = cipher.decrypt(sealed_node(from_the_caller), 42u64).await;
            assert_eq!(
                opened.expect("the context of `.partition(42u64)` should open it"),
                7,
                "a given value and a value in the declaration should give one context"
            );
        }
    }

    mod given_two_partitions_from_the_caller {
        use super::*;

        #[tokio::test]
        async fn takes_a_tuple_in_the_order_of_the_declaration() {
            let cipher = cipher().await;

            let encrypted = ciphertext()
                .partition(given::<&str>())
                .partition(given::<u64>())
                .encrypt(7u64, &cipher.default_keyset())
                .with_partition(("eu", 42u64))
                .await
                .expect("the call should run");

            let opened: Result<u64, _> =
                cipher.decrypt(sealed_node(encrypted), ("eu", 42u64)).await;
            assert_eq!(
                opened.expect("`(eu, 42)` should open the ciphertext"),
                7,
                "the value should be sealed under `(eu, 42)`"
            );
        }

        #[tokio::test]
        async fn keeps_a_partition_of_the_declaration_in_its_place() {
            let cipher = cipher().await;

            let encrypted = ciphertext()
                .partition(given::<&str>())
                .partition(1u8)
                .partition(given::<u64>())
                .encrypt(7u64, &cipher.default_keyset())
                .with_partition(("eu", 42u64))
                .await
                .expect("the call should run");

            let opened: Result<u64, _> = cipher
                .decrypt(sealed_node(encrypted), (("eu", 1u8), 42u64))
                .await;
            assert_eq!(
                opened.expect("`((eu, 1), 42)` should open the ciphertext"),
                7,
                "the value should be sealed under `((eu, 1), 42)`"
            );
        }
    }

    mod given_a_partition_and_a_bind_from_the_caller {
        use super::*;

        #[tokio::test]
        async fn seals_under_the_partition_then_the_bind() {
            let cipher = cipher().await;

            let encrypted = ciphertext()
                .partition(given::<u64>())
                .bind(given::<u64>())
                .encrypt(7u64, &cipher.default_keyset())
                .with_partition(42u64)
                .with_bind(9u64)
                .await
                .expect("the call should run");

            let opened: Result<u64, _> =
                cipher.decrypt(sealed_node(encrypted), (42u64, 9u64)).await;
            assert_eq!(
                opened.expect("`(42, 9)` should open the ciphertext"),
                7,
                "the value should be sealed under `(42, 9)`"
            );
        }

        #[tokio::test]
        async fn takes_the_bind_before_the_partition() {
            let cipher = cipher().await;

            let encrypted = ciphertext()
                .partition(given::<u64>())
                .bind(given::<u64>())
                .encrypt(7u64, &cipher.default_keyset())
                .with_bind(9u64)
                .with_partition(42u64)
                .await
                .expect("the call should run");

            let opened: Result<u64, _> =
                cipher.decrypt(sealed_node(encrypted), (42u64, 9u64)).await;
            assert_eq!(
                opened.expect("`(42, 9)` should open the ciphertext"),
                7,
                "the order of the two calls should not change the context"
            );
        }
    }

    mod given_an_empty_value_from_the_caller {
        use super::*;

        #[tokio::test]
        async fn refuses_the_call() {
            let cipher = cipher().await;

            let refused = ciphertext()
                .partition(given::<String>())
                .encrypt(7u64, &cipher.default_keyset())
                .with_partition(String::new())
                .await
                .err();

            assert!(
                matches!(refused, Some(Error::Plan(PlanError::EmptyPart))),
                "expected `PlanError::EmptyPart`, got: {refused:?}"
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
                    .partition(given::<u64>())
                    .encrypt(7u64, &keyset)
                    .with_partition(tenant)
                    .pending()
            };

            let (first, second) = tenant(1)
                .zip(tenant(2))
                .await
                .expect("the two calls should run as one");

            let first: Result<u64, _> = cipher.decrypt(sealed_node(first), 1u64).await;
            let second: Result<u64, _> = cipher.decrypt(sealed_node(second), 2u64).await;
            assert_eq!(
                (first.ok(), second.ok()),
                (Some(7), Some(7)),
                "each call should keep its own value from the caller"
            );
        }
    }
}
