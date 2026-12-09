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
/// A call that has every value can be awaited. [`pending`](Self::pending)
/// gives it as a [`Pending`], to merge with other calls into one key
/// request.
///
/// A call that lacks a value cannot be awaited, and the compiler says so:
///
/// ```compile_fail
/// use stack_encrypt::context::given;
/// use stack_encrypt::encrypt::{ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _};
/// use stack_encrypt::{Error, KeysetCipher, StackCipherText};
///
/// async fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>) -> Result<StackCipherText, Error> {
///     ciphertext()
///         .partition(given::<u64>())
///         .encrypt("ada@example.com", keyset)
///         .await
/// }
/// ```
///
/// `P` and `B` are the lists of the partitions and the binds that the call
/// still needs. Each is `()` when the call needs none.
#[must_use = "an `EncryptCall` does nothing until it is awaited, or until its `Pending` is"]
pub struct EncryptCall<'a, D: EncryptFold, K, P, B> {
    declaration: D,
    /// What the walk staged, or why the walk refused the value.
    staged: Result<D::StagedPlaintext, Error>,
    cipher: &'a KeysetCipher<'a, K>,
    /// The values that the caller has given so far.
    outer: OuterContext,
    needs: PhantomData<fn() -> (P, B)>,
}

impl<'a, D: EncryptFold, K> EncryptCall<'a, D, K, D::GivenPartitions, D::GivenBinds> {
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

impl<'a, D: EncryptFold, K, P, B> EncryptCall<'a, D, K, P, B> {
    /// Give the partitions that the declaration takes from the caller.
    ///
    /// One [`given`](crate::context::given()) partition takes one value.
    /// Several take a tuple, in the order of the declaration:
    ///
    /// ```
    /// use stack_encrypt::context::given;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _,
    /// };
    /// use stack_encrypt::{KeysetCipher, Pending, StackCipherText};
    ///
    /// fn seal<'a, K: 'static>(
    ///     keyset: &'a KeysetCipher<'_, K>,
    /// ) -> Pending<'a, StackCipherText, K> {
    ///     ciphertext()
    ///         .partition(given::<&str>())
    ///         .partition(given::<u64>())
    ///         .encrypt("ada@example.com", keyset)
    ///         .with_partition(("eu", 42u64))
    ///         .pending()
    /// }
    /// ```
    ///
    /// The values must match the declaration in number, in type and in
    /// order. A declaration with no given partition takes none, so this
    /// call does not compile:
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _};
    /// use stack_encrypt::KeysetCipher;
    ///
    /// fn seal<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    ///     let call = ciphertext()
    ///         .partition(42u64)
    ///         .encrypt("ada@example.com", keyset)
    ///         .with_partition(42u64);
    /// }
    /// ```
    pub fn with_partition<V: GivenValues<P>>(self, values: V) -> EncryptCall<'a, D, K, (), B> {
        EncryptCall {
            declaration: self.declaration,
            staged: self.staged,
            cipher: self.cipher,
            outer: self.outer.with_given_partitions(values.into_parts()),
            needs: PhantomData,
        }
    }

    /// Give the binds that the declaration takes from the caller, as
    /// [`with_partition`](Self::with_partition) gives the partitions.
    pub fn with_bind<V: GivenValues<B>>(self, values: V) -> EncryptCall<'a, D, K, P, ()> {
        EncryptCall {
            declaration: self.declaration,
            staged: self.staged,
            cipher: self.cipher,
            outer: self.outer.with_given_binds(values.into_parts()),
            needs: PhantomData,
        }
    }
}

impl<'a, D: EncryptFold, K: 'static> EncryptCall<'a, D, K, (), ()> {
    /// This call as a [`Pending`]. The call has every value that it needs,
    /// so the declaration is folded now: each operation makes its key
    /// requests. Nothing is sent until the `Pending` is awaited.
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
impl<'a, D: EncryptFold, K: 'static> IntoFuture for EncryptCall<'a, D, K, (), ()>
where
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
