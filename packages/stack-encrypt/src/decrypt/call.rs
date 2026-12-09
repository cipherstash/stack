//! The [`DecryptCall`]: one call of `decrypt`, before it is awaited.

use std::future::IntoFuture;
use std::marker::PhantomData;

use crate::cipher::{walk_opened, CipherRef};
use crate::context::{GivenValues, OuterContext};
use crate::decrypt::DecryptFold;
use crate::{Decrypt, Pending, StackCipherText};

/// One call of
/// [`decrypt`](crate::decrypt::DecryptionDeclaration::decrypt), before it
/// is awaited.
///
/// Nothing is sent. The call waits for the values of the
/// [`given`](crate::context::given()) parts of the declaration, as an
/// [`EncryptCall`](crate::encrypt::EncryptCall) does. The caller gives the
/// values that it gave to encrypt:
///
/// ```
/// use stack_encrypt::context::given;
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::encrypt::{ciphertext, BindDeclaration as _, PartitionDeclaration as _};
/// use stack_encrypt::{Pending, StackCipher, StackCipherText};
///
/// fn open<K>(
///     encrypted: StackCipherText,
///     tenant: u64,
///     record: u128,
///     cipher: &StackCipher<K>,
/// ) -> Pending<'_, String, K> {
///     ciphertext()
///         .partition(given::<u64>())
///         .bind(given::<u128>())
///         .decrypt(encrypted, cipher)
///         .with_partition(tenant)
///         .with_bind(record)
///         .pending()
/// }
/// ```
///
/// `P` and `B` are the lists of the partitions and the binds that the call
/// still needs. Each is `()` when the call needs none.
#[must_use = "a `DecryptCall` does nothing until it is awaited, or until its `Pending` is"]
pub struct DecryptCall<'a, D, T, K, P, B> {
    declaration: D,
    encrypted: StackCipherText,
    cipher: CipherRef<'a, K>,
    /// The values that the caller has given so far.
    outer: OuterContext,
    /// The type that the call decrypts into.
    into: PhantomData<fn() -> T>,
    needs: PhantomData<fn() -> (P, B)>,
}

impl<'a, D: DecryptFold, T, K> DecryptCall<'a, D, T, K, D::GivenPartitions, D::GivenBinds> {
    /// A call that has no value from the caller yet.
    pub(crate) fn new(
        declaration: D,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
    ) -> Self {
        Self {
            declaration,
            encrypted,
            cipher,
            outer: OuterContext::empty(),
            into: PhantomData,
            needs: PhantomData,
        }
    }
}

impl<'a, D, T, K, P, B> DecryptCall<'a, D, T, K, P, B> {
    /// Give the partitions that the declaration takes from the caller.
    ///
    /// One [`given`](crate::context::given()) partition takes one value.
    /// Several take a tuple, in the order of the declaration. A
    /// declaration with no given partition takes none, so the call does
    /// not compile.
    pub fn with_partition<V: GivenValues<P>>(self, values: V) -> DecryptCall<'a, D, T, K, (), B> {
        DecryptCall {
            declaration: self.declaration,
            encrypted: self.encrypted,
            cipher: self.cipher,
            outer: self.outer.with_given_partitions(values.into_parts()),
            into: PhantomData,
            needs: PhantomData,
        }
    }

    /// Give the binds that the declaration takes from the caller, as
    /// [`with_partition`](Self::with_partition) gives the partitions.
    pub fn with_bind<V: GivenValues<B>>(self, values: V) -> DecryptCall<'a, D, T, K, P, ()> {
        DecryptCall {
            declaration: self.declaration,
            encrypted: self.encrypted,
            cipher: self.cipher,
            outer: self.outer.with_given_binds(values.into_parts()),
            into: PhantomData,
            needs: PhantomData,
        }
    }
}

impl<'a, D: DecryptFold, T: Decrypt + 'a, K: 'a> DecryptCall<'a, D, T, K, (), ()> {
    /// This call as a [`Pending`]. The call has every value that it needs,
    /// so the declaration is folded now: each operation takes its output
    /// and makes its key requests. Nothing is sent until the `Pending` is
    /// awaited.
    pub fn pending(mut self) -> Pending<'a, T, K> {
        self.declaration
            .fold_decrypt(&mut self.encrypted, self.cipher, self.outer)
            .try_map(walk_opened)
    }
}

/// A call that has every value can be awaited.
impl<'a, D: DecryptFold, T: Decrypt + 'a, K: 'a> IntoFuture for DecryptCall<'a, D, T, K, (), ()>
where
    Pending<'a, T, K>: IntoFuture,
{
    type Output = <Pending<'a, T, K> as IntoFuture>::Output;
    type IntoFuture = <Pending<'a, T, K> as IntoFuture>::IntoFuture;

    fn into_future(self) -> Self::IntoFuture {
        self.pending().into_future()
    }
}

#[cfg(test)]
mod tests {
    use crate::context::given;
    use crate::decrypt::DecryptionDeclaration as _;
    use crate::encrypt::{
        ciphertext, BindDeclaration as _, EncryptionDeclaration as _, PartitionDeclaration as _,
    };
    use crate::kms::FakeDataKeySource;
    use crate::plan::PlanError;
    use crate::tests::cipher;
    use crate::{Error, StackCipher, StackCipherText};

    /// The value 7, encrypted for the tenant 42 and the record 9.
    async fn sealed(cipher: &StackCipher<FakeDataKeySource>) -> StackCipherText {
        ciphertext()
            .partition(given::<u64>())
            .bind(given::<u64>())
            .encrypt(7u64, &cipher.default_keyset())
            .with_partition(42u64)
            .with_bind(9u64)
            .await
            .expect("the call should run")
    }

    mod given_the_values_that_encrypted {
        use super::*;

        #[tokio::test]
        async fn decrypts_the_value() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened: Result<u64, _> = ciphertext()
                .partition(given::<u64>())
                .bind(given::<u64>())
                .decrypt(encrypted, &cipher)
                .with_partition(42u64)
                .with_bind(9u64)
                .await;

            assert_eq!(
                opened.expect("the same values should open the value"),
                7,
                "the opened value should be the sealed value"
            );
        }

        #[tokio::test]
        async fn decrypts_with_the_values_in_the_declaration() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened: Result<u64, _> = ciphertext()
                .partition(42u64)
                .bind(9u64)
                .decrypt(encrypted, &cipher)
                .await;

            assert_eq!(
                opened.expect("the same values in the declaration should open the value"),
                7,
                "a given value and a value in the declaration should give one context"
            );
        }
    }

    mod given_another_value {
        use super::*;

        #[tokio::test]
        async fn does_not_decrypt_for_another_partition() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened: Result<u64, _> = ciphertext()
                .partition(given::<u64>())
                .bind(given::<u64>())
                .decrypt(encrypted, &cipher)
                .with_partition(43u64)
                .with_bind(9u64)
                .await;

            assert!(
                matches!(opened, Err(Error::Aead)),
                "expected `Error::Aead` for another tenant, got: {opened:?}"
            );
        }

        #[tokio::test]
        async fn does_not_decrypt_for_another_bind() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened: Result<u64, _> = ciphertext()
                .partition(given::<u64>())
                .bind(given::<u64>())
                .decrypt(encrypted, &cipher)
                .with_partition(42u64)
                .with_bind(8u64)
                .await;

            assert!(
                matches!(opened, Err(Error::Aead)),
                "expected `Error::Aead` for another record, got: {opened:?}"
            );
        }
    }

    mod given_an_empty_value_from_the_caller {
        use super::*;

        #[tokio::test]
        async fn refuses_the_call() {
            let cipher = cipher().await;
            let encrypted = sealed(&cipher).await;

            let opened: Result<u64, _> = ciphertext()
                .partition(given::<String>())
                .bind(given::<u64>())
                .decrypt(encrypted, &cipher)
                .with_partition(String::new())
                .with_bind(9u64)
                .await;

            assert!(
                matches!(opened, Err(Error::Plan(PlanError::EmptyPart))),
                "expected `PlanError::EmptyPart`, got: {opened:?}"
            );
        }
    }
}
