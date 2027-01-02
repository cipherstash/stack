//! The [`DecryptCall`]: one call of `decrypt`, before it is awaited.

use std::future::IntoFuture;
use std::marker::PhantomData;

use crate::cipher::CipherRef;
use crate::context::{GivenValues, OuterContext};
use crate::decrypt::{DecryptFold, Decrypts, Expectation, OpenedInto};
use crate::{Pending, StackCipherText};

/// One call of
/// [`decrypt`](crate::decrypt::DecryptionDeclaration::decrypt), before it
/// is awaited.
///
/// Nothing is sent. The call waits for the values of the
/// [`given`](crate::context::given()) components of the declaration, as an
/// [`EncryptCall`](crate::encrypt::EncryptCall) does. The caller gives the
/// values that it gave to encrypt, but not the value of a
/// [label](crate::context::label()): the encrypted value has that one.
/// [`expect`](Self::expect) says what a label must be. A call that has every value can be
/// awaited:
///
/// ```
/// use stack_encrypt::context::{given, TenantId, UniqueId};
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
/// let email = || {
///     ciphertext()
///         .path(segment!("users"))
///         .partition(given::<TenantId<u64>>())
///         .bind(given::<UniqueId<u128>>())
/// };
/// let encrypted = email()
///     .encrypt("ada@example.com", &keyset)
///     .with_partition(TenantId(42))
///     .with_bind(UniqueId(7))
///     .await?;
///
/// // Nothing is sent.
/// let call = email().decrypt::<String, _>(encrypted, &cipher);
///
/// // The call has both values now, so it can be awaited. The key is
/// // requested, and the ciphertext is opened.
/// let opened = call.with_partition(TenantId(42)).with_bind(UniqueId(7)).await?;
/// assert_eq!(opened, "ada@example.com");
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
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

impl<'a, D, T, K> DecryptCall<'a, D, T, K, D::DecryptPartitions, D::DecryptBinds>
where
    D: DecryptFold,
{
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
            outer: OuterContext::empty().at_decryption(),
            into: PhantomData,
            needs: PhantomData,
        }
    }
}

impl<'a, D, T, K, P, B> DecryptCall<'a, D, T, K, P, B> {
    /// Give the partition that the declaration takes from the caller.
    ///
    /// The value is the one that the caller gave to encrypt: a
    /// [`TenantId`](crate::context::TenantId) for a
    /// [`given`](crate::context::given()) partition.
    ///
    /// # The tenant of a request
    ///
    /// A value decrypts for the tenant that it was encrypted for, and for
    /// no other:
    ///
    /// ```
    /// use stack_encrypt::context::{given, TenantId, UniqueId};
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
    /// let email = || {
    ///     ciphertext()
    ///         .path(segment!("users"))
    ///         .partition(given::<TenantId<u64>>())
    ///         .bind(given::<UniqueId<u128>>())
    /// };
    /// let encrypted = email()
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(TenantId(42))
    ///     .with_bind(UniqueId(7))
    ///     .await?;
    ///
    /// // A request of the tenant 43 does not decrypt the value.
    /// let other: Result<String, _> = email()
    ///     .decrypt(encrypted, &cipher)
    ///     .with_partition(TenantId(43))
    ///     .with_bind(UniqueId(7))
    ///     .await;
    /// assert!(matches!(other, Err(Error::Aead)));
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # What the compiler refuses
    ///
    /// The value must match the declaration in type, as for
    /// [`EncryptCall::with_partition`](crate::encrypt::EncryptCall::with_partition).
    /// A declaration with no given partition takes none:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::{segment, StackCipher, StackCipherText};
    ///
    /// fn open<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) {
    ///     let call = ciphertext()
    ///         .path(segment!("users"))
    ///         .partition(TenantId(42u64))
    ///         .decrypt::<String, _>(encrypted, cipher)
    ///         .with_partition(TenantId(42));
    /// }
    /// ```
    pub fn with_partition<V>(self, values: V) -> DecryptCall<'a, D, T, K, (), B>
    where
        V: GivenValues<P>,
    {
        self.with_outer(|outer| outer.with_given_partitions(values.into_components()))
    }

    /// Give the bind that the declaration takes from the caller.
    ///
    /// The value is the one that the caller gave to encrypt: a
    /// [`UniqueId`](crate::context::UniqueId) for a given bind.
    ///
    /// # The unique ID of a record
    ///
    /// A value decrypts for the unique ID that it was encrypted for:
    ///
    /// ```
    /// use stack_encrypt::context::{given, TenantId, UniqueId};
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
    /// let email = || {
    ///     ciphertext()
    ///         .path(segment!("users"))
    ///         .partition(given::<TenantId<u64>>())
    ///         .bind(given::<UniqueId<u128>>())
    /// };
    /// let encrypted = email()
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_partition(TenantId(42))
    ///     .with_bind(UniqueId(7))
    ///     .await?;
    ///
    /// let opened: String = email()
    ///     .decrypt(encrypted, &cipher)
    ///     .with_partition(TenantId(42))
    ///     .with_bind(UniqueId(7))
    ///     .await?;
    /// assert_eq!(opened, "ada@example.com");
    /// # let _: Option<Error> = None;
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    pub fn with_bind<V>(self, values: V) -> DecryptCall<'a, D, T, K, P, ()>
    where
        V: GivenValues<B>,
    {
        self.with_outer(|outer| outer.with_given_binds(values.into_components()))
    }

    /// Say what a label of the encrypted value must be.
    ///
    /// At decryption, the value of a [label](crate::context::label()) comes
    /// from the encrypted value. Nothing authenticates a label before
    /// the ciphertext opens under it. So an encrypted value that was
    /// moved to the place of another one still decrypts, as the value
    /// that it was.
    ///
    /// `expect` is the check for that. The label is compared with
    /// `expected` before any key is requested, and a label that differs
    /// is refused:
    ///
    /// ```
    /// use stack_encrypt::context::{given, label, UniqueId};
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
    ///     .bind(label(given::<UniqueId<u128>>()));
    ///
    /// // Encryption: the caller gives the unique ID. It is written as a
    /// // label too.
    /// let encrypted = email
    ///     .encrypt("ada@example.com", &keyset)
    ///     .with_bind(UniqueId(9))
    ///     .await?;
    ///
    /// // Decryption: the label gives the unique ID. The caller says the
    /// // ID of the record that it reads.
    /// let moved = email
    ///     .decrypt::<String, _>(encrypted, &cipher)
    ///     .expect(UniqueId(8))
    ///     .await;
    ///
    /// assert!(matches!(moved, Err(Error::ContextMismatch { .. })));
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// A call takes one value, a tuple of two, or one value in each of
    /// two calls of `expect`.
    ///
    /// For a label, `expect` is optional. A call with no expectation
    /// decrypts under the labels that the encrypted value has. A record
    /// with a partition read from a field needs `expect` with the tenant.
    /// Without it, the call is refused with
    /// [`Error::ContextMismatch`](crate::Error::ContextMismatch), before
    /// any key is requested. See
    /// [`from_field`](crate::context::from_field()).
    ///
    /// For such a record, a program that may read the values of every tenant
    /// can accept any tenant, with [`any`](crate::decrypt::any()). That
    /// turns off this check. Read its docs before you use it.
    ///
    /// # A record
    ///
    /// A labelled partition or bind of a record is a label of every field.
    /// Each ciphertext field stores a copy of it. A record compares the
    /// copies with no `expect`, before any key is requested. A field moved
    /// from a record of another tenant is refused if the record has another
    /// copy. That copy is in another field, or in another element of a
    /// sequence field.
    ///
    /// A stored record with one ciphertext element has only one copy. Such
    /// a record has one ciphertext field, and that field is a single value
    /// or a sequence with one element. The copies of a whole record of
    /// another tenant agree with each other. So for a `given` label, only
    /// `expect` refuses a field moved into a record with one ciphertext
    /// element, or a whole record of another tenant:
    ///
    /// ```
    /// use stack_encrypt::context::{given, label, TenantId};
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, record, Declaration as _, EncryptionDeclaration as _,
    ///     RecordDeclaration as _,
    /// };
    /// use stack_encrypt::{segment, Decrypt, Encrypt, Error, StackCipher};
    /// use zeroize::Zeroize;
    ///
    /// #[derive(Encrypt, Decrypt, Zeroize)]
    /// struct User {
    ///     email: String,
    ///     name: String,
    /// }
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // `with_detected_credentials` reads the credentials from the environment,
    /// // or from the profile that `npx stash auth login` writes.
    /// # #[cfg(feature = "http")]
    /// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
    /// let cipher = StackCipher::with_detected_credentials().await?;
    /// # drop(cipher); Ok(()) }
    /// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
    /// let users = || {
    ///     record()
    ///         .path(segment!("users"))
    ///         .partition(label(given::<TenantId<u64>>()))
    ///         .field("email", ciphertext().path(segment!("email")))
    ///         .field("name", ciphertext().path(segment!("name")))
    /// };
    ///
    /// // A record of the tenant 7.
    /// let bob = User {
    ///     email: "bob@example.com".into(),
    ///     name: "Bob".into(),
    /// };
    /// let of_tenant_7 = users()
    ///     .encrypt(bob, &cipher.default_keyset())
    ///     .with_partition(TenantId(7))
    ///     .await?;
    ///
    /// // The caller reads the records of the tenant 42.
    /// let refused = users()
    ///     .decrypt::<User, _>(of_tenant_7, &cipher)
    ///     .expect(TenantId(42u64))
    ///     .await;
    ///
    /// assert!(
    ///     matches!(refused, Err(Error::ContextMismatch { .. })),
    ///     "the record of tenant 7 should be refused when the caller expects tenant 42"
    /// );
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    pub fn expect<E>(self, expected: E) -> Self
    where
        E: Expectation<D>,
    {
        self.with_outer(|outer| expected.expected_in(outer))
    }

    /// This call with the values from the caller changed by `change`, and
    /// with the lists `P2` and `B2` of what it still needs.
    pub(crate) fn with_outer<P2, B2>(
        self,
        change: impl FnOnce(OuterContext) -> OuterContext,
    ) -> DecryptCall<'a, D, T, K, P2, B2> {
        DecryptCall {
            declaration: self.declaration,
            encrypted: self.encrypted,
            cipher: self.cipher,
            outer: change(self.outer),
            into: PhantomData,
            needs: PhantomData,
        }
    }
}

impl<'a, D, T, K> DecryptCall<'a, D, T, K, (), ()>
where
    D: Decrypts<T>,
    T: 'a,
    K: 'a,
{
    /// This call as a [`Pending`], to merge with other calls.
    ///
    /// The call has every value that it needs, so the declaration is
    /// folded now. Each [`ciphertext()`](crate::encrypt::ciphertext) in it
    /// that the encrypted value has takes its output and makes its key
    /// request. A record opens only the fields that the stored record has.
    /// So a record of the fields `email` and `phone`, stored with no
    /// `phone`, requests a key for `email` alone.
    /// Nothing is sent until the `Pending` is awaited.
    ///
    /// The `Pending` is marked as plaintext. When it is merged with other
    /// calls and a later one fails, the value that this call decrypted is
    /// wiped before the error is returned.
    pub fn pending(self) -> Pending<'a, T, K> {
        self.declaration
            .fold_decrypt(self.encrypted, self.cipher, self.outer)
            .try_map(<D::Opened as OpenedInto<T>>::read)
            .wiping_with(<D::Opened as OpenedInto<T>>::wipe)
    }
}

/// A call that has every value can be awaited.
impl<'a, D, T, K> IntoFuture for DecryptCall<'a, D, T, K, (), ()>
where
    D: Decrypts<T>,
    T: 'a,
    K: 'a,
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
    use crate::context::{given, TenantId, UniqueId};
    use crate::decrypt::DecryptionDeclaration as _;
    use crate::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    use crate::kms::FakeDataKeySource;
    use crate::tests::cipher;
    use crate::{segment, Error, Pending, StackCipher, StackCipherText};

    /// The value 7, encrypted for the tenant 42 and the unique ID 9.
    async fn sealed(cipher: &StackCipher<FakeDataKeySource>) -> StackCipherText {
        ciphertext()
            .path(segment!("users"))
            .partition(given::<TenantId<u64>>())
            .bind(given::<UniqueId<u64>>())
            .encrypt(7u64, &cipher.default_keyset())
            .with_partition(TenantId(42))
            .with_bind(UniqueId(9))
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
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u64>>())
                .decrypt(encrypted, &cipher)
                .with_partition(TenantId(42))
                .with_bind(UniqueId(9))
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
                .path(segment!("users"))
                .partition(TenantId(42u64))
                .bind(UniqueId(9u64))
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
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u64>>())
                .decrypt(encrypted, &cipher)
                .with_partition(TenantId(43))
                .with_bind(UniqueId(9))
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
                .path(segment!("users"))
                .partition(given::<TenantId<u64>>())
                .bind(given::<UniqueId<u64>>())
                .decrypt(encrypted, &cipher)
                .with_partition(TenantId(42))
                .with_bind(UniqueId(8))
                .await;

            assert!(
                matches!(opened, Err(Error::Aead)),
                "expected `Error::Aead` for another unique ID, got: {opened:?}"
            );
        }
    }

    mod given_a_later_call_that_fails {
        use std::sync::atomic::{AtomicBool, Ordering};

        use recipher_aead::{FromScalar, Logical, Physical};
        use zeroize::Zeroize;

        use super::*;

        /// Whether a [`Plain`] was wiped. Only the test below reads it.
        static WIPED: AtomicBool = AtomicBool::new(false);

        /// Stands for decrypted plaintext. It records that it was wiped.
        struct Plain;

        impl FromScalar for Plain {
            const EXPECTED: &'static str = "an integer";

            fn from_scalar(_: Option<Logical>, value: Physical<'_>) -> Option<Self> {
                matches!(value, Physical::Int(_)).then_some(Plain)
            }
        }

        impl Zeroize for Plain {
            fn zeroize(&mut self) {
                WIPED.store(true, Ordering::SeqCst);
            }
        }

        #[tokio::test]
        async fn wipes_the_value_that_it_decrypted() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let encrypted = sealed(&cipher).await;
            // Fails when it is fulfilled, after the call before it.
            let failing = Pending::request(&keyset, Vec::new(), |_| Err(Error::ResponseShape));

            let merged: Result<(Plain, ()), _> = ciphertext()
                .path(segment!("users"))
                .partition(TenantId(42u64))
                .bind(UniqueId(9u64))
                .decrypt(encrypted, &keyset)
                .pending()
                .zip(failing)
                .await;

            assert!(
                matches!(merged, Err(Error::ResponseShape)),
                "the merged call should fail with the error of the later call"
            );
            assert!(
                WIPED.load(Ordering::SeqCst),
                "the decrypted value should be wiped when a later call fails"
            );
        }
    }
}
