//! The [`TypedDecryptCall`]: one call of `decrypt_typed`, before it is
//! awaited.

use std::future::IntoFuture;
use std::marker::PhantomData;

use recipher_aead::output::HNil;

use crate::cipher::CipherRef;
use crate::context::{GivenValues, OuterContext};
use crate::decrypt::{Decrypts, Expectation, NothingToExpect, OpenedInto, Without};
use crate::encrypt::{DeclaredOutput, DecryptOutputFold};
use crate::Pending;

/// One call of
/// [`decrypt_typed`](crate::decrypt::DecryptionDeclaration::decrypt_typed),
/// before it is awaited.
///
/// Nothing is sent. The call takes the same values as a
/// [`DecryptCall`](crate::decrypt::DecryptCall): the value of each
/// [`given`](crate::context::given()) component that is not a label. The
/// output has the labels. [`expect`](Self::expect) says what a label must
/// be.
///
/// `PARTITIONS` and `BINDS` are the lists of the partitions and the binds
/// that the call needs from the caller. Each is `()` when the call needs
/// none. A given component that is a label needs no value here, because
/// the output has it.
///
/// `EXPECTED` is the list of the labels that the call must still expect.
/// It starts with each label that the caller gave at encryption, and the
/// tenant of a partition read from a field, as
/// [`DecryptOutputFold::Expected`] says. For the declaration
/// `ciphertext().of::<String>().path(segment!("users")).partition(label(given::<TenantId<u64>>()))`,
/// it starts as `HList![TenantId<u64>]`. Each [`expect`](Self::expect)
/// takes the labels of its value out. The call can be awaited only when
/// the list is empty.
///
/// For a call that awaits too soon, the compiler says only that the call
/// is not a future. The error of
/// [`pending`](Self::pending) names a label that the call must expect.
///
/// The call is a type of its own, beside `DecryptCall`, because it opens
/// a typed output, and not a [`StackCipherText`](crate::StackCipherText).
#[must_use = "a `TypedDecryptCall` does nothing until it is awaited, or until its `Pending` is"]
pub struct TypedDecryptCall<'a, DECLARATION, T, K, PARTITIONS, BINDS, EXPECTED>
where
    DECLARATION: DeclaredOutput<HNil, HNil>,
{
    declaration: DECLARATION,
    stored: DECLARATION::Output,
    cipher: CipherRef<'a, K>,
    /// The values that the caller has given so far.
    outer: OuterContext,
    /// The type that the call decrypts into.
    into: PhantomData<fn() -> T>,
    needs: PhantomData<fn() -> (PARTITIONS, BINDS)>,
    /// The labels that the call must still expect.
    expected: PhantomData<fn() -> EXPECTED>,
}

impl<'a, DECLARATION, T, K>
    TypedDecryptCall<
        'a,
        DECLARATION,
        T,
        K,
        DECLARATION::DecryptPartitions,
        DECLARATION::DecryptBinds,
        <DECLARATION as DecryptOutputFold<HNil, HNil>>::Expected,
    >
where
    DECLARATION: DecryptOutputFold<HNil, HNil>,
{
    /// A call with no value from the caller, and no label expected.
    pub(crate) fn new(
        declaration: DECLARATION,
        stored: DECLARATION::Output,
        cipher: CipherRef<'a, K>,
    ) -> Self {
        Self {
            declaration,
            stored,
            cipher,
            outer: OuterContext::empty().at_decryption(),
            into: PhantomData,
            needs: PhantomData,
            expected: PhantomData,
        }
    }
}

impl<'a, DECLARATION, T, K> TypedDecryptCall<'a, DECLARATION, T, K, (), (), HNil>
where
    DECLARATION: DeclaredOutput<HNil, HNil>,
{
    /// A call with the values in `outer`, given and expected already. A
    /// stored decrypt call checks them against the declaration when it is
    /// awaited, and then makes this call.
    pub(crate) fn under(
        declaration: DECLARATION,
        stored: DECLARATION::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Self {
        Self {
            declaration,
            stored,
            cipher,
            outer,
            into: PhantomData,
            needs: PhantomData,
            expected: PhantomData,
        }
    }
}

impl<'a, DECLARATION, T, K, PARTITIONS, BINDS, EXPECTED>
    TypedDecryptCall<'a, DECLARATION, T, K, PARTITIONS, BINDS, EXPECTED>
where
    DECLARATION: DeclaredOutput<HNil, HNil>,
{
    /// This call with the values of the given partitions that are not
    /// labels, as for [`DecryptCall::with_partition`](crate::decrypt::DecryptCall::with_partition).
    pub fn with_partition<V>(
        self,
        values: V,
    ) -> TypedDecryptCall<'a, DECLARATION, T, K, (), BINDS, EXPECTED>
    where
        V: GivenValues<PARTITIONS>,
    {
        self.with_outer(|outer| outer.with_given_partitions(values.into_components()))
    }

    /// This call with the values of the given binds that are not labels, as
    /// for [`DecryptCall::with_bind`](crate::decrypt::DecryptCall::with_bind).
    pub fn with_bind<V>(
        self,
        values: V,
    ) -> TypedDecryptCall<'a, DECLARATION, T, K, PARTITIONS, (), EXPECTED>
    where
        V: GivenValues<BINDS>,
    {
        self.with_outer(|outer| outer.with_given_binds(values.into_components()))
    }

    /// This call with what the caller expects a label to be, as for
    /// [`DecryptCall::expect`](crate::decrypt::DecryptCall::expect). The
    /// call is refused with
    /// [`Error::ContextMismatch`](crate::Error::ContextMismatch) before any
    /// key request when the label of the output differs.
    ///
    /// Each label that the caller gives at encryption is checked at
    /// decryption. A `TenantId` or a `UniqueId` is checked against the value
    /// in `expect`. So a call with such a label does not compile until it
    /// has `expect` for that label. A label whose value is in the
    /// declaration takes no `expect`: the call compares it with that value.
    /// An `expect` for such a label does not compile.
    ///
    /// For a tenant, pass the tenant of the caller:
    /// `.expect(TenantId(42u64))`. For a unique ID, pass the ID from the key
    /// column of the row, as `.expect(UniqueId(row.id))`. Take the ID from
    /// that column and not from the label, because the label is stored with
    /// the sealed value. A tuple expects two labels at once:
    /// `.expect((TenantId(42u64), UniqueId(row.id)))`.
    ///
    /// A program that may read the values of every tenant can accept any
    /// tenant, with [`any`](crate::decrypt::any()). That turns off this
    /// check. Read its docs before you use it.
    ///
    /// ```
    /// use stack_encrypt::context::{given, label, TenantId, UniqueId};
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::{segment, StackCipher};
    ///
    /// /// A row of the `users` table.
    /// struct Row {
    ///     id: u64,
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
    /// let email = || {
    ///     ciphertext()
    ///         .of::<String>()
    ///         .path(segment!("users"))
    ///         .partition(label(given::<TenantId<u64>>()))
    ///         .bind(label(given::<UniqueId<u64>>()))
    /// };
    /// let row = Row { id: 7 };
    ///
    /// let encrypted = email()
    ///     .encrypt("ada@example.com", &cipher.default_keyset())
    ///     .typed()
    ///     .with_partition(TenantId(42))
    ///     .with_bind(UniqueId(row.id))
    ///     .await?;
    ///
    /// let opened: String = email()
    ///     .decrypt_typed(encrypted, &cipher)
    ///     .expect(TenantId(42u64))
    ///     .expect(UniqueId(row.id))
    ///     .await?;
    /// assert_eq!(opened, "ada@example.com", "the output should open to the sealed value");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// With no `expect` for the tenant, the call does not compile:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::{given, label, TenantId};
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::output::{Encrypted, HList, HNil};
    /// use stack_encrypt::{segment, Pending, StackCipher};
    ///
    /// fn open<K>(
    ///     stored: Encrypted<String, HNil, HList![TenantId<u64>]>,
    ///     cipher: &StackCipher<K>,
    /// ) -> Pending<'_, String, K> {
    ///     ciphertext()
    ///         .of::<String>()
    ///         .path(segment!("users"))
    ///         .partition(label(given::<TenantId<u64>>()))
    ///         .decrypt_typed(stored, cipher)
    ///         .pending()
    /// }
    /// ```
    pub fn expect<E, PLACES>(
        self,
        expected: E,
    ) -> TypedDecryptCall<'a, DECLARATION, T, K, PARTITIONS, BINDS, EXPECTED::Rest>
    where
        E: Expectation<DECLARATION>,
        EXPECTED: Without<E::Expected, PLACES>,
    {
        self.with_outer(|outer| expected.expected_in(outer))
    }

    /// This call with the values from the caller changed by `change`.
    /// `NEXTPARTITIONS`, `NEXTBINDS`, and `NEXTEXPECTED` list what the call
    /// needs from the caller after the change.
    pub(crate) fn with_outer<NEXTPARTITIONS, NEXTBINDS, NEXTEXPECTED>(
        self,
        change: impl FnOnce(OuterContext) -> OuterContext,
    ) -> TypedDecryptCall<'a, DECLARATION, T, K, NEXTPARTITIONS, NEXTBINDS, NEXTEXPECTED> {
        TypedDecryptCall {
            declaration: self.declaration,
            stored: self.stored,
            cipher: self.cipher,
            outer: change(self.outer),
            into: PhantomData,
            needs: PhantomData,
            expected: PhantomData,
        }
    }
}

impl<'a, DECLARATION, T, K, EXPECTED> TypedDecryptCall<'a, DECLARATION, T, K, (), (), EXPECTED>
where
    DECLARATION: Decrypts<T> + DecryptOutputFold<HNil, HNil>,
    T: 'a,
    K: 'a,
{
    /// This call as a [`Pending`], to merge with other calls.
    ///
    /// Each label of the output is compared before any key request: with
    /// the value in the declaration, or with the value in
    /// [`expect`](Self::expect). The `Pending` is marked as plaintext, as
    /// the `Pending` of a [`DecryptCall`](crate::decrypt::DecryptCall) is.
    ///
    /// A call that must still expect a label has no `Pending`.
    pub fn pending(self) -> Pending<'a, T, K>
    where
        EXPECTED: NothingToExpect,
    {
        self.declaration
            .fold_decrypt_output(self.stored, self.cipher, self.outer)
            .try_map(<DECLARATION::Opened as OpenedInto<T>>::read)
            .wiping_with(<DECLARATION::Opened as OpenedInto<T>>::wipe)
    }
}

/// A call that has every value, and expects each label that the caller
/// gave, can be awaited.
impl<'a, DECLARATION, T, K, EXPECTED> IntoFuture
    for TypedDecryptCall<'a, DECLARATION, T, K, (), (), EXPECTED>
where
    EXPECTED: NothingToExpect,
    DECLARATION: Decrypts<T> + DecryptOutputFold<HNil, HNil>,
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
