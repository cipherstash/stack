//! The [`StoredDecryptCall`]: one call of
//! [`decrypt_stored`](StackCipher::decrypt_stored) or
//! [`decrypt_with`](StackCipher::decrypt_with), before it is awaited.

use std::future::IntoFuture;
use std::marker::PhantomData;

use recipher_aead::output::HNil;

use crate::cipher::CipherRef;
use crate::context::{NothingGiven, OnceInferred, OuterContext, TakesBinds, TakesPartitions};
use crate::decrypt::{
    DecryptionDeclaration, Decrypts, Expectation, ExpectedOf, NothingToExpect, TypedDecryptCall,
    Without,
};
use crate::encrypt::{DecryptOutputFold, IntoDeclaration};
use crate::output::stored::{
    Declared, DeclaredOutputOf, DecryptBindsOf, DecryptPartitionsOf, IntoOutputErrorOf,
    StoredDeclarationOf, StoredExpectedOf, TypedOutputOf,
};
use crate::output::IntoOutput;
use crate::{KeysetCipher, Pending, SealedValue, StackCipher};

/// The call that `decrypt_stored` returns for `STORED`: under the
/// declaration that `STORED` states, with nothing from the caller yet.
type DecryptStoredCall<'a, STORED, PLAINTEXT, K> = StoredDecryptCall<
    'a,
    StoredDeclarationOf<STORED, PLAINTEXT>,
    STORED,
    PLAINTEXT,
    K,
    StoredExpectedOf<STORED, PLAINTEXT>,
    (),
    (),
>;

impl<K> StackCipher<K> {
    /// Decrypts `stored` into the plaintext that the `let` names.
    ///
    /// `stored` is a stored struct that
    /// [`encrypt_stored`](KeysetCipher::encrypt_stored) returned, or a
    /// `Vec` of them. The call reads the typed output back from it, and
    /// opens that output with the declaration of the struct. A `Vec`
    /// opens with one key request for each keyset that its values were
    /// sealed under.
    ///
    /// The call returns a [`StoredDecryptCall`]. The returned call takes
    /// [`expect`](StoredDecryptCall::expect) for each label that the caller
    /// gave at encryption. It takes `expect` for the tenant of a partition
    /// that a stored record reads from a field too.
    ///
    /// The returned call also takes
    /// [`with_partition`](StoredDecryptCall::with_partition) and
    /// [`with_bind`](StoredDecryptCall::with_bind) for each given value
    /// that is not a label. A call that lacks one does not compile. A
    /// label that differs from the value in `expect` is refused before any
    /// key request.
    ///
    /// The call is not bound to a keyset. Each sealed value has the ID of
    /// the keyset that it was sealed under. To refuse a value of another
    /// keyset, call [`KeysetCipher::decrypt_stored`].
    ///
    /// ```
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::output::stored::TranscodeError;
    /// use stack_encrypt::target::EncryptTarget;
    /// use stack_encrypt::{Error, SealedValue, StackCipher};
    ///
    /// /// A token as a row stores it, with the tenant that the caller gives.
    /// #[derive(EncryptTarget)]
    /// #[stash(plaintext = String, error = TranscodeError)]
    /// #[stash(path = "tokens", partition(label, TenantId<u64>))]
    /// struct Token {
    ///     #[stash(default = Self::VERSION)]
    ///     version: u8,
    ///     sealed: SealedValue,
    ///     tenant: TenantId<u64>,
    /// }
    ///
    /// impl Token {
    ///     /// The version of each stored token.
    ///     const VERSION: u8 = 1;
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
    /// let token: Token = cipher
    ///     .default_keyset()
    ///     .encrypt_stored(String::from("sk_live_1234"))
    ///     .with_partition(TenantId(42u64))
    ///     .await?;
    /// assert_eq!(token.version, Token::VERSION, "the token should have the version");
    ///
    /// // The caller is the tenant 7. The token of the tenant 42 is refused
    /// // before any key request.
    /// let refused: Result<String, Error> = cipher.decrypt_stored(token).expect(TenantId(7u64)).await;
    /// assert!(
    ///     matches!(refused, Err(Error::ContextMismatch { .. })),
    ///     "a token of another tenant should be refused"
    /// );
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// The awaited call resolves to an error of
    /// [`decrypt_typed`](crate::decrypt::DecryptionDeclaration::decrypt_typed),
    /// such as [`Error::ContextMismatch`](crate::Error::ContextMismatch) for
    /// a label that differs. A stored struct that does not give back its
    /// output is [`Error::Other`](crate::Error::Other). Its box contains the
    /// error of the struct: downcast the box to the type in
    /// `#[stash(error = ..)]`. The error of a stored record is always
    /// `TranscodeError`, such as `TranscodeError::PathOutsideRecord` for a
    /// field of another record. That error is not the `source()` of
    /// `Error::Other`. No key is requested for either error.
    ///
    /// The record opens under the labels of its first encrypted field. A
    /// later field sealed under other labels is refused with
    /// [`Error::Aead`](crate::Error::Aead), after the key request. That
    /// error names no field.
    pub fn decrypt_stored<STORED, PLAINTEXT>(
        &self,
        stored: STORED,
    ) -> DecryptStoredCall<'_, STORED, PLAINTEXT, K>
    where
        STORED: Declared<PLAINTEXT> + IntoOutput<DeclaredOutputOf<STORED, PLAINTEXT>>,
        StoredDeclarationOf<STORED, PLAINTEXT>:
            DecryptionDeclaration + DecryptOutputFold<HNil, HNil>,
        IntoOutputErrorOf<STORED, DeclaredOutputOf<STORED, PLAINTEXT>>:
            std::error::Error + Send + Sync + 'static,
    {
        self.decrypt_with::<_, _, PLAINTEXT>(STORED::declaration(), stored)
    }

    /// Decrypts `stored` under `declaration`, into the plaintext that the
    /// `let` names.
    ///
    /// `declaration` is a declaration with a typed output, or a
    /// [`FieldReference`](crate::output::stored::FieldReference) that
    /// builds one. `stored` is a value that gives back the typed output of
    /// that declaration: a stored struct, or an EQL type. A field of a
    /// stored record opens alone with the field reference of the field,
    /// such as `EncryptedUser::EMAIL`.
    ///
    /// The declaration is one that can decrypt, as for
    /// [`decrypt`](crate::decrypt::DecryptionDeclaration::decrypt). A
    /// ciphertext with no path has no context, so it does not compile.
    ///
    /// [`decrypt_stored`](Self::decrypt_stored) is this call, with the
    /// declaration that the stored struct states.
    ///
    /// The call returns a [`StoredDecryptCall`]. The returned call takes
    /// [`expect`](StoredDecryptCall::expect) for each label that the caller
    /// gave at encryption. It also takes
    /// [`with_partition`](StoredDecryptCall::with_partition) and
    /// [`with_bind`](StoredDecryptCall::with_bind) for each given value
    /// that is not a label. A call that lacks one does not compile.
    ///
    /// A label that differs from the declaration, or from the value in
    /// `expect`, is refused before any key request. A value that is not a
    /// label is checked only by the key. A wrong one fails as
    /// [`Error::Aead`](crate::Error::Aead), after the key request.
    ///
    /// Here the program reads the stored record of the user 7, and opens
    /// its email alone. The record reads the bind from the field `id`, so
    /// the field alone takes it with `with_bind`.
    ///
    /// ```
    /// use stack_encrypt::context::{TenantId, UniqueId};
    /// use stack_encrypt::index::EqualityTerm;
    /// use stack_encrypt::output::stored::TranscodeError;
    /// use stack_encrypt::output::Path;
    /// use stack_encrypt::target::EncryptTarget;
    /// use stack_encrypt::{Decrypt, Encrypt, SealedValue, StackCipher};
    ///
    /// #[derive(Encrypt, Decrypt, zeroize::Zeroize)]
    /// struct User {
    ///     id: u64,
    ///     email: String,
    /// }
    ///
    /// /// An email as a field of a record stores it.
    /// #[derive(EncryptTarget)]
    /// #[stash(plaintext = String, error = TranscodeError)]
    /// struct Email {
    ///     #[stash(default = Self::VERSION)]
    ///     version: u8,
    ///     path: Path,
    ///     sealed: SealedValue,
    ///     tenant: TenantId<u64>,
    ///     hash: EqualityTerm,
    /// }
    ///
    /// impl Email {
    ///     /// The version of each stored email.
    ///     const VERSION: u8 = 1;
    /// }
    ///
    /// /// A user as a stored record of `users`. The caller gives the tenant.
    /// /// Each field is bound to the ID of the user, read from the field `id`.
    /// #[derive(EncryptTarget)]
    /// #[stash(record = User, path = "users", partition(label, TenantId<u64>))]
    /// #[stash(bind(UniqueId<u64> = field(id)))]
    /// struct EncryptedUser {
    ///     #[stash(passthrough)]
    ///     id: u64,
    ///     email: Email,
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
    /// let ada = User { id: 7, email: String::from("ada@example.com") };
    /// let stored: EncryptedUser = cipher
    ///     .default_keyset()
    ///     .encrypt_stored(ada)
    ///     .with_partition(TenantId(42u64))
    ///     .await?;
    ///
    /// let email: String = cipher
    ///     .decrypt_with(EncryptedUser::EMAIL, stored.email)
    ///     .expect(TenantId(42u64))
    ///     .with_bind(UniqueId(stored.id))
    ///     .await?;
    /// assert_eq!(email, "ada@example.com", "the email should open alone");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// The awaited call resolves to the errors of
    /// [`decrypt_stored`](Self::decrypt_stored).
    pub fn decrypt_with<INTO, STORED, PLAINTEXT>(
        &self,
        declaration: INTO,
        stored: STORED,
    ) -> StoredDecryptCall<
        '_,
        INTO::Declaration,
        STORED,
        PLAINTEXT,
        K,
        ExpectedOf<INTO::Declaration>,
        (),
        (),
    >
    where
        INTO: IntoDeclaration<STORED, PLAINTEXT, Leaf = SealedValue>,
        INTO::Declaration: DecryptionDeclaration + DecryptOutputFold<HNil, HNil>,
        STORED: IntoOutput<TypedOutputOf<INTO::Declaration>>,
        IntoOutputErrorOf<STORED, TypedOutputOf<INTO::Declaration>>:
            std::error::Error + Send + Sync + 'static,
    {
        StoredDecryptCall::new(declaration.into_declaration(), stored, self.into())
    }
}

impl<'k, K> KeysetCipher<'k, K> {
    /// Decrypts `stored` into the plaintext that the `let` names, as
    /// [`StackCipher::decrypt_stored`] does, and refuses a value of another
    /// keyset.
    ///
    /// A value sealed under another keyset than this one is refused before
    /// any key request, with
    /// [`Error::ForeignKeyset`](crate::Error::ForeignKeyset).
    pub fn decrypt_stored<STORED, PLAINTEXT>(
        &self,
        stored: STORED,
    ) -> DecryptStoredCall<'k, STORED, PLAINTEXT, K>
    where
        STORED: Declared<PLAINTEXT> + IntoOutput<DeclaredOutputOf<STORED, PLAINTEXT>>,
        StoredDeclarationOf<STORED, PLAINTEXT>:
            DecryptionDeclaration + DecryptOutputFold<HNil, HNil>,
        IntoOutputErrorOf<STORED, DeclaredOutputOf<STORED, PLAINTEXT>>:
            std::error::Error + Send + Sync + 'static,
    {
        self.decrypt_with::<_, _, PLAINTEXT>(STORED::declaration(), stored)
    }

    /// Decrypts `stored` under `declaration`, into the plaintext that the
    /// `let` names, as [`StackCipher::decrypt_with`] does, and refuses a
    /// value of another keyset.
    ///
    /// A value sealed under another keyset than this one is refused before
    /// any key request, with
    /// [`Error::ForeignKeyset`](crate::Error::ForeignKeyset).
    pub fn decrypt_with<INTO, STORED, PLAINTEXT>(
        &self,
        declaration: INTO,
        stored: STORED,
    ) -> StoredDecryptCall<
        'k,
        INTO::Declaration,
        STORED,
        PLAINTEXT,
        K,
        ExpectedOf<INTO::Declaration>,
        (),
        (),
    >
    where
        INTO: IntoDeclaration<STORED, PLAINTEXT, Leaf = SealedValue>,
        INTO::Declaration: DecryptionDeclaration + DecryptOutputFold<HNil, HNil>,
        STORED: IntoOutput<TypedOutputOf<INTO::Declaration>>,
        IntoOutputErrorOf<STORED, TypedOutputOf<INTO::Declaration>>:
            std::error::Error + Send + Sync + 'static,
    {
        StoredDecryptCall::new(declaration.into_declaration(), stored, self.into())
    }
}

/// One call of [`decrypt_stored`](StackCipher::decrypt_stored) or
/// [`decrypt_with`](StackCipher::decrypt_with), before it is awaited.
///
/// `DECLARATION` is the declaration that the call opens the value with.
/// `STORED` is the stored value, such as a stored struct or a `Vec` of
/// them. `PLAINTEXT` is the plaintext. The `let` names it. Nothing is sent before the call is
/// awaited, or made a [`Pending`].
///
/// `EXPECTED` is the list of the labels that the call has not expected.
/// The list starts with each label that the caller gave at encryption. A
/// partition that a stored record reads from a field adds its tenant to
/// the list. Each [`expect`](Self::expect) takes the labels of its value
/// out. The call can be awaited only when the list is empty.
///
/// `PARTITIONS` and `BINDS` are the given values that are not labels.
/// Each starts as `()`. [`with_partition`](Self::with_partition) makes
/// `PARTITIONS` a tuple of its one value. [`with_bind`](Self::with_bind)
/// does the same for `BINDS`. The call can be awaited when it gives each
/// such value, as [`TakesPartitions`] and [`TakesBinds`] check.
///
/// The call is awaited as its `Pending`. To send audit metadata or a
/// credential with the key requests, make the call a `Pending` with
/// [`pending`](Self::pending). Then attach them to the `Pending` last:
/// audit metadata with [`Pending::audit`], and a credential with
/// [`Pending::with_credential`].
#[must_use = "a `StoredDecryptCall` does nothing until it is awaited, or until its `Pending` is"]
pub struct StoredDecryptCall<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED, PARTITIONS, BINDS> {
    /// The declaration that the call opens the value with.
    declaration: DECLARATION,
    /// The stored value to open.
    stored: STORED,
    cipher: CipherRef<'a, K>,
    /// The values that the caller expects, so far.
    outer: OuterContext,
    /// What the call gives for the given partitions.
    partitions: PARTITIONS,
    /// What the call gives for the given binds.
    binds: BINDS,
    /// The plaintext, and the labels that the call has not expected.
    needs: PhantomData<fn() -> (PLAINTEXT, EXPECTED)>,
}

impl<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED>
    StoredDecryptCall<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED, (), ()>
{
    /// A call with no value from the caller.
    fn new(declaration: DECLARATION, stored: STORED, cipher: CipherRef<'a, K>) -> Self {
        Self {
            declaration,
            stored,
            cipher,
            outer: OuterContext::empty().at_decryption(),
            partitions: (),
            binds: (),
            needs: PhantomData,
        }
    }
}

impl<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED, PARTITIONS, BINDS>
    StoredDecryptCall<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED, PARTITIONS, BINDS>
{
    /// This call with what the caller expects a label to be, as for
    /// [`TypedDecryptCall::expect`]. A label of the stored value that
    /// differs is refused with
    /// [`Error::ContextMismatch`](crate::Error::ContextMismatch) before
    /// any key request.
    ///
    /// Each label that the caller gives at encryption is checked here. So
    /// a call with such a label does not compile until it has `expect` for
    /// that label. For a tenant, pass the tenant of the caller. For a
    /// unique ID, pass the ID from the key column of the row. A label whose
    /// value is in the declaration takes no `expect`, so an `expect` for it
    /// does not compile.
    ///
    /// A program that may read the values of every tenant can accept any
    /// tenant, with [`any`](crate::decrypt::any()). That turns off this
    /// check. Read its docs before you use it.
    pub fn expect<EXPECTATION, PLACES>(
        self,
        expected: EXPECTATION,
    ) -> StoredDecryptCall<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED::Rest, PARTITIONS, BINDS>
    where
        EXPECTATION: Expectation<DECLARATION>,
        EXPECTED: Without<EXPECTATION::Expected, PLACES>,
    {
        StoredDecryptCall {
            declaration: self.declaration,
            stored: self.stored,
            cipher: self.cipher,
            outer: expected.expected_in(self.outer),
            partitions: self.partitions,
            binds: self.binds,
            needs: PhantomData,
        }
    }

    /// This call with the values of the given partitions that are not
    /// labels. Give one value, or a tuple of them in the order of the
    /// declaration.
    ///
    /// A value of another type does not compile, once the `let` names the
    /// plaintext. A value for a labelled partition does not compile either.
    /// Give the label to [`expect`](Self::expect) instead.
    pub fn with_partition<VALUE>(
        self,
        values: VALUE,
    ) -> StoredDecryptCall<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED, (VALUE,), BINDS>
    where
        PARTITIONS: NothingGiven,
    {
        StoredDecryptCall {
            declaration: self.declaration,
            stored: self.stored,
            cipher: self.cipher,
            outer: self.outer,
            partitions: (values,),
            binds: self.binds,
            needs: PhantomData,
        }
    }

    /// This call with the values of the given binds that are not labels.
    /// Give one value, or a tuple of them in the order of the declaration.
    ///
    /// A value of another type does not compile, once the `let` names the
    /// plaintext. A value for a labelled bind does not compile either. Give
    /// the label to [`expect`](Self::expect) instead.
    pub fn with_bind<VALUE>(
        self,
        values: VALUE,
    ) -> StoredDecryptCall<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED, PARTITIONS, (VALUE,)>
    where
        BINDS: NothingGiven,
    {
        StoredDecryptCall {
            declaration: self.declaration,
            stored: self.stored,
            cipher: self.cipher,
            outer: self.outer,
            partitions: self.partitions,
            binds: (values,),
            needs: PhantomData,
        }
    }
}

impl<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED, PARTITIONS, BINDS>
    StoredDecryptCall<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED, PARTITIONS, BINDS>
where
    DECLARATION: Decrypts<PLAINTEXT> + DecryptOutputFold<HNil, HNil>,
    STORED: IntoOutput<TypedOutputOf<DECLARATION>>,
    IntoOutputErrorOf<STORED, TypedOutputOf<DECLARATION>>:
        std::error::Error + Send + Sync + 'static,
    <PLAINTEXT as OnceInferred<EXPECTED>>::Is: NothingToExpect,
    <PLAINTEXT as OnceInferred<DecryptPartitionsOf<DECLARATION>>>::Is: TakesPartitions<PARTITIONS>,
    <PLAINTEXT as OnceInferred<DecryptBindsOf<DECLARATION>>>::Is: TakesBinds<BINDS>,
    PLAINTEXT: 'a,
    K: 'a,
{
    /// This call as a [`Pending`] of the plaintext, to merge with other
    /// calls, or to attach audit metadata or a credential to.
    ///
    /// The typed output is read back from the stored value when this method
    /// is called. Each label is compared before any key request: with the
    /// value in the declaration, or with the value in
    /// [`expect`](Self::expect). The `Pending` is marked as plaintext, as
    /// the `Pending` of a [`TypedDecryptCall`] is.
    pub fn pending(self) -> Pending<'a, PLAINTEXT, K> {
        let outer = self
            .outer
            .with_given_partitions(<<PLAINTEXT as OnceInferred<
                DecryptPartitionsOf<DECLARATION>,
            >>::Is as TakesPartitions<PARTITIONS>>::components(
                self.partitions
            ))
            .with_given_binds(
                <<PLAINTEXT as OnceInferred<DecryptBindsOf<DECLARATION>>>::Is as TakesBinds<
                    BINDS,
                >>::components(self.binds),
            );
        match self.stored.into_output() {
            Ok(output) => {
                TypedDecryptCall::under(self.declaration, output, self.cipher, outer).pending()
            }
            Err(refused) => Pending::failed(self.cipher, crate::Error::Other(Box::new(refused))),
        }
    }
}

/// A call that gives each value, and expects each label that the caller
/// gave, is awaited as its [`Pending`].
impl<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED, PARTITIONS, BINDS> IntoFuture
    for StoredDecryptCall<'a, DECLARATION, STORED, PLAINTEXT, K, EXPECTED, PARTITIONS, BINDS>
where
    DECLARATION: Decrypts<PLAINTEXT> + DecryptOutputFold<HNil, HNil>,
    STORED: IntoOutput<TypedOutputOf<DECLARATION>>,
    IntoOutputErrorOf<STORED, TypedOutputOf<DECLARATION>>:
        std::error::Error + Send + Sync + 'static,
    <PLAINTEXT as OnceInferred<EXPECTED>>::Is: NothingToExpect,
    <PLAINTEXT as OnceInferred<DecryptPartitionsOf<DECLARATION>>>::Is: TakesPartitions<PARTITIONS>,
    <PLAINTEXT as OnceInferred<DecryptBindsOf<DECLARATION>>>::Is: TakesBinds<BINDS>,
    PLAINTEXT: 'a,
    K: 'a,
    Pending<'a, PLAINTEXT, K>: IntoFuture,
{
    type Output = <Pending<'a, PLAINTEXT, K> as IntoFuture>::Output;
    type IntoFuture = <Pending<'a, PLAINTEXT, K> as IntoFuture>::IntoFuture;

    fn into_future(self) -> Self::IntoFuture {
        self.pending().into_future()
    }
}
