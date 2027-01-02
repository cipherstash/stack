//! The [`StoredEncryptCall`]: one call of
//! [`encrypt_stored`](KeysetCipher::encrypt_stored) or
//! [`encrypt_with`](KeysetCipher::encrypt_with), before it is awaited.

use std::future::IntoFuture;

use recipher_aead::output::HNil;

use crate::context::{NothingGiven, OnceInferred, TakesBinds, TakesPartitions};
use crate::encrypt::{
    Declaration, DeclaredOutput, EncryptFold, EncryptOutputFold, EncryptionDeclaration, Encrypts,
    IntoDeclaration, TypedEncryptCall,
};
use crate::kms::MaybeSend;
use crate::output::stored::{
    Declared, DeclaredOutputOf, StoredDeclarationOf, TypedOutputOf, VisitorErrorOf,
};
use crate::output::{Reader, Transcode};
use crate::{Error, KeysetCipher, Pending, SealedValue};

impl<K> KeysetCipher<'_, K> {
    /// Encrypts `plaintext` into the stored struct that the `let` names.
    ///
    /// The stored struct states its declaration with attributes, and
    /// `#[derive(EncryptTarget)]` writes it as a
    /// [`Declared`] impl. The call folds
    /// that declaration on the typed route, and builds the struct from the
    /// typed output. A `Vec` of plaintexts encrypts into a `Vec` of stored
    /// structs. The call makes one request to generate the keys of the
    /// whole batch.
    ///
    /// `plaintext` has a type that the struct states in
    /// `#[stash(plaintext = ..)]`, such as a `String` and not a `&str`. The
    /// call walks it into the declaration at once, as
    /// [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) does. So
    /// a call that is dropped before it is awaited wipes the plaintext.
    ///
    /// The call returns a [`StoredEncryptCall`]. The returned call takes the
    /// value of each partition and bind that the caller gives, with
    /// [`with_partition`](StoredEncryptCall::with_partition) and
    /// [`with_bind`](StoredEncryptCall::with_bind). A call that lacks a
    /// value does not compile.
    ///
    /// ```
    /// use stack_encrypt::context::{TenantId, UniqueId};
    /// use stack_encrypt::index::EqualityTerm;
    /// use stack_encrypt::output::stored::TranscodeError;
    /// use stack_encrypt::target::EncryptTarget;
    /// use stack_encrypt::{SealedValue, StackCipher};
    ///
    /// /// A note as a row stores it. The caller gives the tenant and the ID
    /// /// of the note at each call. The note stores both as labels.
    /// #[derive(EncryptTarget)]
    /// #[stash(plaintext = String, error = TranscodeError)]
    /// #[stash(path = "notes")]
    /// #[stash(partition(label, TenantId<u64>), bind(label, UniqueId<u64>))]
    /// struct Note {
    ///     #[stash(default = Self::VERSION)]
    ///     version: u8,
    ///     body: SealedValue,
    ///     tenant: TenantId<u64>,
    ///     id: UniqueId<u64>,
    ///     hash: EqualityTerm,
    /// }
    ///
    /// impl Note {
    ///     /// The version of each stored note.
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
    /// let keyset = cipher.default_keyset();
    ///
    /// let note: Note = keyset
    ///     .encrypt_stored(String::from("call Ada"))
    ///     .with_partition(TenantId(42u64))
    ///     .with_bind(UniqueId(7u64))
    ///     .await?;
    /// assert_eq!(note.tenant, TenantId(42), "the note should store the tenant");
    /// assert_eq!(note.id, UniqueId(7), "the note should store its ID");
    /// assert_eq!(note.version, Note::VERSION, "the note should have the version");
    ///
    /// // Later, the program reads the note back and opens it. Each label is
    /// // checked against what the caller expects.
    /// let text: String = cipher
    ///     .decrypt_stored(note)
    ///     .expect(TenantId(42u64))
    ///     .expect(UniqueId(7u64))
    ///     .await?;
    /// assert_eq!(text, "call Ada", "the note should open to the text");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// A stored record encrypts a plaintext struct field by field. The
    /// plaintext derives `Encrypt` and `Decrypt`. Each encrypted field of
    /// the stored record stores the encrypted form of the plaintext field of
    /// the same name. The type of each encrypted field is a stored struct,
    /// such as `Email`. A field marked
    /// `#[stash(passthrough)]` stores its plaintext field with no
    /// encryption.
    ///
    /// `Email` and `Age` state no `path`. The record gives the path of each
    /// value: `users`, then the name of the field. The `path` field of each
    /// stores that path beside the value, in the clear.
    ///
    /// ```
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::index::{EqualityTerm, OreBlockTerm};
    /// use stack_encrypt::output::stored::TranscodeError;
    /// use stack_encrypt::output::Path;
    /// use stack_encrypt::target::EncryptTarget;
    /// use stack_encrypt::{Decrypt, Encrypt, SealedValue, StackCipher};
    ///
    /// #[derive(Encrypt, Decrypt, zeroize::Zeroize)]
    /// struct User {
    ///     id: u64,
    ///     email: String,
    ///     age: i32,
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
    /// /// An age as a field of a record stores it.
    /// #[derive(EncryptTarget)]
    /// #[stash(plaintext = i32, error = TranscodeError)]
    /// struct Age {
    ///     path: Path,
    ///     sealed: SealedValue,
    ///     tenant: TenantId<u64>,
    ///     order: OreBlockTerm<i32>,
    /// }
    ///
    /// /// A user as a stored record of `users`, for one tenant.
    /// #[derive(EncryptTarget)]
    /// #[stash(record = User, path = "users", partition(label, TenantId<u64>))]
    /// struct EncryptedUser {
    ///     #[stash(passthrough)]
    ///     id: u64,
    ///     email: Email,
    ///     age: Age,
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
    /// let ada = User { id: 7, email: String::from("ada@example.com"), age: 36 };
    /// let stored: EncryptedUser = cipher
    ///     .default_keyset()
    ///     .encrypt_stored(ada)
    ///     .with_partition(TenantId(42u64))
    ///     .await?;
    ///
    /// let segments: Vec<&str> = stored.email.path.segments().iter().map(|s| s.as_str()).collect();
    /// assert_eq!(segments, ["users", "email"], "the email should store its whole path");
    /// assert_eq!(stored.email.version, Email::VERSION, "the email should have the version");
    /// assert_eq!(stored.age.tenant, TenantId(42), "the age should store the tenant");
    /// assert_eq!(stored.id, 7, "the record should store the id as a passthrough value");
    ///
    /// let user: User = cipher
    ///     .decrypt_stored(stored)
    ///     .expect(TenantId(42u64))
    ///     .await?;
    /// assert_eq!(user.email, "ada@example.com", "the record should open to its user");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// The awaited call resolves to an error of the typed route, as
    /// [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) gives
    /// it. A refusal of the stored struct is [`Error::Other`]. Its box contains
    /// the error of the struct: downcast the box to the type in
    /// `#[stash(error = ..)]`. The error of a stored record is always
    /// `TranscodeError`. That error is not the `source()` of
    /// `Error::Other`.
    pub fn encrypt_stored<STORED, PLAINTEXT>(
        &self,
        plaintext: PLAINTEXT,
    ) -> StoredEncryptCall<'_, StoredDeclarationOf<STORED, PLAINTEXT>, STORED, K, (), ()>
    where
        STORED: Declared<PLAINTEXT> + Transcode<SealedValue, DeclaredOutputOf<STORED, PLAINTEXT>>,
        StoredDeclarationOf<STORED, PLAINTEXT>: EncryptionDeclaration + Encrypts<PLAINTEXT>,
        DeclaredOutputOf<STORED, PLAINTEXT>: Reader<SealedValue>,
        VisitorErrorOf<STORED, SealedValue, DeclaredOutputOf<STORED, PLAINTEXT>>:
            std::error::Error + Send + Sync + 'static,
    {
        self.encrypt_with(STORED::declaration(), plaintext)
    }

    /// Encrypts `plaintext` under `declaration`, into a stored type.
    ///
    /// `declaration` is one of these ([`IntoDeclaration`]):
    ///
    /// - a declaration with a typed output;
    /// - a [`FieldReference`](crate::output::stored::FieldReference). The
    ///   derive of a stored record writes a field reference for each
    ///   encrypted field, such as `EncryptedUser::EMAIL`. The call encrypts
    ///   one field of the record alone, with the context that the field has
    ///   in the whole record;
    /// - the query of a field reference,
    ///   [`FieldQuery`](crate::query::FieldQuery), such as
    ///   `EncryptedUser::EMAIL.query::<op::Eq>()`.
    ///
    /// The declaration is one that can encrypt, as for
    /// [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt). A
    /// ciphertext with no path has no context, so it does not compile.
    ///
    /// For a declaration or a field reference, the `let` names the stored
    /// type. The stored type is any type built from the typed output of the
    /// declaration: a stored struct, or an EQL type. The call checks only
    /// that the type is built from that output. It does not check that the
    /// type states this declaration. A stored struct with a path, encrypted
    /// under another path, then fails at
    /// [`decrypt_stored`](crate::StackCipher::decrypt_stored).
    ///
    /// For the query of a field, the stored type is a query struct. The
    /// stored type of the field names it, with its impl of
    /// [`Satisfies`](crate::query::Satisfies) for the operator. So
    /// the `let` needs no type. The query struct states the plaintext of its
    /// query, and the declaration of its query
    /// ([`DeclaredQuery`](crate::query::DeclaredQuery)). The value
    /// given picks the impl. A value of a plaintext that the query struct
    /// does not state does not compile. A borrow of a number does not
    /// compile either: give the number.
    ///
    /// The typed output of a query has a path and the terms of the query.
    /// The output has no sealed value and no label.
    ///
    /// [`encrypt_stored`](Self::encrypt_stored) is this call, with the
    /// declaration that the stored struct states.
    ///
    /// The call returns a [`StoredEncryptCall`]. The returned call takes the
    /// value of each partition and bind that the declaration takes from the
    /// caller, with [`with_partition`](StoredEncryptCall::with_partition)
    /// and [`with_bind`](StoredEncryptCall::with_bind). A call that lacks a
    /// value does not compile.
    ///
    /// A record can read a value from a field, as in
    /// `bind(UniqueId<u64> = field(id))`. A field alone takes that value
    /// from the caller. The field alone has no other field to read it from.
    ///
    /// Here an UPDATE of one column encrypts the email of the user 7 alone.
    /// The email has the path, the tenant, and the bind that it has in the
    /// whole record. So it opens as the email of the stored record of the
    /// user 7.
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
    /// let email: Email = cipher
    ///     .default_keyset()
    ///     .encrypt_with(EncryptedUser::EMAIL, String::from("ada@ada.org"))
    ///     .with_partition(TenantId(42u64))
    ///     .with_bind(UniqueId(7u64))
    ///     .await?;
    ///
    /// let segments: Vec<&str> = email.path.segments().iter().map(|s| s.as_str()).collect();
    /// assert_eq!(segments, ["users", "email"], "the email should store its whole path");
    /// assert_eq!(email.tenant, TenantId(42), "the email should store the tenant");
    ///
    /// // Later, the program reads the stored record of the user 7.
    /// let stored = EncryptedUser { id: 7, email };
    /// let user: User = cipher
    ///     .decrypt_stored(stored)
    ///     .expect(TenantId(42u64))
    ///     .await?;
    /// assert_eq!(user.email, "ada@ada.org", "the record should open to the new email");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// The awaited call resolves to the errors of
    /// [`encrypt_stored`](Self::encrypt_stored).
    pub fn encrypt_with<INTO, STORED, PLAINTEXT>(
        &self,
        declaration: INTO,
        plaintext: PLAINTEXT,
    ) -> StoredEncryptCall<'_, INTO::Declaration, STORED, K, (), ()>
    where
        INTO: IntoDeclaration<STORED, PLAINTEXT>,
        INTO::Declaration: EncryptionDeclaration + Encrypts<PLAINTEXT>,
        STORED: Transcode<INTO::Leaf, TypedOutputOf<INTO::Declaration>>,
        TypedOutputOf<INTO::Declaration>: Reader<INTO::Leaf>,
        VisitorErrorOf<STORED, INTO::Leaf, TypedOutputOf<INTO::Declaration>>:
            std::error::Error + Send + Sync + 'static,
    {
        let declaration = declaration.into_declaration();
        let staged = declaration.stage(plaintext).map_err(Error::from);
        StoredEncryptCall {
            declaration,
            staged,
            build: |output| {
                output
                    .transcode::<STORED>()
                    .map_err(|refused| Error::Other(Box::new(refused)))
            },
            keyset: self,
            partitions: (),
            binds: (),
        }
    }
}

/// One call of [`encrypt_stored`](KeysetCipher::encrypt_stored) or
/// [`encrypt_with`](KeysetCipher::encrypt_with), before it is awaited.
///
/// `STORED` is the stored type, such as a stored struct or a `Vec` of them.
/// The `let` names it. For the query of a field, `STORED` is the query
/// struct that the stored type of the field names
/// ([`Satisfies`](crate::query::Satisfies)). So the `let` needs
/// no type there. `DECLARATION` is the declaration that the call encrypts
/// under. The call walks the plaintext into the
/// declaration when the call is made, as a typed call does. Nothing is sent
/// before the call is awaited, or made a [`Pending`].
///
/// `PARTITIONS` and `BINDS` are the values that the call gives. Each
/// starts as `()`. [`with_partition`](Self::with_partition) makes
/// `PARTITIONS` a tuple of its one value. [`with_bind`](Self::with_bind)
/// does the same for `BINDS`. The call can be awaited when it gives each
/// value that the declaration takes, as [`TakesPartitions`] and
/// [`TakesBinds`] check.
///
/// The call is awaited as its `Pending`. To send audit metadata or a
/// credential with the key request, make the call a `Pending` with
/// [`pending`](Self::pending). Then attach them to the `Pending` last:
/// audit metadata with [`Pending::audit`], and a credential with
/// [`Pending::with_credential`].
#[must_use = "a `StoredEncryptCall` does nothing until it is awaited, or until its `Pending` is"]
pub struct StoredEncryptCall<'a, DECLARATION, STORED, K, PARTITIONS, BINDS>
where
    DECLARATION: EncryptFold + DeclaredOutput<HNil, HNil>,
{
    declaration: DECLARATION,
    /// What the walk staged, or why the walk refused the value.
    staged: Result<DECLARATION::StagedPlaintext, Error>,
    /// Builds the stored value from the typed output.
    build: fn(TypedOutputOf<DECLARATION>) -> Result<STORED, Error>,
    keyset: &'a KeysetCipher<'a, K>,
    /// What the call gives for the given partitions.
    partitions: PARTITIONS,
    /// What the call gives for the given binds.
    binds: BINDS,
}

impl<'a, DECLARATION, STORED, K, PARTITIONS, BINDS>
    StoredEncryptCall<'a, DECLARATION, STORED, K, PARTITIONS, BINDS>
where
    DECLARATION: EncryptFold + DeclaredOutput<HNil, HNil>,
{
    /// This call with the values of the given partitions of the
    /// declaration. Give one value, or a tuple of them in the order of the
    /// declaration.
    ///
    /// A value of another type does not compile. Nor does a second
    /// `with_partition`.
    pub fn with_partition<VALUE>(
        self,
        values: VALUE,
    ) -> StoredEncryptCall<'a, DECLARATION, STORED, K, (VALUE,), BINDS>
    where
        PARTITIONS: NothingGiven,
    {
        StoredEncryptCall {
            declaration: self.declaration,
            staged: self.staged,
            build: self.build,
            keyset: self.keyset,
            partitions: (values,),
            binds: self.binds,
        }
    }

    /// This call with the values of the given binds of the declaration.
    /// Give one value, or a tuple of them in the order of the declaration.
    ///
    /// A value of another type does not compile. Nor does a second
    /// `with_bind`.
    pub fn with_bind<VALUE>(
        self,
        values: VALUE,
    ) -> StoredEncryptCall<'a, DECLARATION, STORED, K, PARTITIONS, (VALUE,)>
    where
        BINDS: NothingGiven,
    {
        StoredEncryptCall {
            declaration: self.declaration,
            staged: self.staged,
            build: self.build,
            keyset: self.keyset,
            partitions: self.partitions,
            binds: (values,),
        }
    }
}

impl<'a, DECLARATION, STORED, K, PARTITIONS, BINDS>
    StoredEncryptCall<'a, DECLARATION, STORED, K, PARTITIONS, BINDS>
where
    DECLARATION: Declaration
        + DeclaredOutput<HNil, HNil>
        + EncryptOutputFold<
            HNil,
            HNil,
            (
                <DECLARATION as Declaration>::GivenPartitions,
                <DECLARATION as Declaration>::GivenBinds,
            ),
        >,
    <STORED as OnceInferred<<DECLARATION as Declaration>::GivenPartitions>>::Is:
        TakesPartitions<PARTITIONS>,
    <STORED as OnceInferred<<DECLARATION as Declaration>::GivenBinds>>::Is: TakesBinds<BINDS>,
    TypedOutputOf<DECLARATION>: MaybeSend + 'a,
    STORED: MaybeSend + 'a,
    K: 'static,
{
    /// This call as a [`Pending`] of the stored value, to merge with other
    /// calls, or to attach audit metadata or a credential to.
    ///
    /// The declaration makes its key request when this method is called.
    /// Nothing is sent until the `Pending` is awaited. The key descriptor
    /// and the AAD are the ones that the typed route uses for the same
    /// declaration and values.
    pub fn pending(self) -> Pending<'a, STORED, K> {
        TypedEncryptCall::new(
            self.declaration,
            self.staged,
            self.keyset,
            <<STORED as OnceInferred<<DECLARATION as Declaration>::GivenPartitions>>::Is as TakesPartitions<PARTITIONS>>::typed_list(
                self.partitions,
            ),
            <<STORED as OnceInferred<<DECLARATION as Declaration>::GivenBinds>>::Is as TakesBinds<BINDS>>::typed_list(self.binds),
        )
        .pending()
        .try_map(self.build)
    }
}

/// A call that gives each value of the declaration is awaited as its
/// [`Pending`].
impl<'a, DECLARATION, STORED, K, PARTITIONS, BINDS> IntoFuture
    for StoredEncryptCall<'a, DECLARATION, STORED, K, PARTITIONS, BINDS>
where
    DECLARATION: Declaration
        + DeclaredOutput<HNil, HNil>
        + EncryptOutputFold<
            HNil,
            HNil,
            (
                <DECLARATION as Declaration>::GivenPartitions,
                <DECLARATION as Declaration>::GivenBinds,
            ),
        >,
    <STORED as OnceInferred<<DECLARATION as Declaration>::GivenPartitions>>::Is:
        TakesPartitions<PARTITIONS>,
    <STORED as OnceInferred<<DECLARATION as Declaration>::GivenBinds>>::Is: TakesBinds<BINDS>,
    TypedOutputOf<DECLARATION>: MaybeSend + 'a,
    STORED: MaybeSend + 'a,
    K: 'static,
    Pending<'a, STORED, K>: IntoFuture,
{
    type Output = <Pending<'a, STORED, K> as IntoFuture>::Output;
    type IntoFuture = <Pending<'a, STORED, K> as IntoFuture>::IntoFuture;

    fn into_future(self) -> Self::IntoFuture {
        self.pending().into_future()
    }
}
