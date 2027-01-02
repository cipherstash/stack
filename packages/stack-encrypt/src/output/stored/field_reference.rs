//! [`FieldReference`], one field of a stored record, and its query,
//! [`FieldQuery`]. [`IntoDeclaration`], the first argument of
//! [`encrypt_with`](crate::KeysetCipher::encrypt_with) and
//! [`decrypt_with`](crate::StackCipher::decrypt_with).

use core::marker::PhantomData;

use crate::__private::PrivateTrait;
use crate::encrypt::{
    Declaration, DeclaredOutput, EncryptCall, EncryptionDeclaration, Encrypts, Queries,
};
use crate::field_reference::QueryInput;
use crate::op::Operator;
use crate::output::stored::{DeclaredQuery, Satisfies};
use crate::output::{HNil, NoCiphertext};
use crate::{KeysetCipher, SealedValue};

/// The first argument of [`encrypt_with`](crate::KeysetCipher::encrypt_with)
/// and [`decrypt_with`](crate::StackCipher::decrypt_with), for the stored
/// type `STORED` and the plaintext `PLAINTEXT`: the declaration that the
/// call folds, and the leaf of its output.
///
/// A value and a query build their stored type in different ways. So the
/// declaration can depend on the stored type, and this trait takes it as a
/// parameter. A query struct has one declaration for each plaintext of its
/// query. So the declaration can depend on the plaintext too.
/// `PLAINTEXT` is the value that `encrypt_with` takes, or the plaintext
/// that `decrypt_with` gives.
///
/// | First argument | Declaration | Leaf |
/// |---|---|---|
/// | A declaration with a typed output | Itself, for every stored type and plaintext | [`SealedValue`] |
/// | A [`FieldReference`] | The declaration of its field alone, for every stored type and plaintext | [`SealedValue`] |
/// | The query of a field reference, [`FieldQuery`] | The declaration that the query struct `STORED` states for the owned type of `PLAINTEXT` ([`DeclaredQuery`]) | [`NoCiphertext`] |
///
/// For a query, the stored type of the field names the query struct of
/// the operator ([`Satisfies`]). So the compiler finds `STORED` from the
/// one impl of `Satisfies`, with no type on the `let`. `decrypt_with`
/// takes a first argument with the leaf [`SealedValue`] only.
///
/// Only this crate implements the trait.
#[diagnostic::on_unimplemented(
    message = "the first argument of this call has no declaration for the plaintext of this call",
    label = "a declaration with a typed output, a field reference, or the query of a field reference",
    note = "the stored type of a field names the query struct of an operator, with an impl of `Satisfies`",
    note = "a query struct states each plaintext of its query, with an impl of `DeclaredQuery`: a borrow, such as a `&str`, takes the impl of its owned type"
)]
pub trait IntoDeclaration<STORED, PLAINTEXT>: PrivateTrait {
    /// The leaf of the typed output: the sealed value, or no ciphertext.
    type Leaf;

    /// The declaration that the call folds for `STORED`.
    type Declaration: Declaration + DeclaredOutput<HNil, HNil>;

    /// The declaration that the call folds for `STORED`.
    fn into_declaration(self) -> Self::Declaration;
}

/// A declaration with a typed output gives itself, for any stored type
/// that its output builds. Its output has a sealed value.
impl<DECLARATION, STORED, PLAINTEXT> IntoDeclaration<STORED, PLAINTEXT> for DECLARATION
where
    DECLARATION: Declaration + DeclaredOutput<HNil, HNil>,
{
    type Leaf = SealedValue;
    type Declaration = DECLARATION;

    fn into_declaration(self) -> DECLARATION {
        self
    }
}

/// One encrypted field of a stored record, as the record states it.
///
/// `#[derive(EncryptTarget)]` on a stored record writes one constant of
/// this type for each encrypted field, such as `EncryptedUser::EMAIL` for
/// the field `email`. The constant has the visibility of the field. A
/// passthrough field has no constant: it has no context.
///
/// `DECLARATION` is the declaration of the field alone, an
/// [`OnlyField`](crate::encrypt::OnlyField). The field has the context
/// that it has in the whole record. So a value of the field encrypted
/// alone opens as that field of the whole record, and the other way
/// around.
///
/// `STORED` is the stored type of the field, such as `Email` for the field
/// `email: Email`. A query of the field finds its query struct from it
/// ([`Satisfies`]).
///
/// A field reference is the first argument of
/// [`encrypt_with`](crate::KeysetCipher::encrypt_with) and
/// [`decrypt_with`](crate::StackCipher::decrypt_with).
/// [`query`](Self::query) gives the query of the field, a
/// [`FieldQuery`]. The query is a first argument of `encrypt_with` too.
/// The call then encrypts into the query struct that `STORED` satisfies
/// for the operator ([`Satisfies`]).
///
/// A field reference has these limits:
///
/// - The stored type of a field alone has a typed output. So a field with
///   no typed output, such as a JSON tree, has no field reference.
/// - A field alone has no form for the dynamic interface.
/// - A record reads a value from a field, such as the ID in
///   `bind(UniqueId<u64> = field(id))`. A field alone takes that value
///   from the caller, with `with_bind` or `with_partition`.
/// - A struct cannot define a constant with the name of an encrypted
///   field, such as `EMAIL` for the field `email`: the derive defines it.
///
/// The field reference of [`crate::FieldReference`] is a field of a record
/// target, for a query. This one is a field of a stored record.
///
/// Here the program finds the users of the tenant 42 with an email. The
/// query of the email derives the term that the stored record of each
/// user stores for its email.
///
/// ```
/// use stack_encrypt::context::{TenantId, UniqueId};
/// use stack_encrypt::index::EqualityTerm;
/// use stack_encrypt::output::stored::TranscodeError;
/// use stack_encrypt::output::Path;
/// use stack_encrypt::target::EncryptTarget;
/// use stack_encrypt::{op, Decrypt, Encrypt, SealedValue, StackCipher, StackCipherText};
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
/// assert_eq!(EncryptedUser::EMAIL.name(), "email");
///
/// // A query has no bind. It takes the tenant, as the record does.
/// let query: StackCipherText = EncryptedUser::EMAIL
///     .query::<op::Eq>()
///     .encrypt("ada@example.com", &cipher.default_keyset())
///     .with_partition(TenantId(42u64))
///     .await?;
/// # drop(query);
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
pub struct FieldReference<DECLARATION, STORED> {
    /// The name of the field in the record.
    name: &'static str,
    /// Builds the declaration of the field alone.
    declaration: fn() -> DECLARATION,
    /// The stored type of the field.
    stored: PhantomData<fn() -> STORED>,
}

impl<DECLARATION, STORED> FieldReference<DECLARATION, STORED> {
    /// The field `name`, whose declaration alone `declaration` builds.
    ///
    /// The derive calls it. A program names the constant that the derive
    /// writes.
    #[doc(hidden)]
    pub const fn new(name: &'static str, declaration: fn() -> DECLARATION) -> Self {
        Self {
            name,
            declaration,
            stored: PhantomData,
        }
    }

    /// The name of the field in the record, such as `"email"`.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The query of `Op` of this field. It has the paths of the record and
    /// the partition of the record. A query has no bind.
    ///
    /// [`encrypt_with`](crate::KeysetCipher::encrypt_with) encrypts a value
    /// into the query struct that the stored type of the field satisfies
    /// for `Op` ([`Satisfies`]). [`FieldQuery::encrypt`] encrypts it into
    /// a [`StackCipherText`](crate::StackCipherText). A field with no index
    /// that answers `Op` does not compile.
    pub fn query<Op>(self) -> FieldQuery<DECLARATION, STORED, Op>
    where
        Op: Operator,
        DECLARATION: Queries<Op>,
    {
        FieldQuery {
            field: (self.declaration)(),
            operator: PhantomData,
        }
    }
}

/// A field reference is a constant. So it is `Copy`, whatever the type of
/// its declaration and of its stored type.
impl<DECLARATION, STORED> Clone for FieldReference<DECLARATION, STORED> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DECLARATION, STORED> Copy for FieldReference<DECLARATION, STORED> {}

impl<DECLARATION, STORED> PrivateTrait for FieldReference<DECLARATION, STORED> {}

/// A field reference gives the declaration of its field alone, for any
/// stored type that its output builds. Its output has a sealed value.
impl<DECLARATION, S, STORED, PLAINTEXT> IntoDeclaration<STORED, PLAINTEXT>
    for FieldReference<DECLARATION, S>
where
    DECLARATION: Declaration + DeclaredOutput<HNil, HNil>,
{
    type Leaf = SealedValue;
    type Declaration = DECLARATION;

    fn into_declaration(self) -> DECLARATION {
        (self.declaration)()
    }
}

/// The query of the operator `OP` of one field of a stored record.
/// [`FieldReference::query`] returns it.
///
/// `DECLARATION` is the declaration of the field alone. `STORED` is the
/// stored type of the field. It is the query of a field, and not the query
/// of its declaration, so it keeps the stored type of the field.
///
/// A query encrypts a value in two ways:
///
/// - [`encrypt_with`](crate::KeysetCipher::encrypt_with) encrypts it into
///   the query struct that `STORED` satisfies for `OP` ([`Satisfies`]).
///   The query struct states the plaintext of its query, and which terms
///   the query derives ([`DeclaredQuery`]). A value of a plaintext that
///   the query struct does not state does not compile.
/// - [`encrypt`](Self::encrypt) encrypts it into a
///   [`StackCipherText`](crate::StackCipherText), with the term of the
///   index that answers `OP`.
///
/// A query is not a declaration. So it goes into no call but these two.
///
/// [`stack_encrypt::field_reference::FieldQuery`](crate::field_reference::FieldQuery)
/// is another type. It is the field query of the older interface.
pub struct FieldQuery<DECLARATION, STORED, OP> {
    /// The declaration of the field alone.
    field: DECLARATION,
    /// The stored type of the field, and the operator.
    operator: PhantomData<fn() -> (STORED, OP)>,
}

impl<DECLARATION, STORED, OP> PrivateTrait for FieldQuery<DECLARATION, STORED, OP> {}

impl<DECLARATION, STORED, OP> FieldQuery<DECLARATION, STORED, OP>
where
    OP: Operator,
    DECLARATION: Queries<OP>,
{
    /// Encrypts `value` under the query of the field for `OP`, into a
    /// [`StackCipherText`](crate::StackCipherText).
    ///
    /// It is [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) of
    /// the query of the declaration of the field. So
    /// [`typed`](EncryptCall::typed) gives the
    /// [`EncryptedQuery`](crate::output::EncryptedQuery) of the query.
    pub fn encrypt<'a, V, K>(
        self,
        value: V,
        cipher: &'a KeysetCipher<'_, K>,
    ) -> EncryptCall<'a, DECLARATION::Query, K, DECLARATION::GivenPartitions, ()>
    where
        DECLARATION::Query: EncryptionDeclaration + Encrypts<V>,
        K: 'static,
    {
        self.field.into_query().encrypt(value, cipher)
    }
}

/// A query encrypts a `V` into the query struct `OUT` that the stored type
/// of the field satisfies for `OP`. The query struct states the
/// declaration of its query for the owned type of `V`, from the
/// declaration of the field. So `OUT` states the plaintext of the query,
/// and `V` picks the impl.
impl<DECLARATION, STORED, OP, OUT, V> IntoDeclaration<OUT, V>
    for FieldQuery<DECLARATION, STORED, OP>
where
    OP: Operator,
    DECLARATION: Queries<OP>,
    V: QueryInput,
    STORED: Satisfies<OP, OUT>,
    OUT: DeclaredQuery<DECLARATION, OP, V::Value>,
{
    type Leaf = NoCiphertext;
    type Declaration = <OUT as DeclaredQuery<DECLARATION, OP, V::Value>>::Declaration;

    fn into_declaration(self) -> OUT::Declaration {
        <OUT as DeclaredQuery<DECLARATION, OP, V::Value>>::declaration(self.field)
    }
}
