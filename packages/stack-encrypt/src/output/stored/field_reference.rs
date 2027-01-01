//! [`FieldReference`], one field of a stored record, and
//! [`IntoDeclaration`], the first argument of
//! [`encrypt_with`](crate::KeysetCipher::encrypt_with) and
//! [`decrypt_with`](crate::StackCipher::decrypt_with).

use core::marker::PhantomData;

use crate::__private::PrivateTrait;
use crate::encrypt::{Declaration, DeclaredOutput, Queries};
use crate::op::Operator;
use crate::output::HNil;

/// A declaration with a typed output, or a field reference that builds
/// one. [`encrypt_with`](crate::KeysetCipher::encrypt_with) and
/// [`decrypt_with`](crate::StackCipher::decrypt_with) take one as their
/// first argument.
///
/// Every declaration with a typed output has this trait, and gives
/// itself. A [`FieldReference`] gives the declaration of its field alone.
/// Only this crate implements the trait.
pub trait IntoDeclaration: PrivateTrait {
    /// The declaration that this value gives.
    type Declaration: Declaration + DeclaredOutput<HNil, HNil>;

    /// The declaration that this value gives.
    fn into_declaration(self) -> Self::Declaration;
}

/// A declaration with a typed output gives itself.
impl<DECLARATION> IntoDeclaration for DECLARATION
where
    DECLARATION: Declaration + DeclaredOutput<HNil, HNil>,
{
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
/// `email: Email`.
///
/// A field reference is the first argument of
/// [`encrypt_with`](crate::KeysetCipher::encrypt_with) and
/// [`decrypt_with`](crate::StackCipher::decrypt_with).
/// [`query`](Self::query) gives the declaration of a query of the field.
///
/// A field reference has these limits:
///
/// - The stored type of a field alone has a typed output. So a field with
///   no typed output, such as a JSON tree, has no field reference.
/// - A field alone has no form for the dynamic interface.
/// - A query of a field encrypts into a
///   [`StackCipherText`](crate::StackCipherText), and not into a stored
///   type.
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
/// use stack_encrypt::encrypt::EncryptionDeclaration as _;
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

    /// The declaration of the term that a query of `Op` sends for this
    /// field. It is the query of the field. It has the paths of the record
    /// and the partition of the record. A query has no bind.
    ///
    /// The query encrypts a value into a
    /// [`StackCipherText`](crate::StackCipherText), with
    /// [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt). A
    /// field with no index that answers `Op` does not compile.
    pub fn query<Op>(self) -> <DECLARATION as Queries<Op>>::Query
    where
        Op: Operator,
        DECLARATION: Queries<Op>,
    {
        (self.declaration)().into_query()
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

/// A field reference gives the declaration of its field alone.
impl<DECLARATION, STORED> IntoDeclaration for FieldReference<DECLARATION, STORED>
where
    DECLARATION: Declaration + DeclaredOutput<HNil, HNil>,
{
    type Declaration = DECLARATION;

    fn into_declaration(self) -> DECLARATION {
        (self.declaration)()
    }
}
