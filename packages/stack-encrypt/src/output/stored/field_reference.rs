//! [`FieldReference`], one field of a stored record, and
//! [`IntoDeclaration`], the first argument of
//! [`encrypt_with`](crate::KeysetCipher::encrypt_with) and
//! [`decrypt_with`](crate::StackCipher::decrypt_with).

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
/// `DECLARATION` is the declaration of the field alone, a
/// [`FieldAlone`](crate::encrypt::FieldAlone). The field has the context
/// that it has in the whole record. So a value of the field encrypted
/// alone opens as that field of the whole record, and the other way
/// around.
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
pub struct FieldReference<DECLARATION> {
    /// The name of the field in the record.
    name: &'static str,
    /// Builds the declaration of the field alone.
    declaration: fn() -> DECLARATION,
}

impl<DECLARATION> FieldReference<DECLARATION> {
    /// The field `name`, whose declaration alone `declaration` builds.
    ///
    /// The derive calls it. A program names the constant that the derive
    /// writes.
    #[doc(hidden)]
    pub const fn new(name: &'static str, declaration: fn() -> DECLARATION) -> Self {
        Self { name, declaration }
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
/// its declaration.
impl<DECLARATION> Clone for FieldReference<DECLARATION> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DECLARATION> Copy for FieldReference<DECLARATION> {}

impl<DECLARATION> PrivateTrait for FieldReference<DECLARATION> {}

/// A field reference gives the declaration of its field alone.
impl<DECLARATION> IntoDeclaration for FieldReference<DECLARATION>
where
    DECLARATION: Declaration + DeclaredOutput<HNil, HNil>,
{
    type Declaration = DECLARATION;

    fn into_declaration(self) -> DECLARATION {
        (self.declaration)()
    }
}
