//! Binds: the values that tie one ciphertext to one value.
//!
//! A bind is a value that ties one ciphertext to one value. It is in the
//! context of a ciphertext only. A term is never derived under a bind, so
//! a search finds the value whatever its bind is.
//!
//! A bind is in a context as a pair of its name and its value, such as
//! `(unique_id, 42)`. A path is text. So a bind is never read as a path,
//! whatever its value is.
//!
//! # The kinds of bind
//!
//! | Type | Name in a context | The value |
//! |---|---|---|
//! | [`UniqueId`] | `unique_id` | An ID that is different for each value |
//!
//! [`bind`](crate::encrypt::Declaration::bind) takes one of
//! these types and nothing else.

mod unique_id;

#[cfg(all(feature = "dynamic", feature = "test-support"))]
pub(crate) use unique_id::unique_id_value;
pub use unique_id::UniqueId;
pub(crate) use unique_id::UNIQUE_ID;

use crate::__private::PrivateTrait;
use crate::context::FieldValues;
use crate::{ContextPiece, Error};

/// What [`bind`](crate::encrypt::Declaration::bind) takes: a
/// [`UniqueId`].
///
/// | Value | Example |
/// |---|---|
/// | A unique ID with a value that is never empty | `UniqueId(42u64)`, `UniqueId(nonempty!("record-7"))` |
/// | A unique ID that the caller gives at each call | [`given::<UniqueId<u128>>()`](crate::context::given()) |
/// | A unique ID that a record reads from one of its passthrough fields | [`from_field::<UniqueId<u64>>("id")`](crate::context::from_field()) |
///
/// A value read from a field goes on a record only. The caller gives no
/// value for it, at encryption or at decryption.
///
/// A value with no name does not compile:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let declaration = ciphertext().path(segment!("users")).bind(42u64);
/// ```
///
/// A [`TenantId`](crate::context::TenantId) does not compile.
/// A bind is not in the context of a term. So the terms of two tenants
/// would be the same:
///
/// ```compile_fail
/// use stack_encrypt::context::TenantId;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let declaration = ciphertext().path(segment!("users")).bind(TenantId(42u64));
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be a bind",
    note = "a bind is a `UniqueId`: `UniqueId(42u64)`, `UniqueId(nonempty!(\"record-7\"))` or `given::<UniqueId<u128>>()`",
    note = "a `TenantId` splits data into groups. As a bind, it would not be in the context of a term, so the terms of two tenants would be the same. Use `.partition(..)` for a `TenantId`"
)]
pub trait IntoBind: PrivateTrait + Sized {
    /// The given binds of a declaration at encryption, when the
    /// declaration inside it has `Inner`. It is `Inner`. When the caller
    /// gives this bind, the type of this bind is before it.
    #[doc(hidden)]
    type Given<Inner>;

    /// Where the value of this bind comes from: [`ReadFromAField`] when a
    /// record reads it from one of its fields, and [`NotReadFromAField`]
    /// otherwise. [`PartOf`] says which declarations take each.
    ///
    /// [`ReadFromAField`]: crate::context::ReadFromAField
    /// [`NotReadFromAField`]: crate::context::NotReadFromAField
    /// [`PartOf`]: crate::context::PartOf
    #[doc(hidden)]
    type Source;

    /// The given binds of a declaration at decryption. It differs from
    /// [`Given`](Self::Given) for a label: the encrypted value has the
    /// value of a label, so the caller does not give it.
    #[doc(hidden)]
    type GivenAtDecryption<Inner>;

    /// The bind as it is in a context, when its value is in the
    /// declaration. It is `None` when the caller gives the value.
    #[doc(hidden)]
    fn into_declared(self) -> Option<ContextPiece<'static>>;

    /// The key of the label of this bind, when it is a label.
    #[doc(hidden)]
    fn label(&self) -> Option<&'static str> {
        None
    }

    /// The bind as it is in a context, with the value of a field from
    /// `fields`. It is `None` when the value is not read from a field.
    ///
    /// # Errors
    ///
    /// The refusal of the value of the field, as
    /// [`from_field`](crate::context::from_field()) lists them.
    #[doc(hidden)]
    fn read_from(&self, _: &FieldValues<'_>) -> Result<Option<ContextPiece<'static>>, Error> {
        Ok(None)
    }

    /// The name of the kind of this bind when the caller gives the value.
    /// A declaration written as data has it in the place of the value.
    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    #[doc(hidden)]
    fn given_name(&self) -> Option<&'static str> {
        None
    }

    /// The field that a record reads this bind from, and the Rust type of the
    /// value. It is `None` when the value is not read from a field. A
    /// declaration written as data has the name of the field in the place of
    /// the value.
    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    #[doc(hidden)]
    fn field_to_read(&self) -> Option<(&'static str, core::any::TypeId)> {
        None
    }
}
