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

#[cfg(feature = "dynamic")]
pub(crate) use unique_id::unique_id_value;
pub use unique_id::UniqueId;

use crate::ContextPiece;
use crate::__private::PrivateTrait;

/// What [`bind`](crate::encrypt::Declaration::bind) takes: a
/// [`UniqueId`].
///
/// | Value | Example |
/// |---|---|
/// | A unique ID with a value that is never empty | `UniqueId(42u64)`, `UniqueId(nonempty!("record-7"))` |
/// | A unique ID that the caller gives at each call | [`given::<UniqueId<u128>>()`](crate::context::given()) |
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
}
