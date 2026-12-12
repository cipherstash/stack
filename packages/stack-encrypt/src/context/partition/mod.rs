//! Partitions: the values that split data into groups.
//!
//! A partition is a value that splits data into groups. It is in the
//! context of a ciphertext and in the context of a term. So a value of one
//! group does not decrypt as a value of another group, and the terms of
//! two groups differ.
//!
//! A partition is in a context as a pair of its name and its value, such
//! as `(tenant_id, 42)`. A path is text. So a partition is never read as
//! a path, whatever its value is.
//!
//! # The kinds of partition
//!
//! | Type | Name in a context | The value |
//! |---|---|---|
//! | [`TenantId`] | `tenant_id` | The ID of a tenant |
//!
//! [`partition`](crate::encrypt::Declaration::partition) takes one of
//! these types and nothing else.

mod tenant_id;

#[cfg(feature = "dynamic")]
pub(crate) use tenant_id::tenant_id_value;
pub use tenant_id::TenantId;

use crate::__private::PrivateTrait;
use crate::context::OuterContext;
use crate::{ContextPiece, StackCipherText};

/// What [`partition`](crate::encrypt::Declaration::partition) takes: a
/// [`TenantId`].
///
/// | Value | Example |
/// |---|---|
/// | A tenant ID with a value that is never empty | `TenantId(42u64)`, `TenantId(nonempty!("acme"))` |
/// | A tenant ID that the caller gives at each call | [`given::<TenantId<u64>>()`](crate::context::given()) |
///
/// A value with no name does not compile:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let declaration = ciphertext().path(segment!("users")).partition(42u64);
/// ```
///
/// A [`UniqueId`](crate::context::UniqueId) does not compile.
/// It is different for each value. So no two values would have equal
/// terms. A search would then find nothing:
///
/// ```compile_fail
/// use stack_encrypt::context::UniqueId;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let declaration = ciphertext().path(segment!("users")).partition(UniqueId(42u64));
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be a partition",
    note = "a partition is a `TenantId`: `TenantId(42u64)`, `TenantId(nonempty!(\"acme\"))` or `given::<TenantId<u64>>()`",
    note = "a `UniqueId` is different for each value. As a partition, no two values would have equal terms, so a search would find nothing. Use `.bind(..)` for a `UniqueId`"
)]
pub trait IntoPartition: PrivateTrait + Sized {
    /// The given partitions of a declaration at encryption, when the
    /// declaration inside it has `Inner`. It is `Inner`. When the caller
    /// gives this partition, the type of this partition is before it.
    #[doc(hidden)]
    type Given<Inner>;

    /// The given partitions of a declaration at decryption. It differs from
    /// [`Given`](Self::Given) for a label: the encrypted value has the
    /// value of a label, so the caller does not give it.
    #[doc(hidden)]
    type GivenAtDecryption<Inner>;

    /// The partition as it is in a context, when its value is in the
    /// declaration. It is `None` when the caller gives the value.
    #[doc(hidden)]
    fn into_declared(self) -> Option<ContextPiece<'static>>;

    /// The partition, as it is in a context. A partition that the caller gives
    /// is taken out of `outer`.
    #[doc(hidden)]
    fn into_partition(self, outer: &mut OuterContext) -> ContextPiece<'static> {
        self.into_declared()
            .unwrap_or_else(|| outer.take_given_partition())
    }

    /// The partition at decryption, as it is in a context. A label is read
    /// from `encrypted`. Any other partition is the one of encryption.
    #[doc(hidden)]
    fn into_partition_at_decryption(
        self,
        encrypted: &mut StackCipherText,
        outer: &mut OuterContext,
    ) -> ContextPiece<'static> {
        let _ = encrypted;
        self.into_partition(outer)
    }
}
