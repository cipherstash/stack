//! The [`PartitionDeclaration`] trait.

use crate::context::{AtMostFour, IntoPartition};
use crate::encrypt::adapters::Partition;
use crate::encrypt::Declaration;

/// A declaration that can take a partition.
///
/// A partition is a value that splits data into groups, such as the ID of
/// a tenant. It is a part of the context of a ciphertext and of the
/// context of a term. So a value of one group does not decrypt as a value
/// of another group, and the terms of two groups differ.
///
/// A partition goes after the paths:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, PartitionDeclaration as _, PathDeclaration as _};
/// use stack_encrypt::{nonempty, segment};
///
/// // The context is `((users, email), tenant-a)`.
/// let email = ciphertext()
///     .path(segment!("users"))
///     .path(segment!("email"))
///     .partition(nonempty!("tenant-a"));
/// # let _ = email;
/// ```
///
/// Several partitions are allowed. Their order is the order of the calls,
/// and it changes the context: `((users, a), b)` is not `((users, b), a)`.
///
/// The caller gives at most four partitions. A fifth
/// [`given`](crate::context::given()) partition does not compile. See
/// [`AtMostFour`].
///
/// A path cannot follow a partition:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, PartitionDeclaration as _, PathDeclaration as _};
/// use stack_encrypt::{nonempty, segment};
///
/// let email = ciphertext()
///     .partition(nonempty!("tenant-a"))
///     .path(segment!("users"));
/// ```
///
/// A declaration that keeps the value in the clear has no context, so it
/// takes no partition:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{passthrough, PartitionDeclaration as _};
/// use stack_encrypt::nonempty;
///
/// let id = passthrough().partition(nonempty!("tenant-a"));
/// ```
pub trait PartitionDeclaration: Declaration {
    /// This declaration with `partition` as the next part of its context.
    fn partition<P>(self, partition: P) -> Partition<Self, P>
    where
        P: IntoPartition,
        P::Given<Self::GivenPartitions>: AtMostFour,
    {
        Partition(self, partition)
    }
}
