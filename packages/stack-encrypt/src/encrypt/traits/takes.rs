//! The traits that say which declarations take a path, a partition or a
//! bind.
//!
//! Each trait is the bound of one method of [`Declaration`]. A
//! declaration that does not have the trait does not compile with that
//! method, and the text of the trait is what the compiler says.

use crate::encrypt::Declaration;

/// A declaration that takes a path, with [`path`](Declaration::path):
/// [`ciphertext()`](crate::encrypt::ciphertext), and a declaration whose
/// last call was a path.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take a path",
    note = "the paths go first: before the partition and before the bind",
    note = "a value in the clear takes no path"
)]
pub trait PathDeclaration: Declaration {}

/// A declaration that takes a partition, with
/// [`partition`](Declaration::partition): a declaration whose last call
/// was a path.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take a partition",
    note = "a partition goes after a path and before a bind: `ciphertext().path(..).partition(..)`",
    note = "a declaration takes one partition, and a value in the clear takes none"
)]
pub trait PartitionDeclaration: Declaration {}

/// A declaration that takes a bind, with [`bind`](Declaration::bind): a
/// declaration whose last call was a path or a partition.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take a bind",
    note = "a bind goes after a path, and after the partition if there is one: `ciphertext().path(..).bind(..)`",
    note = "a declaration takes one bind, and a value in the clear takes none"
)]
pub trait BindDeclaration: Declaration {}
