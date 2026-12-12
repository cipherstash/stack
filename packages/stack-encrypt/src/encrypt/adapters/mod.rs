//! The adapters: each takes a declaration and is a declaration.
//!
//! Each file has one adapter. It also has the trait that is the bound of
//! the adapter's method of [`Declaration`](crate::encrypt::Declaration).
//! The trait says which declarations take the adapter.

mod bind;
mod partition;
mod path;
mod zip;

pub use bind::{Bind, BindDeclaration};
pub use partition::{Partition, PartitionDeclaration};
pub use path::{Path, PathDeclaration, PathLabelling};
pub use zip::{Zip, ZipDeclaration};
