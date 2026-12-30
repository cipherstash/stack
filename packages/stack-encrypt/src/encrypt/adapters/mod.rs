//! The adapters: each takes a declaration and is a declaration.
//!
//! Each file has one adapter. It also has the trait that is the bound of
//! the adapter's method of [`Declaration`](crate::encrypt::Declaration).
//! The trait says which declarations take the adapter.

mod bind;
mod index;
mod partition;
mod path;

pub use bind::{Bind, BindDeclaration};
#[cfg(all(test, feature = "dynamic"))]
pub(crate) use index::tests::{Takes, TakesNot};
#[cfg(feature = "dynamic")]
pub(crate) use index::{plaintext_of_type_with, IndexStatedPlaintext};
#[doc(hidden)]
pub use index::{
    AddIndex, AnswerBeside, Found, FoundIndex, FoundTwice, IndexAnswering, IndexPlaintext,
    JoinAnswer, LastIndexAlone, NoIndex, Nullness, OneIndexForEachOperator, OneOrderIndex,
    TakesEqualityBeside, TakesIndex, TakesValue, TwoIndexes,
};
pub use index::{IndexDeclaration, Indexed, TakesAnIndex};
pub(crate) use index::{IndexPlaintextOf, TakesValueOf};
pub use partition::{Partition, PartitionDeclaration};
pub use path::{Path, PathDeclaration, PathLabelling};
