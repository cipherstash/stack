//! The traits of a declaration.

mod bind;
mod declaration;
mod encryption;
mod fold;
mod partition;
mod path;

pub use bind::BindDeclaration;
pub(crate) use declaration::sealed::Sealed;
pub use declaration::Declaration;
pub use encryption::EncryptionDeclaration;
pub use fold::{EncryptFold, WalkError};
pub use partition::PartitionDeclaration;
pub use path::PathDeclaration;
