//! The traits of a declaration.

mod bind;
mod declaration;
mod encrypt_declaration;
mod encrypt_fold;
mod partition;
mod path;

pub use bind::BindDeclaration;
pub(crate) use declaration::sealed::Sealed;
pub use declaration::Declaration;
pub use encrypt_declaration::EncryptDeclaration;
pub use encrypt_fold::{EncryptFold, WalkError};
pub use partition::PartitionDeclaration;
pub use path::PathDeclaration;
