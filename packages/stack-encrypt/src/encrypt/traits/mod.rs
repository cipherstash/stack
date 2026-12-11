//! The traits of a declaration.

mod declaration;
mod encryption;
mod fold;
mod takes;

pub use declaration::Declaration;
pub use encryption::EncryptionDeclaration;
pub use fold::{EncryptFold, WalkError};
pub use takes::{BindDeclaration, PartitionDeclaration, PathDeclaration};
