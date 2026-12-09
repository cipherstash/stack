//! The traits of a declaration.

mod declaration;
mod encrypt_declaration;
mod encrypt_fold;
mod path;

pub(crate) use declaration::sealed::Sealed;
pub use declaration::Declaration;
pub use encrypt_declaration::EncryptDeclaration;
pub use encrypt_fold::{EncryptFold, WalkError};
pub use path::PathDeclaration;
