//! The traits of a declaration.

mod complete;
mod declaration;
mod encrypt_declaration;
mod path;

pub use complete::Complete;
pub(crate) use declaration::sealed::Sealed;
pub use declaration::Declaration;
pub use encrypt_declaration::{EncryptDeclaration, WalkError};
pub use path::PathDeclaration;
