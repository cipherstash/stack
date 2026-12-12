//! The traits of a declaration.

mod declaration;
mod encryption;
mod fold;

pub use declaration::Declaration;
pub use encryption::EncryptionDeclaration;
pub use fold::{EncryptFold, WalkError};
