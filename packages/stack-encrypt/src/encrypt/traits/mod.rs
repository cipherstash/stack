//! The traits of a declaration.

mod declaration;
mod encryption;
mod fold;

pub use declaration::Declaration;
#[cfg(test)]
pub(crate) use encryption::walk_refusal;
pub use encryption::EncryptionDeclaration;
pub use fold::{EncryptFold, WalkError};
