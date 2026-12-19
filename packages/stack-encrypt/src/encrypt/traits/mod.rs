//! The traits of a declaration.

mod declaration;
mod encryption;
mod encrypts;
mod fold;
mod queries;

pub use declaration::Declaration;
pub(crate) use encryption::walk;
#[cfg(test)]
pub(crate) use encryption::walk_refusal;
pub use encryption::EncryptionDeclaration;
pub(crate) use encrypts::stage_any_shape;
pub use encrypts::{EncryptOutput, Encrypts};
pub use fold::{EncryptFold, WalkError};
pub use queries::Queries;
