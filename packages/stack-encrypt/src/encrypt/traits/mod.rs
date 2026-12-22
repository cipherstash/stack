//! The traits of a declaration.

mod declaration;
mod encryption;
mod encrypts;
mod fold;
mod queries;

pub use declaration::Declaration;
pub(crate) use encryption::walk;
pub use encryption::EncryptionDeclaration;
pub use encrypts::Encrypts;
pub(crate) use encrypts::{stage_any_shape, StageError};
pub use fold::{EncryptFold, WalkError};
pub use queries::Queries;
