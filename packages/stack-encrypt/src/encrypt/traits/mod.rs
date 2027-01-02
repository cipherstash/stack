//! The traits of a declaration.

mod declaration;
mod encryption;
mod encrypts;
mod fold;
mod into_declaration;
mod queries;

pub use declaration::Declaration;
pub use encryption::EncryptionDeclaration;
pub use encrypts::Encrypts;
pub(crate) use encrypts::{stage_any_shape, StageError};
pub use fold::{EncryptFold, WalkError};
pub use into_declaration::IntoDeclaration;
pub use queries::Queries;
