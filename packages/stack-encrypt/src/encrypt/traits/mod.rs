//! The traits of a declaration.

mod declaration;
mod encryptable;
pub(crate) mod path;

pub use declaration::{Declaration, WalkError};
pub use encryptable::Encryptable;
pub use path::{IntoPath, PathDeclaration};
