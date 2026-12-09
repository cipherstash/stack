//! The traits of a declaration.

mod declaration;
mod encryptable;
mod path;

pub use declaration::{Declaration, WalkError};
pub use encryptable::Encryptable;
pub use path::PathDeclaration;
