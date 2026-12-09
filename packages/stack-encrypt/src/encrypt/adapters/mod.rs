//! The adapters: each takes a declaration and is a declaration.

mod bind;
mod partition;
mod path;
mod zip;

pub use bind::Bind;
pub use partition::Partition;
pub use path::Path;
pub use zip::Zip;
