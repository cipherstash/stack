//! The traits of decryption.

mod decryption;
mod decrypts;
mod fold;

pub use decryption::DecryptionDeclaration;
pub(crate) use decryption::ExpectedOf;
pub use decrypts::Decrypts;
pub use decrypts::OpenedInto;
pub(crate) use decrypts::WalkOpened;
pub use fold::DecryptFold;
