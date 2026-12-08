//! The operations: each is a declaration of one output.

mod ciphertext;
mod passthrough;

pub use ciphertext::{ciphertext, Ciphertext};
pub use passthrough::{passthrough, Passthrough};
