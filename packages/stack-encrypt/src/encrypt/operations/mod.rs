//! The declarations that a chain starts with: [`ciphertext()`],
//! [`passthrough()`], and [`sequence()`].
//!
//! A `ciphertext()` and a `passthrough()` are operations: each is a
//! declaration of one output. A `sequence()` writes no output of its own.
//! A `sequence()` gives each element to the declaration that it is given.
//!
//! [`record()`](crate::encrypt::record()) also starts a chain. A record has
//! a module of its own, [`record`](mod@crate::encrypt::record).

mod ciphertext;
mod passthrough;
mod sequence;

pub use ciphertext::{ciphertext, Ciphertext};
pub use passthrough::{passthrough, Passthrough};
pub use sequence::{sequence, Each, Sequence};
