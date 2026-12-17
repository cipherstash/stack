//! Three of the four operations: [`ciphertext()`], [`passthrough()`], and
//! [`sequence()`].
//!
//! An operation starts a declaration. A `ciphertext()` and a
//! `passthrough()` each write one output. A `sequence()` writes no output
//! of its own. A `sequence()` gives each element to the declaration that it
//! is given.
//!
//! [`record()`](crate::encrypt::record()) is the fourth operation. A record
//! has a module of its own, [`record`](mod@crate::encrypt::record).

mod ciphertext;
mod passthrough;
mod sequence;

pub use ciphertext::{ciphertext, Ciphertext};
pub use passthrough::{passthrough, Passthrough};
pub use sequence::{sequence, Each, Sequence};
