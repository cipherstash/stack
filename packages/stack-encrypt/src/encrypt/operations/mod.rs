//! The operations: [`ciphertext()`], [`passthrough()`], [`sequence()`],
//! and the equality index, [`equality()`]. The query of an index,
//! [`IndexQuery`], is an operation too: a declaration's
//! [`query`](crate::encrypt::Declaration::query) returns it.
//!
//! An operation starts a declaration. A `ciphertext()`, a
//! `passthrough()`, and an `equality()` each write one output. A
//! `sequence()` writes no output of its own. A `sequence()` gives each
//! element to the declaration that it is given.
//!
//! [`record()`](crate::encrypt::record()) is an operation too. A record
//! has a module of its own, [`record`](mod@crate::encrypt::record).

mod ciphertext;
mod equality;
mod passthrough;
mod query;
mod sequence;

pub(crate) use ciphertext::not_a_scalar;
pub use ciphertext::{ciphertext, Ciphertext};
pub use equality::equality;
pub use passthrough::{passthrough, Passthrough};
pub use query::IndexQuery;
pub use sequence::{sequence, Each, ElementDeclaration, Sequence};
