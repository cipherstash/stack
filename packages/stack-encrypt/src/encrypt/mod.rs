//! A plaintext becomes encrypted.
//!
//! A [`Declaration`] says how one value is encrypted. It has two parts:
//!
//! 1. **A sink.** The value is walked into it once. The sink stages what
//!    the declaration needs, such as the plaintext to seal. Nothing is
//!    sealed. The sink has no context.
//! 2. **A finishing step.** It takes what the walk staged, the cipher, and
//!    the [`Contexts`]. It requests the keys, seals the staged value, and
//!    returns the [`Outputs`].
//!
//! An operation is a declaration of one output:
//!
//! | Operation | Output key | The node |
//! |---|---|---|
//! | [`ciphertext()`] | `c` | The sealed value |
//! | [`passthrough()`] | `passthrough` | The value in the clear, not authenticated |
//!
//! An adapter takes a declaration and returns a small struct. That struct
//! is a declaration too, as an adapter of [`Iterator`] is an iterator.
//!
//! | Adapter | Struct | What it changes |
//! |---|---|---|
//! | [`a.path(path)`](PathDeclaration::path) | [`Path`] | `path` is the next part of the context of `a` |
//! | [`a.zip(b)`](Declaration::zip) | [`Zip`] | Both declarations read one walk, under the same contexts. Their outputs are joined |
//!
//! # What the types refuse
//!
//! The type of a declaration says which adapters it takes, and whether it
//! can run. Each trait below is one of those rules. A declaration that
//! breaks a rule does not compile.
//!
//! | Trait | The declaration | Implemented by |
//! |---|---|---|
//! | [`PathDeclaration`] | Takes a path | [`ciphertext()`], and a declaration with a path |
//! | [`Encryptable`] | Can run: each ciphertext in it has a context | A declaration with a path, and [`passthrough()`] |
//!
//! # The outputs
//!
//! Every declaration returns the same type, [`Outputs`]: each node under
//! its output key. A record that is described as data has the same
//! outputs under the same keys. So a value has one encrypted form,
//! whichever way it was declared.
//!
//! [`Encryptable::encrypt`] is the last call of the chain. It takes the
//! value, and returns a [`Pending`](crate::Pending). Nothing is sent until
//! the `Pending` is awaited.
//!
//! ```
//! use stack_encrypt::encrypt::{ciphertext, Encryptable as _, Outputs, PathDeclaration as _};
//! use stack_encrypt::{segment, KeysetCipher, Pending};
//!
//! // The context of the ciphertext is `(users, email)`.
//! fn seal<'a, K: 'static>(keyset: &'a KeysetCipher<'_, K>) -> Pending<'a, Outputs, K> {
//!     ciphertext()
//!         .path(segment!("users"))
//!         .path(segment!("email"))
//!         .encrypt("ada@example.com", keyset)
//! }
//! ```

pub mod adapters;
mod contexts;
pub mod operations;
mod outputs;
mod segment;
pub mod traits;

pub use adapters::{Path, Zip};
pub use contexts::Contexts;
pub use operations::{ciphertext, passthrough, Ciphertext, Passthrough};
pub use outputs::Outputs;
pub use segment::PathSegment;
pub use traits::{Declaration, Encryptable, IntoPath, PathDeclaration, WalkError};
