//! A plaintext becomes encrypted.
//!
//! A [`Declaration`] says how one value is encrypted, and how it is
//! decrypted. To encrypt, a declaration has two steps ([`EncryptFold`]):
//!
//! 1. **A sink.** The value is walked into it once. The sink stages what
//!    the declaration needs, such as the plaintext to seal. Nothing is
//!    sealed. The sink has no context.
//! 2. **A fold.** [`fold_encrypt`](EncryptFold::fold_encrypt) takes
//!    what the walk staged, the cipher, and the
//!    [`OuterContext`](crate::context::OuterContext). That is the
//!    accumulator of the fold: the parts of the context that the adapters
//!    outside the declaration have added. The fold
//!    makes the key requests, and returns a [`Pending`](crate::Pending). When
//!    the `Pending` is awaited, the keys are requested. The staged value
//!    is then sealed into the outputs.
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
//! | [`a.zip(b)`](Declaration::zip) | [`Zip`] | Both declarations read one walk, under the same outer context. Their outputs are joined |
//!
//! # What the types refuse
//!
//! The type of a declaration says which adapters it takes, and which calls
//! it can make. Each trait below is one of those rules. A declaration that
//! breaks a rule does not compile.
//!
//! | Trait | The declaration | Implemented by |
//! |---|---|---|
//! | [`PathDeclaration`] | Takes a path | [`ciphertext()`], and a declaration with a path |
//! | [`EncryptFold`] | Has the steps of encryption | Every operation and adapter here |
//! | [`DecryptFold`](crate::decrypt::DecryptFold) | Has the step of decryption | [`ciphertext()`], and an adapter over a declaration that has it |
//! | [`EncryptDeclaration`] | Can encrypt: each ciphertext in it has a context | A declaration with a path, and [`passthrough()`] |
//! | [`DecryptDeclaration`](crate::decrypt::DecryptDeclaration) | Can decrypt: it has a ciphertext, and each ciphertext in it has a context | A declaration with a path over a ciphertext |
//!
//! # The outputs
//!
//! Every declaration returns a [`StackCipherText`](crate::StackCipherText):
//! a map of each node under its output key. A record that is described as
//! data has the same outputs under the same keys. So a value has one
//! encrypted form, whichever way it was declared.
//!
//! [`EncryptDeclaration::encrypt`] is the last call of the chain. The call
//! takes the value, and returns a [`Pending`](crate::Pending). Nothing is
//! sent until the `Pending` is awaited.
//!
//! ```
//! use stack_encrypt::encrypt::{ciphertext, EncryptDeclaration as _, PathDeclaration as _};
//! use stack_encrypt::{segment, KeysetCipher, Pending, StackCipherText};
//!
//! // The context of the ciphertext is `(users, email)`.
//! fn seal<'a, K: 'static>(keyset: &'a KeysetCipher<'_, K>) -> Pending<'a, StackCipherText, K> {
//!     ciphertext()
//!         .path(segment!("users"))
//!         .path(segment!("email"))
//!         .encrypt("ada@example.com", keyset)
//! }
//! ```

pub mod adapters;
pub mod operations;
pub(crate) mod outputs;
pub mod traits;

pub use adapters::{Path, Zip};
pub use operations::{ciphertext, passthrough, Ciphertext, Passthrough};
pub use traits::{Declaration, EncryptDeclaration, EncryptFold, PathDeclaration, WalkError};
