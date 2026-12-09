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
//! | [`a.partition(value)`](PartitionDeclaration::partition) | [`Partition`] | `value` is the next part of the context of `a` |
//! | [`a.bind(value)`](BindDeclaration::bind) | [`Bind`] | `value` is the next part of the context of the ciphertext of `a`. A term is never derived under it |
//! | [`a.zip(b)`](Declaration::zip) | [`Zip`] | Both declarations read one walk, under the same outer context. Their outputs are joined |
//!
//! # The parts of a context
//!
//! A context has three kinds of part:
//!
//! | Part | What it is | Example | A ciphertext is under it | A term is derived under it |
//! |---|---|---|---|---|
//! | A path | What the value is | `users`, then `email` | Yes | Yes |
//! | A partition | A value that splits data into groups | The ID of a tenant | Yes | Yes |
//! | A bind | A value that ties one ciphertext to one record | The ID of a record | Yes | No |
//!
//! The parts go in one order: the paths, then the partitions, then the
//! binds. Each later part is nested after the earlier ones, so
//! `.path(a).partition(p).bind(r)` gives the context `((a, p), r)`. A
//! ciphertext needs one part of any kind.
//!
//! ```
//! use stack_encrypt::encrypt::{
//!     ciphertext, BindDeclaration as _, PartitionDeclaration as _, PathDeclaration as _,
//! };
//! use stack_encrypt::{nonempty, segment};
//!
//! // The context is `(((users, email), tenant-a), 42)`.
//! let email = ciphertext()
//!     .path(segment!("users"))
//!     .path(segment!("email"))
//!     .partition(nonempty!("tenant-a"))
//!     .bind(42u64);
//! # let _ = email;
//! ```
//!
//! # What the types refuse
//!
//! The type of a declaration says which adapters it takes, and which calls
//! it can make. Each trait below is one of those rules. A declaration that
//! breaks a rule does not compile.
//!
//! | Declaration | `.path` | `.partition` | `.bind` |
//! |---|---|---|---|
//! | [`ciphertext()`] | Yes | Yes | Yes |
//! | [`passthrough()`] | No | No | No |
//! | A declaration with a path | Yes | Yes | Yes |
//! | A declaration with a partition | No | Yes | Yes |
//! | A declaration with a bind | No | No | Yes |
//!
//! | Trait | The declaration | Implemented by |
//! |---|---|---|
//! | [`PathDeclaration`] | Takes a path | [`ciphertext()`], and a declaration with a path |
//! | [`PartitionDeclaration`] | Takes a partition | [`ciphertext()`], and a declaration with a path or a partition |
//! | [`BindDeclaration`] | Takes a bind | [`ciphertext()`], and a declaration with a path, a partition or a bind |
//! | [`EncryptFold`] | Has the steps of encryption | Every operation and adapter here |
//! | [`DecryptFold`](crate::decrypt::DecryptFold) | Has the step of decryption | [`ciphertext()`], and an adapter over a declaration that has it |
//! | [`EncryptionDeclaration`] | Can encrypt: each ciphertext in it has a context | A declaration with a part of a context, and [`passthrough()`] |
//! | [`DecryptionDeclaration`](crate::decrypt::DecryptionDeclaration) | Can decrypt: it has a ciphertext, and each ciphertext in it has a context | A ciphertext with a part of a context |
//!
//! # The outputs
//!
//! Every declaration returns a [`StackCipherText`](crate::StackCipherText):
//! a map of each node under its output key. A record that is described as
//! data has the same outputs under the same keys. So a value has one
//! encrypted form, whichever way it was declared.
//!
//! [`EncryptionDeclaration::encrypt`] is the last call of the chain. The call
//! takes the value, and returns an [`EncryptCall`]. Nothing is sent until
//! the call is awaited. [`EncryptCall::pending`] gives the call as a
//! [`Pending`](crate::Pending), to merge with other calls.
//!
//! # A part that the caller gives
//!
//! A partition or a bind can change with each call, as the tenant of a
//! request does. [`given`](crate::context::given()) declares such a part by
//! its type. The caller gives the value on the call:
//!
//! ```
//! use stack_encrypt::context::given;
//! use stack_encrypt::encrypt::{
//!     ciphertext, BindDeclaration as _, EncryptionDeclaration as _, PartitionDeclaration as _,
//!     PathDeclaration as _,
//! };
//! use stack_encrypt::{segment, KeysetCipher, Pending, StackCipherText};
//!
//! // The context is `((users, tenant), record)`.
//! fn seal<'a, K>(
//!     tenant: u64,
//!     record: u128,
//!     keyset: &'a KeysetCipher<'_, K>,
//! ) -> Pending<'a, StackCipherText, K>
//! where
//!     K: 'static,
//! {
//!     ciphertext()
//!         .path(segment!("users"))
//!         .partition(given::<u64>())
//!         .bind(given::<u128>())
//!         .encrypt("ada@example.com", keyset)
//!         .with_partition(tenant)
//!         .with_bind(record)
//!         .pending()
//! }
//! ```
//!
//! | The call | Compiles |
//! |---|---|
//! | Awaited with every given value | Yes |
//! | Awaited with a given value missing | No |
//! | `with_partition` for a declaration with no given partition | No |
//! | A value of another type, or a tuple of another length | No |
//!
//! Several given parts of one kind take a tuple, in the order of the
//! declaration: `.with_partition((region, tenant))`.
//!
//! ```
//! use stack_encrypt::encrypt::{ciphertext, EncryptionDeclaration as _, PathDeclaration as _};
//! use stack_encrypt::{segment, KeysetCipher, Pending, StackCipherText};
//!
//! // The context of the ciphertext is `(users, email)`.
//! fn seal<'a, K>(keyset: &'a KeysetCipher<'_, K>) -> Pending<'a, StackCipherText, K>
//! where
//!     K: 'static,
//! {
//!     ciphertext()
//!         .path(segment!("users"))
//!         .path(segment!("email"))
//!         .encrypt("ada@example.com", keyset)
//!         .pending()
//! }
//! ```

pub mod adapters;
mod call;
pub mod operations;
pub(crate) mod outputs;
pub mod traits;

pub use adapters::{Bind, Partition, Path, Zip};
pub use call::EncryptCall;
pub use operations::{ciphertext, passthrough, Ciphertext, Passthrough};
pub use traits::{
    BindDeclaration, Declaration, EncryptFold, EncryptionDeclaration, PartitionDeclaration,
    PathDeclaration, WalkError,
};
