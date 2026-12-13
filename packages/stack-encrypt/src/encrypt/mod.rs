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
//!    accumulator of the fold: the components of the context that the adapters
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
//! A [`ciphertext()`] also writes one node for each
//! [label](crate::context::label()) of its context, after its own output:
//!
//! | Label | Output key | The node |
//! |---|---|---|
//! | A path, with every segment labelled | `path` | The list of the segments, in the clear |
//! | A labelled [`TenantId`](crate::context::TenantId) | `tenant_id` | The value, in the clear |
//! | A labelled [`UniqueId`](crate::context::UniqueId) | `unique_id` | The value, in the clear |
//!
//! An adapter takes a declaration and returns a small struct. That struct
//! is a declaration too, as an adapter of [`Iterator`] is an iterator.
//!
//! | Adapter | Struct | What it changes |
//! |---|---|---|
//! | [`a.path(path)`](Declaration::path) | [`Path`] | `path` is the next component of the context of `a` |
//! | [`a.partition(tenant)`](Declaration::partition) | [`Partition`] | `tenant` is the next component of the context of `a` |
//! | [`a.bind(id)`](Declaration::bind) | [`Bind`] | `id` is the next component of the context of the ciphertext of `a`. A term is never derived under it |
//! | [`a.zip(b)`](Declaration::zip) | [`Zip`] | Both declarations read one walk, under the same outer context. Their outputs are joined |
//!
//! # The components of a context
//!
//! A context has three kinds of component:
//!
//! | Component | What it is | The value | A ciphertext is under it | A term is derived under it |
//! |---|---|---|---|---|
//! | A path | What the value is | [`segment!`](crate::segment): `users`, then `email` | Yes | Yes |
//! | A partition | A value that splits data into groups | A [`TenantId`](crate::context::TenantId) | Yes | Yes |
//! | A bind | A value that ties one ciphertext to one value | A [`UniqueId`](crate::context::UniqueId) | Yes | No |
//!
//! The components go in one order: one or more paths, then at most one
//! partition, then at most one bind. Each later component is nested after the
//! earlier ones. A ciphertext needs a path.
//!
//! A path is in the context as text. A partition or a bind is in the
//! context as a pair of its name and its value: `(tenant_id, acme)`. So
//! `.path(a).partition(TenantId(t)).bind(UniqueId(u))` gives the context
//! `((a, (tenant_id, t)), (unique_id, u))`.
//!
//! The first component is always a path. So text is always a path. A pair is
//! always a partition or a bind. A value from the caller is never read as
//! a path. A tenant ID is never read as a unique ID.
//!
//! ```
//! use stack_encrypt::context::{TenantId, UniqueId};
//! use stack_encrypt::encrypt::{ciphertext, Declaration as _};
//! use stack_encrypt::{nonempty, segment};
//!
//! // The context is `(((users, email), (tenant_id, acme)), (unique_id, 42))`.
//! let email = ciphertext()
//!     .path(segment!("users"))
//!     .path(segment!("email"))
//!     .partition(TenantId(nonempty!("acme")))
//!     .bind(UniqueId(42u64));
//! # let _ = email;
//! ```
//!
//! # What the types refuse
//!
//! The type of a declaration says which adapters it takes, and which calls
//! it can make. Each trait below is one of those rules. A declaration that
//! breaks a rule does not compile.
//!
//! | Declaration | `.path` | `.partition` | `.bind` | `.zip` |
//! |---|---|---|---|---|
//! | [`ciphertext()`] | Yes | No | No | Yes |
//! | [`passthrough()`] | No | No | No | No |
//! | A declaration with a path | Yes | Yes | Yes | Yes |
//! | A declaration with a partition | No | No | Yes | Yes |
//! | A declaration with a bind | No | No | No | Yes |
//!
//! | Value | `.partition` | `.bind` |
//! |---|---|---|
//! | A [`TenantId`](crate::context::TenantId) | Yes | No |
//! | A [`UniqueId`](crate::context::UniqueId) | No | Yes |
//! | A value with no name, such as `42u64` | No | No |
//!
//! | Trait | The declaration | Implemented by |
//! |---|---|---|
//! | [`PathDeclaration`] | Takes a path | [`ciphertext()`], and a declaration with a path |
//! | [`PartitionDeclaration`] | Takes a partition | A declaration with a path and no later component |
//! | [`PathLabelling`] | Takes a path that is a label, or one that is not | [`ciphertext()`] takes either. A declaration with a path takes the kind of its last segment |
//! | [`BindDeclaration`] | Takes a bind | A declaration with a path, or with a path and a partition |
//! | [`ZipDeclaration`] | Can be a side of a `zip` | Every operation and adapter here but [`passthrough()`] |
//! | [`EncryptFold`] | Has the steps of encryption | Every operation and adapter here |
//! | [`DecryptFold`](crate::decrypt::DecryptFold) | Has the step of decryption | [`ciphertext()`], [`passthrough()`], and an adapter over a declaration that has it |
//! | [`EncryptionDeclaration`] | Can encrypt: each ciphertext in it has a context | A declaration with a path, and [`passthrough()`] |
//! | [`DecryptionDeclaration`](crate::decrypt::DecryptionDeclaration) | Can decrypt: each ciphertext in it has a context | A declaration with a path, and [`passthrough()`] |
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
//! # A component that the caller gives
//!
//! A partition or a bind can change with each call, as the tenant of a
//! request does. [`given`](crate::context::given()) declares such a component by
//! its type. The caller gives the component on the call:
//!
//! ```
//! use stack_encrypt::context::{given, TenantId, UniqueId};
//! use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
//! use stack_encrypt::{segment, KeysetCipher, Pending, StackCipherText};
//!
//! // The context is `((users, (tenant_id, tenant)), (unique_id, id))`.
//! fn seal<'a, K>(
//!     tenant: u64,
//!     id: u128,
//!     keyset: &'a KeysetCipher<'_, K>,
//! ) -> Pending<'a, StackCipherText, K>
//! where
//!     K: 'static,
//! {
//!     ciphertext()
//!         .path(segment!("users"))
//!         .partition(given::<TenantId<u64>>())
//!         .bind(given::<UniqueId<u128>>())
//!         .encrypt("ada@example.com", keyset)
//!         .with_partition(TenantId(tenant))
//!         .with_bind(UniqueId(id))
//!         .pending()
//! }
//! ```
//!
//! | The call | Compiles |
//! |---|---|
//! | Awaited with every given value | Yes |
//! | Awaited with a given value missing | No |
//! | `with_partition` for a declaration with no given partition | No |
//! | A value of another type, or a value with no name | No |
//!
//! ```
//! use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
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

pub use adapters::{
    Bind, BindDeclaration, Partition, PartitionDeclaration, Path, PathDeclaration, PathLabelling,
    Zip, ZipDeclaration,
};
pub use call::EncryptCall;
pub use operations::{ciphertext, passthrough, Ciphertext, Passthrough};
pub use traits::{Declaration, EncryptFold, EncryptionDeclaration, WalkError};
