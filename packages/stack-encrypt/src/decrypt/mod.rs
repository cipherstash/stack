//! An encrypted value becomes a plaintext.
//!
//! The [declaration](crate::encrypt) that encrypted a value decrypts it.
//! [`DecryptionDeclaration`] is the trait of a declaration that can decrypt.
//! [`DecryptionDeclaration::decrypt`] is the call:
//!
//! ```
//! use stack_encrypt::decrypt::DecryptionDeclaration as _;
//! use stack_encrypt::encrypt::{ciphertext, PathDeclaration as _};
//! use stack_encrypt::{segment, Pending, StackCipher, StackCipherText};
//!
//! // The context of the ciphertext is `(users, email)`.
//! fn open<K>(encrypted: StackCipherText, cipher: &StackCipher<K>) -> Pending<'_, String, K> {
//!     ciphertext()
//!         .path(segment!("users"))
//!         .path(segment!("email"))
//!         .decrypt(encrypted, cipher)
//!         .pending()
//! }
//! ```
//!
//! Decryption runs the steps of encryption in the other order:
//!
//! | | Encryption | Decryption |
//! |---|---|---|
//! | 1 | The value is walked into the declaration's sink | Each adapter adds its part to the outer context |
//! | 2 | Each adapter adds its part to the outer context | Each operation takes its output, and makes its key requests |
//! | 3 | Each operation makes its key requests | |
//! | 4 | The keys are requested, as one batch | The keys are requested, as one batch |
//! | 5 | Each operation seals what the walk staged | Each operation opens its output |
//! | 6 | | The opened value is walked into the sink of the type that the caller names |
//!
//! Steps 1 to 3 run when `encrypt` or `decrypt` is called. Nothing is
//! sent then. The other steps run when the returned
//! [`Pending`](crate::Pending) is awaited.
//!
//! | Declaration | What it opens |
//! |---|---|
//! | [`ciphertext()`](crate::encrypt::ciphertext) | The sealed value, under `c` |
//! | [`passthrough()`](crate::encrypt::passthrough) | Nothing: it does not decrypt |
//! | [`a.path(path)`](crate::encrypt::PathDeclaration::path) | What `a` opens, with `path` as the next part of its context |
//! | [`a.partition(value)`](crate::encrypt::PartitionDeclaration::partition) | What `a` opens, with `value` as the next part of its context |
//! | [`a.bind(value)`](crate::encrypt::BindDeclaration::bind) | What `a` opens, with `value` as the next part of its context |
//! | [`a.zip(b)`](crate::encrypt::Declaration::zip) | What `a` opens. `b` is not opened |

mod call;
mod traits;

pub use call::DecryptCall;

pub use traits::{DecryptFold, DecryptionDeclaration};
