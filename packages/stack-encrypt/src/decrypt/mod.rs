//! An encrypted value becomes a plaintext.
//!
//! The [declaration](crate::encrypt) that encrypted a value decrypts it.
//! [`DecryptionDeclaration`] is the trait of a declaration that can decrypt.
//! [`DecryptionDeclaration::decrypt`] is the call:
//!
//! ```
//! use stack_encrypt::decrypt::DecryptionDeclaration as _;
//! use stack_encrypt::encrypt::{ciphertext, Declaration as _};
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
//! | 1 | The value is walked into the declaration's sink | Each adapter adds its component to the outer context |
//! | 2 | Each adapter adds its component to the outer context | Each `ciphertext()` takes its output, reads each label from its outputs, and makes its key request. Each `passthrough()` takes its value in the clear |
//! | 3 | Each `ciphertext()` makes its key request | |
//! | 4 | The keys are requested, as one batch | The keys are requested, as one batch |
//! | 5 | Each `ciphertext()` seals what the walk staged | Each `ciphertext()` opens its output |
//! | 6 | | The opened value is walked into the sink of the type that the caller names |
//!
//! Steps 1 to 3 run when `encrypt` or `decrypt` is called. Nothing is
//! sent then. The other steps run when the returned
//! [`Pending`](crate::Pending) is awaited.
//!
//! | Declaration | What it opens |
//! |---|---|
//! | [`ciphertext()`](crate::encrypt::ciphertext) | The sealed value, under `c` |
//! | [`passthrough()`](crate::encrypt::passthrough) | Nothing. It reads the value in the clear, under `passthrough`, and requests no key |
//! | [`a.path(path)`](crate::encrypt::Declaration::path) | What `a` opens, with `path` as the next component of its context |
//! | [`a.partition(value)`](crate::encrypt::Declaration::partition) | What `a` opens, with `value` as the next component of its context |
//! | [`a.bind(value)`](crate::encrypt::Declaration::bind) | What `a` opens, with `value` as the next component of its context |
//! | [`a.index(i)`](crate::encrypt::Declaration::index) | What `a` opens. The term of `i` is not read, so a value with no term decrypts |
//! | A [record](crate::encrypt::record()) | Each field that the encrypted record has, as its declaration opens it. A field that the encrypted record lacks is not opened, and is not refused. A record whose copies of one label differ is refused with `Error::ContextMismatch`. The result is a map of each opened field under its name |
//! | [`sequence().each(a)`](crate::encrypt::sequence()) | What `a` opens, for each element. The result is a sequence |
//!
//! The value of a [label](crate::context::label()) is in the encrypted
//! value. A `ciphertext()` reads each label from its own outputs. So the
//! caller does not give the value of a label. [`DecryptCall::expect`]
//! says what a label must be. [`any`](crate::decrypt::any()) says that the
//! caller accepts every value of it.
//!
//! A label is refused, before any key is requested, when:
//!
//! - the outputs lack a label that the declaration names;
//! - the label differs from the value in the declaration;
//! - the label differs from what the caller expects;
//! - the label of the path differs from the path of the declaration.
//!
//! In a record, each field with a ciphertext has the labels in its own
//! outputs, and reads them from there.
//!
//! A partition or a bind that is a label of a record is one value for
//! every field. Each ciphertext field stores a copy of it. So the record
//! compares the copies before any key is requested. Two copies with two
//! values are refused with [`Error::ContextMismatch`](crate::Error::ContextMismatch).
//!
//! A labelled partition or bind that one field declares is not compared,
//! because only that field stores it. A record with one ciphertext
//! field has one copy, so a field moved into it is not found. A whole
//! record of another tenant has copies that agree. For a `given` label,
//! only `expect` refuses those two.

mod call;
mod expect;
mod stored_call;
mod traits;
mod typed_call;

pub use call::DecryptCall;
pub use expect::{
    any, AnyValue, Expectation, ExpectedAlready, ExpectsBind, ExpectsPartition, NothingToExpect,
    Without, WithoutLabel,
};

pub use stored_call::StoredDecryptCall;
#[doc(hidden)]
pub use traits::OpenedInto;
pub use traits::{DecryptFold, DecryptionDeclaration, Decrypts};
pub(crate) use traits::{ExpectedOf, WalkOpened};
pub use typed_call::TypedDecryptCall;
