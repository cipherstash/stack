//! Targets declare operations; the cipher executes them through Vitamin C.
//!
//! The owned API uses [`EncryptTarget`] and [`DecryptSource`] declarations,
//! executed by [`EncryptInto`] and [`DecryptFrom`]. Their `ContextInput`
//! capabilities explicitly allow omission or supply; `Default` does not
//! determine either. [`scalar_ciphertext`] is the first owned operation.
//!
//! A `Vec<S>` of owned plaintexts encrypts into a `Vec<T>` of any owned
//! target, and decrypts back the same way. The collection uses the element
//! target's `ContextInput`. The collection makes one logical batch of key
//! requests. Each element is authenticated on its own.
//!
//! # The owned declarations
//!
//! | Trait | Implemented on | Methods | Plaintext |
//! |---|---|---|---|
//! | [`EncryptTarget<S>`] | An encrypted output or a term | `encryption` (over `&S`), `owned_encryption` (over `S` by value, which by default guards the value and wipes it), and `indexes` | `S: Zeroize` |
//! | [`DecryptSource<P>`] | An encrypted output that can be decrypted | `decryption(self, ContextInput)` | Decrypts to `P: Zeroize` |
//! | [`EncryptInto`] | Every `Zeroize` plaintext | `encrypt_into` and `encrypt_into_with_context` | Consumed and wiped |
//! | [`DecryptFrom`] | Every `Zeroize` plaintext | `decrypt_from` and `decrypt_from_with_context` | Returned to the caller, who must wipe it |
//!
//! The core leaves implement both owned traits, with these context inputs:
//!
//! - [`SealedValue`](crate::SealedValue) takes an [`OptionalContext`](crate::context::OptionalContext). The
//!   empty context is a valid context.
//! - [`StackCipherText`](crate::StackCipherText) and [`Encrypted<Terms>`]
//!   require an [`AeadContext`](crate::context::AeadContext) to decrypt.
//! - The terms require a [`CallerContext`](crate::context::CallerContext) to derive. The terms are
//!   [`EqualityTerm`](crate::index::EqualityTerm),
//!   [`MatchTerms`](crate::index::MatchTerms), and the order terms.
//!
//! Each required context is a [`RequiredContext`](crate::context::RequiredContext). A term implements
//! [`EncryptTarget`] alone, because a term cannot be decrypted.
//!
//! # The declaration of each target
//!
//! Most built-in targets also have a declaration, with a path that the
//! caller gives. It is in the hidden traits `DeclaredTarget` and
//! `DeclaredSource`. The table in `src/target/declared.rs` lists each one.
//! It lists what stays on the older traits too. That is `SealedValue`, a
//! `Vec` of `Option`s, and the JSON targets that read part of a document.
//! Some sources stay too, such as a `Box<str>` for `MatchTerms`.
//!
//! A term converts to the stored value of its index with `From`. A target
//! from a stored value refuses one that its declaration does not store,
//! with [`Error::Input`](crate::Error::Input). Its reason says what is
//! wrong, such as a node that is missing or extra. A term with bytes of
//! another type is an [`Error::Term`](crate::Error::Term) with the cause.
//!
//! # Records
//!
//! `#[derive(EncryptTarget, DecryptSource)]` composes the declarations of
//! the fields.
//!
//! A `struct = User, scope = "users"` record gives each field its context,
//! `("users", "<field>")`, through [`Encryption::under`]. The record's name
//! is the first scope, and the field's name is the next. The record's input
//! is [`DeclaredScopes`](crate::context::DeclaredScopes): the caller passes no context. When the record is
//! a field of another record, that field's context extends each of its own.
//! So the field target's `ContextInput` must implement `From<CallerContext>`:
//!
//! - These inputs implement it: [`OptionalContext`](crate::context::OptionalContext), a [`RequiredContext`](crate::context::RequiredContext)
//!   of a core context, and the [`DeclaredScopes`](crate::context::DeclaredScopes) of a nested record.
//! - These inputs do not: [`NoCallerContext`](crate::context::NoCallerContext) and `RequiredContext<u64>`. A
//!   field whose target takes one of them is a compile error at that field.
//!
//! The borrowed `encryption` of a `struct` record takes each field out of a
//! borrow ([`Encryption::project`]), and clones each passthrough field. Its
//! `owned_encryption` divides the struct between the fields
//! ([`Encryption::split`]). So each `#[stash(passthrough)]` field is moved
//! into the record. Each sealed field is guarded by the owned form of its
//! own target.
//!
//! Decryption opens each field under the same context, and moves the
//! passthrough fields back. A passthrough field is not encrypted and not
//! authenticated.
//!
//! A `plaintext = T` record runs every field over the whole value, under
//! the one context the caller supplies. That context is a
//! [`RequiredContext<CallerContext>`](crate::context::RequiredContext), or a `RequiredContext<AeadContext>`
//! with `context_type = AeadContext`. A `#[stash(context_field)]` record
//! requires the `NonEmpty<T>` it stores. On decrypt the caller may pass that
//! `NonEmpty<T>` again, and the stored value must then equal it.
//!
//! When such a record has one field derived from the plaintext, its
//! `owned_encryption` moves the value into the owned form of that field's
//! target. So a record whose one field is a ciphertext seals the value with
//! no copy. A record with two or more such fields keeps the default owned
//! form: it guards the value, and each field reads it through the borrowed
//! form, which copies it for each field that consumes it.
//!
//! The `DecryptSource` derive also implements [`DecryptField`], which is how
//! a record finds the field that decryption opens. A hand-written target
//! that will be a record field must implement [`Decryptable`] and
//! [`DecryptField`], as well as [`DecryptSource`]. A term cannot be
//! decrypted: it is not `Decryptable`, and its `DecryptField` returns `None`.
//!
//! # Records and context
//!
//! The derives compose each semantic field's declaration. `#[stash(context_field)]`
//! on an identifier of type `T` makes the encryption context `NonEmpty<T>` and
//! stores its inner value. Opening takes the context the caller expects, or none: by default it checks only that the stored identifier is nonempty and opens under it as stored; a `NonEmpty<T>` also requires it to equal the destination the caller names, and a mismatch is refused before any key is retrieved.
//! Record envelope names do not add cryptographic map keys.
//!
//! Generic targets use [`CallerContext`](crate::context::CallerContext) (ciphertext and terms) or [`AeadContext`](crate::context::AeadContext)
//! (ciphertext only; a derived record made only of ciphertexts declares it with
//! `#[stash(context_type = AeadContext)]`). These own Vitamin C's context
//! encodings, preserving their structured descriptor identity. They are
//! constructed from a nonempty context, including a borrowed one — an
//! `AeadContext` from one with the AEAD encoding alone. Records that supply
//! their own field contexts use [`DeclaredContext`](crate::context::DeclaredContext), whose default leaves those
//! contexts unchanged and whose nonempty form extends them.
//!
//! Within one target, every operation runs under the one context the target is
//! handed: the context is a type parameter of [`Encryption`], zipped
//! subtrees must need the same one and receive the same value, and a ciphertext
//! beside a term takes the term's `CallerContext` — of which its own
//! `AeadContext` is the AEAD half — through [`Encryption::accepting`]. A record
//! gives a field a context of its own with [`Encryption::under`] or
//! [`Encryption::extend`], and the caller's context then extends it.
//! [`Encryption::contexts`] shows the result, before any key is requested.
//!
//! # Output adapters
//!
//! An adapter selects a core operation and converts only its completed output.
//! A [`Reader`](crate::sealed::Reader) moves native ciphertext, terms, metadata, and sealed
//! structural markers into a target visitor. It creates no additional generic
//! tree or serialization buffer. The cipher's native tree, pending requests, and
//! the final target's own storage remain normal allocations.
//!
//! ```
//! use stack_encrypt::index::EqualityTerm;
//! use stack_encrypt::target::{self, EncryptTarget};
//! use stack_encrypt::context::{CallerContext, RequiredContext};
//! use stack_encrypt::{Encrypt, EncryptRef, Encryption};
//! use zeroize::Zeroize;
//!
//! /// An equality term, stored as its bytes.
//! struct StoredEquality([u8; 32]);
//!
//! // The term reads the plaintext in place, by reference (`EncryptRef`).
//! impl<S: Encrypt + EncryptRef + Zeroize> EncryptTarget<S> for StoredEquality {
//!     type ContextInput = RequiredContext<CallerContext>;
//!     fn encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput>
//!     where
//!         S: 's,
//!     {
//!         target::equality()
//!             .accepting()
//!             .map(|term: EqualityTerm| Self(term.into_bytes()))
//!     }
//! }
//! ```
//!
//! Ciphertext operations require Vitamin C's `Encrypt`/`Decrypt` on the plaintext;
//! there is no Serde fallback. Terms require only their PRF or ordering capability.
//! New cryptographic operations belong in core; output adapters cannot install an
//! execution callback.
//!
//! Every operation reads the plaintext in place, so a plaintext does not
//! need to be `Clone`. A description is handed the plaintext by reference by
//! default, and the plaintext stays with the caller. In [`Owned`] mode,
//! through [`KeysetCipher::run`](crate::KeysetCipher::run), the description
//! is handed the value, and wipes it once. See [`SourceMode`].
//!
//! # Collections and authentication
//!
//! `Vec<Target>` describes rows that are each encrypted on their own, under
//! the same context: a `Vec<S>` encrypts into a `Vec` of [`EncryptTarget`]s.
//! Encrypting a plaintext `Vec<T>` into `StackCipherText` instead follows
//! Vitamin C's native sequence model, including its authenticated empty
//! field reference. The same distinction applies to `Option<Target>` versus a native
//! encrypted option.
//! Readers preserve marker ciphertext and map keys; changing a key changes the
//! authenticated context when opening. Passthrough metadata and query terms are
//! not presented as AEAD-authenticated values.
mod collections;
mod conversion;
pub(crate) mod core;
mod declared;
pub(crate) mod index;
mod operations;
mod source;

pub(crate) use self::core::open_pending;
pub use conversion::{DecryptFrom, DecryptSource, EncryptInto, EncryptTarget};
#[doc(hidden)]
pub use declared::{
    CallerPath, DeclaredJsonTarget, DeclaredSource, DeclaredTarget, DeclaredTerm, DeclaredTerms,
};
#[doc(hidden)]
pub use index::check_indexes;
pub use index::{
    indexed, At, Encrypted, Equality, Index, IndexSpec, Indexes, Json, Match, Ope, Ore, OreBlock,
    Select, TermSet, Whole,
};
#[cfg(feature = "dynamic")]
pub(crate) use operations::{chosen, inspect};
pub use operations::{
    ciphertext, equality, json_document, json_terms, matching, matching_query, ope, open, ore,
    ore_block, passthrough, scalar_ciphertext, DecryptField, Decryptable, Decryption, Encryption,
};
pub(crate) use source::Held;
pub use source::{Borrowed, ConsumeSource, Owned, Source, SourceMode, WipeSource};
pub use stack_encrypt_derive::{DecryptSource, EncryptTarget};
/// The cleanup trait that every owned plaintext must implement. It is
/// re-exported here so that the derives can name it, even when the caller's
/// crate does not depend on `zeroize`.
pub use zeroize::Zeroize;
