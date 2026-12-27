//! The output of a declaration as types, and the visitor that reads it.
//!
//! The types and traits here are `recipher_aead::output`'s. This module
//! names them for a caller of this crate, and fixes the sealed value of
//! [`Encrypted`] to a [`Ciphertext`] of this crate's [`SealedValue`].
//!
//! - [`Encrypted`] is one sealed value, with its labelled path segments, its
//!   terms, and its labels. Each label is its own type, such as
//!   [`TenantId<u64>`](crate::context::TenantId), in the order of the
//!   declaration. The method `label` of [`Encrypted`] reads one label by
//!   its type.
//! - A [`Visitor`] reads an output and builds a stored value from it. A
//!   visitor is given each label whole, with its [`Label::KEY`] and its
//!   value, and serializes the value itself. A visitor of this crate's
//!   output is a `Visitor<SealedValue>`. It is given the [`SealedValue`]
//!   inside the [`Ciphertext`], without the type of the plaintext, so one
//!   visitor reads the output of any declaration.
//!
//! The value of a label written in Rust has one of three forms: an
//! integer of its own width, text, or bytes. A visitor serializes bytes
//! with `serialize_bytes`, so a binary format stores them as they are.
//!
#![cfg_attr(
    feature = "dynamic",
    doc = "A value read from data, a [`DynamicValue`](crate::dynamic::DynamicValue),
can also be a list of those. A `DynamicValue` serializes a list with
`serialize_seq`. To a format that is not human-readable, such as a frame,
a `DynamicValue` serializes text, bytes, and integers as a value written
in Rust does. To a human-readable format, such as JSON, a `DynamicValue`
serializes only text, a `u64`, a negative `i64`, or a list of those. A
`DynamicValue` refuses any other value there, because JSON would read it
back as another value.

"
)]
//! The terms, the labels, and the path are stored in the clear, beside the
//! sealed value. A label is part of the context of the sealed value, so
//! the value opens only under the labels it was sealed under. A term is
//! not authenticated.
//!
//! When the declaration labels a path segment, decryption compares the
//! stored path with the labelled segments of the declaration, before it
//! requests a key. When the declaration labels no segment, decryption does
//! not read the stored path, so that path is not checked.
//!
//! The method `label` of [`Encrypted`] and a [`Visitor`] read a label as
//! it is stored. Neither checks the label.
//!
//! ```
//! use stack_encrypt::context::TenantId;
//! use stack_encrypt::output::Label;
//!
//! let tenant = TenantId(42u64);
//! assert_eq!(TenantId::<u64>::KEY, "tenant_id", "a tenant should have its key");
//! assert_eq!(tenant.value(), &42, "a tenant of an integer should give the integer");
//! ```
//!
//! # Reading a stored value back
//!
//! A typed output stores its sealed value as a
//! [`Ciphertext<T, SealedValue>`](Ciphertext). A program writes the bytes
//! of the [`SealedValue`], such as to a column of a table. To read them
//! back, [`Ciphertext::try_from`](TryFrom::try_from) takes the bytes and
//! checks them for a value of `T`, without the key. A leaf whose length no
//! value of `T` has is refused there. Decryption then checks the type of
//! the plaintext.
//!
//! ```
//! use stack_encrypt::context::{label, TenantId};
//! use stack_encrypt::decrypt::DecryptionDeclaration as _;
//! use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
//! use stack_encrypt::output::{Ciphertext, Encrypted, HNil, IntoLeaf as _, Path};
//! use stack_encrypt::{segment, SealedValue, StackCipher};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // `with_detected_credentials` reads the credentials from the environment,
//! // or from the profile that `npx stash auth login` writes.
//! # #[cfg(feature = "http")]
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let age = || {
//!     ciphertext()
//!         .of::<i32>()
//!         .path(segment!("age"))
//!         .partition(label(TenantId(42u64)))
//! };
//!
//! let encrypted = age()
//!     .encrypt(37, &cipher.default_keyset())
//!     .typed()
//!     .await?;
//!
//! // Write the sealed value as bytes, as a column stores it.
//! let (ciphertext, _path, HNil, labels) = encrypted.into_parts();
//! let bytes: Vec<u8> = ciphertext.into_leaf().to_bytes();
//!
//! // Read the bytes back as the sealed value of an `i32`.
//! let read = Ciphertext::<i32, SealedValue>::try_from(bytes.as_slice())
//!     .expect("the bytes should be the sealed value of an i32");
//! let stored = Encrypted::from_parts(read, Path::empty(), HNil, labels);
//!
//! let opened: i32 = age().decrypt_typed(stored, &cipher).await?;
//! assert_eq!(opened, 37, "the stored value should open to the sealed age");
//!
//! // No `i64` seals to a leaf as long as the leaf of an `i32`.
//! assert!(
//!     Ciphertext::<i64, SealedValue>::try_from(bytes.as_slice()).is_err(),
//!     "the sealed value of an i32 should be refused as an i64"
//! );
//! # Ok::<(), stack_encrypt::Error>(())
//! # }).unwrap();
//! ```

pub use recipher_aead::output::{
    list, AnyLabel, Ciphertext, Concat, Entry, EntryVisitor, Get, HCons, HList, HNil, IntoLeaf,
    Label, LabelList, Map, MapReader, MaybeTerm, OutputVisitor, OutputsReader, Path, PathError,
    PathSegment, Reader, SegmentError, SequenceReader, Term, TermList, UnderContext,
    UnsupportedShape, Visitor,
};

use crate::SealedValue;

/// One value that a declaration encrypted: its sealed value, its labelled
/// path, its terms, and its labels.
///
/// `T` is the plaintext that the declaration states. The sealed value is a
/// [`Ciphertext<T, SealedValue>`](Ciphertext). A declaration of `ciphertext().of::<i32>()` returns an
/// `Encrypted<i32>`. A declaration that states no plaintext has no typed
/// output.
///
/// `TERMS` and `LABELS` are [`HList!`] types. A declaration of one value
/// with no index has no terms. So its output is
/// `Encrypted<T, HNil, HList![..]>`, with its labels in the order of the
/// declaration.
pub type Encrypted<T, TERMS = HNil, LABELS = HNil> =
    recipher_aead::output::Encrypted<Ciphertext<T, SealedValue>, TERMS, LABELS>;
