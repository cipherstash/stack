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
//! - Each index of the declaration adds its term, as its own type, in the
//!   order of the declaration: [`EqualityTerm`](crate::index::EqualityTerm),
//!   [`MatchTerms`](crate::index::MatchTerms),
//!   [`OreTerm`](crate::index::OreTerm), [`OpeTerm`](crate::index::OpeTerm),
//!   or [`OreBlockTerm`](crate::index::OreBlockTerm).
//!   The method `term` of [`Encrypted`] reads one term by its type.
//! - An order index or the match index derives no term for a null. So its
//!   item follows the stated plaintext. Under `of::<Option<u32>>()`, the
//!   item of an order index is `Option<OreTerm<u32>>`, and a null gives
//!   `None`. The tree of the same value stores no term for it. Under
//!   `of::<u32>()`, the item is `OreTerm<u32>`, and the declaration takes
//!   no null. The equality index derives a term for a null too, so its
//!   item is the term under both.
//! - A [`Visitor`] reads an output and builds a stored value from it. A
//!   visitor is given each label whole, with its [`Label::KEY`] and its
//!   value, and serializes the value itself. A visitor of this crate's
//!   output is a `Visitor<SealedValue>`. It is given the [`SealedValue`]
//!   inside the [`Ciphertext`], without the type of the plaintext, so one
//!   visitor reads the output of any declaration.
//! - A visitor is given each term with a generic type. The visitor gets
//!   the real type with [`Term::downcast`], to the kind that it stores.
//!   The term of an order index has the type of its plaintext, such as
//!   `OreTerm<u32>`, so the visitor names that type too. A visitor is
//!   given a term only when there is one: `None` gives it nothing.
//! - A passthrough that states its plaintext, such as
//!   `passthrough().of::<u64>()`, gives a [`Passthrough<u64>`](Passthrough):
//!   the value in the clear, as its own type. A visitor is given the
//!   `u64` through [`Visitor::passthrough`]. It is not encrypted, and nothing
//!   authenticates it.
//! - [`EncryptedTerms`] is one value with no ciphertext of its own, with its
//!   labelled path segments, its terms, and its labels. A
//!   [`json_tree()`](crate::encrypt::json_tree()) that states its document
//!   gives one: its one term is the stored tree, a
//!   [`JsonDocument`](crate::index::json::JsonDocument). [`Encrypted`] and
//!   [`EncryptedTerms`] are two aliases of the one `Encrypted` type of
//!   `recipher-aead`.
//! - The query of an index gives an [`EncryptedQuery`]: the labelled path, and
//!   the term of the query as its own type. A query output has no
//!   ciphertext and no label. A visitor of a query output is a `Visitor<NoCiphertext>`. A
//!   query of `op::Between` gives one [`RangeQuery`](crate::index::RangeQuery)
//!   of the terms of its two bounds.
//!
//! The value of a label of a static declaration has one of three forms: an
//! integer of its own width, text, or bytes. A visitor serializes bytes
//! with `serialize_bytes`, so a binary format stores them as they are.
//!
#![cfg_attr(
    feature = "dynamic",
    doc = "A value read from data, a [`DynamicValue`](crate::dynamic::DynamicValue),
can also be a list of those. A `DynamicValue` serializes a list with
`serialize_seq`. To a format that is not human-readable, such as a frame,
a `DynamicValue` serializes text, bytes, and integers as the value of a
static declaration does. To a human-readable format, such as JSON, a `DynamicValue`
serializes only text, a `u64`, a negative `i64`, or a list of those. A
`DynamicValue` refuses any other value there, because JSON would read it
back as another value.

"
)]
//! The labels and the path are stored in the clear, beside the sealed
//! value. A label is part of the context of the sealed value, so the value
//! opens only under the labels it was sealed under.
//!
//! A term is stored beside the labels and the path. A term is not
//! authenticated as a whole. A term can have sealed parts of its own: each
//! entry of the stored tree of a JSON document has a ciphertext. The engine authenticates each of those
//! parts when it opens it.
//!
//! When the declaration labels a path segment, decryption compares the
//! stored path with the labelled segments of the declaration, before it
//! requests a key. When the declaration labels no segment, decryption
//! refuses a stored path that is not empty, before it requests a key.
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
//! [`DeserializeLabel`] reads a [`TenantId`](crate::context::TenantId) or
//! a [`UniqueId`](crate::context::UniqueId) back from the form that a
//! visitor stored its value in, such as the JSON number `42`. An integer
//! reads back from any integer of the format in its range. Text reads
//! back as a `NonEmpty<String>`, and bytes as a `NonEmpty<Vec<u8>>`. A
//! label of borrowed text, such as a `NonEmpty<&str>`, does not read
//! back: declare it as a `NonEmpty<String>`.
//!
//! ```
//! use stack_encrypt::context::TenantId;
//! use stack_encrypt::output::{DeserializeLabel, Label};
//!
//! let stored = serde_json::to_value(TenantId(42u64).value())?;
//! assert_eq!(stored, serde_json::json!(42), "the tenant should be stored as the number");
//!
//! let tenant = TenantId::<u64>::deserialize_label(&stored)?;
//! assert_eq!(tenant, TenantId(42), "the tenant should read back");
//!
//! let text = serde_json::json!("acme");
//! assert!(
//!     TenantId::<u64>::deserialize_label(&text).is_err(),
//!     "text should not read back as a tenant of a u64"
//! );
//! # Ok::<(), serde_json::Error>(())
//! ```
//!
//! A declaration with two indexes lists two terms. The caller reads each
//! one by its type. The plaintext can be null, so the order term is an
//! `Option`:
//!
//! ```
//! use stack_encrypt::context::{label, TenantId};
//! use stack_encrypt::encrypt::{ciphertext, equality, ore, Declaration as _, EncryptionDeclaration as _};
//! use stack_encrypt::index::{EqualityTerm, OreTerm};
//! use stack_encrypt::output::{Encrypted, HList};
//! use stack_encrypt::{segment, StackCipher};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // `with_detected_credentials` reads the credentials from the environment,
//! // or from the profile that `npx stash auth login` writes.
//! # #[cfg(feature = "http")]
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let keyset = cipher.default_keyset();
//!
//! // The type names the plaintext, then the terms in the order of the
//! // indexes, then the labels.
//! type Email = Encrypted<
//!     Option<String>,
//!     HList![EqualityTerm, Option<OreTerm<String>>],
//!     HList![TenantId<u64>],
//! >;
//!
//! let encrypted: Email = ciphertext()
//!     .of::<Option<String>>()
//!     .index(equality())
//!     .index(ore::<String>())
//!     .path(segment!("users"))
//!     .path(segment!("email"))
//!     .partition(label(TenantId(42u64)))
//!     .encrypt("ada@example.com", &keyset)
//!     .typed()
//!     .await?;
//!
//! let equality: &EqualityTerm = encrypted.term();
//! let order: &Option<OreTerm<String>> = encrypted.term();
//! assert_eq!(equality.as_bytes().len(), 32, "an equality term should be 32 bytes");
//! assert!(order.is_some(), "text that is present should have an order term");
//! # Ok::<(), stack_encrypt::Error>(())
//! # }).unwrap();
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

pub mod stored;

pub use recipher_aead::output::{
    list, AnyLabel, Ciphertext, CiphertextOfKind, Concat, DeserializeLabel, EncryptedQuery, Entry,
    EntryVisitor, Get, HCons, HList, HNil, IntoLeaf, IntoOutput, Label, LabelList, Map, MapReader,
    MaybeTerm, NoCiphertext, OutputVisitor, OutputsReader, Passthrough, Path, PathError,
    PathSegment, Push, Reader, SegmentError, SequenceReader, Term, TermList, Transcode, Tree,
    UnderContext, UnsupportedShape, Visitor,
};
/// The Rust type of one kind of value, such as `i32`, `String`, or an
/// `Option` of one. A declaration states its plaintext as one:
/// `ciphertext().of::<i32>()`. [`Ciphertext::try_from_leaf`] takes one as
/// the type of its plaintext.
pub use recipher_aead::plaintext::AsValueKind;

use crate::SealedValue;

/// One value that a declaration encrypted: its sealed value, its labelled
/// path, its terms, and its labels.
///
/// `T` is the plaintext that the declaration states. The sealed value is a
/// [`Ciphertext<T, SealedValue>`](Ciphertext). A declaration of `ciphertext().of::<i32>()` returns an
/// `Encrypted<i32>`. A declaration that states no plaintext has no typed
/// output.
///
/// `TERMS` and `LABELS` are [`HList!`] types, each in the order of the
/// declaration. Each index adds its term. A declaration of one value with
/// no index has no terms. So its output is `Encrypted<T, HNil, HList![..]>`.
///
/// A value with no ciphertext of its own, such as the output of a
/// [`json_tree()`](crate::encrypt::json_tree()), is an [`EncryptedTerms`].
/// Both aliases name the one `Encrypted` type of `recipher-aead`.
pub type Encrypted<T, TERMS = HNil, LABELS = HNil> =
    recipher_aead::output::Encrypted<Ciphertext<T, SealedValue>, TERMS, LABELS>;

/// One value that a declaration encrypted with no ciphertext of its own:
/// its labelled path, its terms, and its labels.
///
/// A [`json_tree()`](crate::encrypt::json_tree()) that states its document
/// gives one. Its one term is the stored tree, a
/// [`JsonDocument`](crate::index::json::JsonDocument). Each entry of the
/// tree has a ciphertext of its own. A declaration of
/// `json_tree().of::<serde_json::Value>()` returns an
/// `EncryptedTerms<HList![JsonDocument]>`. A document that can be absent
/// has the term `Option<JsonDocument>`.
///
/// [`Encrypted<T, ..>`](Encrypted) is the alias for a value with a sealed
/// value. Both aliases name the one `Encrypted` type of `recipher-aead`.
/// The ciphertext of this one is [`NoCiphertext`].
///
/// `TERMS` and `LABELS` are [`HList!`] types, each in the order of the
/// declaration, as for [`Encrypted`].
pub type EncryptedTerms<TERMS, LABELS = HNil> =
    recipher_aead::output::Encrypted<NoCiphertext, TERMS, LABELS>;
