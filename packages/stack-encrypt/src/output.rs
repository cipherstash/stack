//! The output of a declaration as types, and the visitor that reads it.
//!
//! The types and traits here are `recipher_aead::output`'s. This module
//! names them for a caller of this crate, and fixes the sealed value of
//! [`Encrypted`] to this crate's [`SealedValue`].
//!
//! - [`Encrypted`] is one sealed value, with its labelled path segments, its
//!   terms, and its labels. Each label is its own type, such as
//!   [`TenantId<u64>`](crate::context::TenantId), in the order of the
//!   declaration. The method `label` of [`Encrypted`] reads one label by
//!   its type.
//! - A [`Visitor`] reads an output and builds a stored value from it. A
//!   visitor is given each label whole, with its [`Label::KEY`] and its
//!   value, and serializes the value itself. A visitor of this crate's
//!   output is a `Visitor<SealedValue>`: it is given the sealed value as a
//!   [`SealedValue`].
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

pub use recipher_aead::output::{
    list, AnyLabel, Concat, Entry, EntryVisitor, Get, HCons, HList, HNil, IntoLeaf, Label,
    LabelList, Map, MapReader, MaybeTerm, OutputVisitor, OutputsReader, Path, PathError,
    PathSegment, Reader, SegmentError, SequenceReader, Term, TermList, UnderContext,
    UnsupportedShape, Visitor,
};

use crate::SealedValue;

/// One value that a declaration encrypted: its sealed value, its labelled
/// path, its terms, and its labels.
///
/// `TERMS` and `LABELS` are [`HList!`] types. A declaration of one value
/// with no index has no terms, so its output is
/// `Encrypted<HNil, HList![..]>`, with its labels in the order of the
/// declaration.
pub type Encrypted<TERMS = HNil, LABELS = HNil> =
    recipher_aead::output::Encrypted<SealedValue, TERMS, LABELS>;
