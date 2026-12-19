//! Derive macros for [`recipher-aead`](https://docs.rs/recipher-aead):
//! [`Encrypt`] and [`Decrypt`].
//!
//! Both are re-exported from `recipher_aead`, so depend on that crate
//! rather than this one:
//!
//! ```rust
//! use recipher_aead::{Decrypt, Encrypt};
//!
//! #[derive(Encrypt, Decrypt)]
//! struct User {
//!     name: String,
//!     age: u32,
//! }
//! # let user = User { name: "Ada".into(), age: 37 };
//! # let plan = recipher_aead::plan::<_, std::convert::Infallible>(user).unwrap();
//! # assert!(matches!(plan, recipher_aead::CipherText::Map(entries) if entries.len() == 2));
//! ```
//!
//! `#[derive(Encrypt)]` walks the struct into a sink as a map with one
//! entry per field. `#[derive(Decrypt)]` generates the map sink that builds
//! the struct back, routing each entry to the field's own sink.
//!
//! A derived type also gets the trait of its shape:
//!
//! | The type | The trait it gets, beside `Encrypt` |
//! |---|---|
//! | A struct with named fields, a tuple struct of two fields or more, a struct with no fields | `EncryptMap` |
//! | A fieldless enum | `Scalar` |
//! | A newtype (one unnamed field) | `Transparent`, which gives it the trait of the shape of its inner type |
//!
//! Each trait is written for the type and for a borrow of it, as `Encrypt`
//! is.
//!
//! A newtype has the shape of its inner type. The derive cannot see that
//! shape. So the derive writes an impl of `Transparent` for a newtype, and
//! no shape trait. The impl names the inner type once:
//! `impl Transparent for Email { type Inner = String; .. }`.
//! `recipher-aead` has a blanket impl of `Scalar`, `EncryptSeq`, and
//! `EncryptMap` over `Transparent`. Each blanket impl applies only when the
//! inner type has that shape:
//!
//! - `struct Email(String)` is a `Scalar`.
//! - `struct Tags(Vec<String>)` is an `EncryptSeq`.
//! - A newtype over a struct is an `EncryptMap`.
//!
//! ```rust
//! use recipher_aead::{Encrypt, EncryptSeq, Scalar};
//!
//! #[derive(Encrypt)]
//! struct Email(String);
//!
//! #[derive(Encrypt)]
//! struct Tags(Vec<String>);
//!
//! fn one_scalar<S: Scalar>(_: S) {}
//! fn a_sequence<S: EncryptSeq>(_: S) {}
//!
//! one_scalar(Email("ada@example.com".into()));
//! a_sequence(Tags(vec!["admin".into()]));
//! ```
//!
//! So a newtype that derives `Encrypt` has no impl of `Scalar`,
//! `EncryptSeq`, or `EncryptMap` written by hand. A second impl does not
//! compile. Sometimes a newtype needs a shape that its inner type does not
//! have. That newtype does not derive `Encrypt`. Its author implements
//! `Encrypt` and the trait of its shape by hand. Only the derive implements
//! `Transparent` outside `recipher-aead`. Its method is hidden. The method
//! is not part of the API.
//!
//! # Installation and compatibility
//!
//! Install the parent crate with `cargo add recipher-aead`. This macro crate
//! has no Cargo feature flags and requires Rust <!-- msrv:recipher-derive -->**1.89.0**<!-- /msrv -->. The macros run on
//! the compiler host; the parent crate requires `std`.
//! MSRV increases require a minor release; patch releases retain the existing
//! floor. See the [workspace policy](https://github.com/cipherstash/vitaminc#compatibility).
//!
//! License: MIT.
//!
//! # Wire shape
//!
//! A struct is encrypted as a **map**, keyed by field name. This is the
//! deliberate choice over a sequence: the encrypting sink binds each entry's
//! key into the AAD its value is sealed against (`Context::for_map_entry`),
//! so a stored ciphertext cannot have its fields renamed or swapped without
//! decryption failing. Sequence elements carry no such binding — their AAD
//! has no positional component — so two same-typed fields encoded as a
//! sequence would be freely interchangeable.
//!
//! The consequences of the map shape:
//!
//! - Field **names are part of the ciphertext contract**. Renaming a field is
//!   a wire-breaking change; use `#[aead(rename = "...")]` to keep an old name.
//! - A derived struct's ciphertext is interchangeable with the equivalent
//!   `HashMap<String, _>` ciphertext, and with a map a host binding wrote.
//! - Tuple structs of two or more fields use the decimal field index as the
//!   key (`"0"`, `"1"`, …), so they get the same per-field binding.
//! - A **newtype** struct (exactly one unnamed field) is *transparent*: it
//!   encrypts and decrypts exactly as its inner type, adding nothing to the
//!   ciphertext. This mirrors serde, and matches how `Protected<T>` behaves.
//! - A unit struct — or a struct with no fields — encrypts to the
//!   authenticated empty-map marker.
//!
//! Field values are **not** authenticated in any particular order, so the
//! derived `Decrypt` reads keys first and matches them to fields. Decoding is
//! strict: an unknown key or a duplicate key is rejected.
//!
//! The type of a field decides what a missing field is. A field of an
//! `Option` type is `None`. Any other missing field is rejected. A database
//! query can select some of the columns of a row, and an `Option` field
//! takes a column that the query did not select.
//!
//! The decision goes through the type's `Decrypt`, not the spelling of the
//! type. So an alias of `Option` is `None` too. Which entries a map has is
//! not authenticated, so a missing field is a matter of shape, not of
//! tampering.
//!
//! # Enums
//!
//! A **fieldless** enum is one `u32` leaf holding the variant's discriminant:
//! an explicit `= n`, or one more than the previous variant's, as Rust
//! assigns them. The leaf is sealed and authenticated like any other, and it
//! is fixed-width, so the ciphertext's length does not give the variant away
//! either. Decoding is strict: an int that is no variant's discriminant is
//! refused. Pin the discriminants with `= n` before storing anything, since
//! reordering variants otherwise changes them. Variants take no
//! `#[aead(...)]` attributes.
//!
//! Enums with fields are not supported. Their payload has no agreed layout
//! (internally or externally tagged, per-variant AAD), so model the choice
//! explicitly, as a struct with a fieldless discriminant and `Option`
//! fields.
//!
// The derive and parent crates release together. Keep parent API links on the
// version being documented without adding a normal dependency cycle.
#![deny(missing_docs)]
#![doc = concat!(
    "\n[`Encrypt`]: https://docs.rs/recipher-aead/", env!("CARGO_PKG_VERSION"),
    "/recipher_aead/trait.Encrypt.html\n",
    "[`Decrypt`]: https://docs.rs/recipher-aead/", env!("CARGO_PKG_VERSION"),
    "/recipher_aead/trait.Decrypt.html\n"
)]
#![doc = include_str!("../docs/attributes.md")]
#![deny(unsafe_code)]

use proc_macro::TokenStream;
use syn::{parse_macro_input, DeriveInput};

mod attrs;
mod encrypt;
mod names;
mod shape;
#[cfg(test)]
mod test_support;
mod typed_decrypt;

#[doc = concat!("Derive [`Encrypt`](https://docs.rs/recipher-aead/",
    env!("CARGO_PKG_VERSION"), "/recipher_aead/trait.Encrypt.html)")]
/// for a struct or a fieldless enum. See the [crate documentation](crate) for
/// the wire shape this produces; the attributes it accepts are reproduced
/// below.
///
/// The derive also writes the trait of the type's shape. A newtype has the
/// shape of its inner type. The derive writes an impl of `Transparent` for
/// a newtype. That impl names the inner type. The blanket impls of
/// `recipher-aead` over `Transparent` give the newtype the shape of that
/// type.
///
/// So a newtype that derives `Encrypt` has no impl of `Scalar`,
/// `EncryptSeq`, or `EncryptMap` written by hand.
#[doc = include_str!("../docs/attributes.md")]
#[proc_macro_derive(Encrypt, attributes(aead))]
pub fn derive_encrypt(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    encrypt::derive(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

#[doc = concat!("Derive [`Decrypt`](https://docs.rs/recipher-aead/",
    env!("CARGO_PKG_VERSION"), "/recipher_aead/trait.Decrypt.html)")]
/// for a struct or a fieldless enum: the sink that builds it. See the
/// [crate documentation](crate) for the wire shape this consumes; the
/// attributes it accepts are reproduced below.
#[doc = include_str!("../docs/attributes.md")]
#[proc_macro_derive(Decrypt, attributes(aead))]
pub fn derive_decrypt(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    typed_decrypt::derive(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
