//! The old name of [`recipher_aead`]. This crate only re-exports it, and is
//! never published.
//!
//! Crates from crates.io depend on `vitaminc-aead` 0.10: `vitaminc-prf`,
//! `vitaminc-ore` and the `vitaminc` umbrella crate. Stack Encrypt passes
//! `recipher_aead` types into them. Each workspace in this repository
//! patches `vitaminc-aead` to this crate, so they all use the same types.
//!
//! Delete this crate and its patch lines once every crate from crates.io
//! in the build depends on `recipher-aead` instead.
#![forbid(unsafe_code)]

pub use recipher_aead::*;
