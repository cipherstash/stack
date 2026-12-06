//! The old name of [`recipher_normalize`]. This crate only re-exports it,
//! and is never published.
//!
//! Crates from crates.io depend on `vitaminc-normalize` 0.10:
//! `vitaminc-prf` and `vitaminc-ore`. Stack Encrypt passes
//! `recipher_normalize` types into them. Each workspace in this repository
//! patches `vitaminc-normalize` to this crate, so they all use the same
//! types.
//!
//! Delete this crate and its patch lines once every crate from crates.io
//! in the build depends on `recipher-normalize` instead.
#![forbid(unsafe_code)]

pub use recipher_normalize::*;
