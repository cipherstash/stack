//! The errors a declaration is refused with ([`PlanError`]): a record with
//! static types and a plan that is data are refused with the same ones.
//!
//! A program does not build a plan in Rust. A record with static types
//! derives `EncryptTarget` and `DecryptSource`, and queries a field through
//! its field reference ([`FieldReference`](crate::FieldReference)). A program whose declaration is
//! data parses a plan with the `dynamic` feature and runs it as a
//! `dynamic::Planned` value.
mod error;

pub(crate) use error::article;
pub use error::PlanError;
