//! The errors a declaration is refused with ([`PlanError`]). A record with
//! static types and a dynamic plan use the same ones.
//!
//! A program with static types does not build a plan. A record with static types
//! derives `EncryptTarget` and `DecryptSource`, and queries a field through
//! its field reference ([`FieldReference`](crate::FieldReference)). A program with a dynamic
//! declaration parses a plan with the `dynamic` feature and runs it as a
//! `dynamic::Planned` value.
mod error;

pub(crate) use error::article;
pub use error::PlanError;
