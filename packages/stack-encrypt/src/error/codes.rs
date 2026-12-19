//! Every error in this crate carries a miette code: one in this crate's
//! namespace, or, for a variant that wraps another crate's error, that
//! error's. The tests here build one of every variant to check it, and pin
//! each error's payload fields.

#[cfg(test)]
mod tests;
