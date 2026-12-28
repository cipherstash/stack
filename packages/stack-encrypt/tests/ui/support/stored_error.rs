//! The error of the stored structs of the `derive_stored_*` cases. Each
//! case includes this file with `#[path]`.

use core::convert::Infallible;

use stack_encrypt::output::stored::{LabelValueError, VisitorError};
use stack_encrypt::output::UnsupportedShape;
use stack_encrypt::SealedValueError;

/// Why a stored struct is not built.
#[derive(Debug)]
pub struct StoredError;

impl VisitorError for StoredError {
    fn path_missing() -> Self {
        Self
    }
    fn path_not_stored() -> Self {
        Self
    }
    fn ciphertext_missing() -> Self {
        Self
    }
    fn term_missing(_: &'static str) -> Self {
        Self
    }
    fn term_not_stored(_: &'static str) -> Self {
        Self
    }
    fn label_missing(_: &'static str) -> Self {
        Self
    }
    fn label_not_stored(_: &'static str) -> Self {
        Self
    }
}

impl From<UnsupportedShape> for StoredError {
    fn from(_: UnsupportedShape) -> Self {
        Self
    }
}

impl From<Infallible> for StoredError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

impl From<LabelValueError> for StoredError {
    fn from(_: LabelValueError) -> Self {
        Self
    }
}

impl From<SealedValueError> for StoredError {
    fn from(_: SealedValueError) -> Self {
        Self
    }
}

impl std::fmt::Display for StoredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the stored struct is not built")
    }
}

impl std::error::Error for StoredError {}
