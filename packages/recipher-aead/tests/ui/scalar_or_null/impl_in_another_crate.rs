//! `ScalarOrNull` is sealed. Only `recipher-aead` implements it, so the
//! compiler refuses an impl in another crate. A type of another crate that
//! is one scalar implements `Scalar` in place of `ScalarOrNull`.

use recipher_aead::plaintext::{AnySink, TakesNull, TakesScalar};
use recipher_aead::{Encrypt, EncryptNull, ScalarOrNull};

/// A reading that a sensor may not have taken.
struct Reading(Option<u32>);

impl Encrypt for Reading {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit(sink)
    }
}

impl EncryptNull for Reading {}

impl ScalarOrNull for Reading {
    type Nullable<T> = Option<T>;

    fn visit_scalar_or_null<S: TakesScalar + TakesNull>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit_scalar_or_null(sink)
    }
}

fn main() {}
