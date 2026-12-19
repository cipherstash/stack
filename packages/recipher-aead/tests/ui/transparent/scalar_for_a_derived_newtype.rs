//! A derived newtype is a `Scalar` through `Transparent` when the type
//! inside is one. So a hand-written impl of `Scalar` for it is a second
//! impl. A second impl does not compile. Delete the hand-written impl.

use recipher_aead::plaintext::TakesScalar;
use recipher_aead::{Encrypt, Scalar};

#[derive(Encrypt)]
struct Email(String);

impl Scalar for Email {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit_scalar(sink)
    }
}

fn main() {}
