//! `#[derive(Encrypt)]` writes `Transparent` for a newtype. The blanket
//! impls of `recipher-aead` over `Transparent` give the newtype `Scalar`,
//! `EncryptSeq`, or `EncryptMap`. So a hand-written impl of one of them
//! for a derived newtype is a second impl. A second impl does not compile.
//! Delete the hand-written impl: the blanket impl applies when the inner
//! type has that shape.

use recipher_aead::plaintext::TakesScalar;
use recipher_aead::Scalar;
use stack_encrypt::Encrypt;

/// An email address, sealed as the text inside it.
#[derive(Encrypt)]
struct Email(String);

impl Scalar for Email {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit_scalar(sink)
    }
}

fn main() {}
