//! A derived newtype names its inner type in its impl of `Transparent`, as
//! the associated type `Inner`. So the inner type has to be at least as
//! visible as the newtype (E0446). The newtype derives `Encrypt` alone. A
//! type that should stay unreachable can be `pub` inside a private module.

use recipher_aead::Encrypt;

#[derive(Encrypt)]
struct Digits(String);

#[derive(Encrypt)]
pub struct Pin(Digits);

fn main() {}
