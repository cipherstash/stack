//! A variant with fields has no agreed payload layout, so the sink derives
//! accept only fieldless enums and say so.

use recipher_aead::Decrypt;
use recipher_aead::Encrypt;

#[derive(Encrypt, Decrypt)]
enum Choice {
    Text(String),
    Number(u32),
    Nothing,
}

fn main() {}
