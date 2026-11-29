//! No one implements `ScalarTarget` directly. The sink of a derived struct
//! is generated beside the struct. That sink reads a map, so it does not
//! implement `TakesScalar`. So the compiler rejects an impl of
//! `ScalarTarget` for the struct.

// Stack Encrypt's derives. stack-encrypt depends on this crate, so each
// derive here names this crate with `#[aead(crate = "::vitaminc_aead")]`.
use stack_encrypt_derive::Decrypt;
use vitaminc_aead::ScalarTarget;

#[derive(Decrypt)]
#[aead(crate = "::vitaminc_aead")]
struct Account {
    id: u64,
}

impl ScalarTarget for Account {}

fn main() {}
