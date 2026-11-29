//! A derived struct reads a map with one leaf for each field. So one scalar
//! does not build it, even when the struct has a single field.

// Stack Encrypt's derives. stack-encrypt depends on this crate, so each
// derive here names this crate with `#[aead(crate = "::vitaminc_aead")]`.
use stack_encrypt_derive::Decrypt;
use vitaminc_aead::ScalarTarget;

#[derive(Decrypt)]
#[aead(crate = "::vitaminc_aead")]
struct Account {
    id: u64,
}

fn opens_one_leaf<T: ScalarTarget>() {}

fn main() {
    opens_one_leaf::<Account>();
}
