//! A derived newtype reads what its inner type reads. A newtype of a
//! sequence needs a sequence, so one scalar does not build it.

// Stack Encrypt's derives. stack-encrypt depends on this crate, so each
// derive here names this crate with `#[aead(crate = "::vitaminc_aead")]`.
use stack_encrypt_derive::Decrypt;
use vitaminc_aead::ScalarTarget;

#[derive(Decrypt)]
#[aead(crate = "::vitaminc_aead")]
struct Tags(Vec<String>);

fn opens_one_leaf<T: ScalarTarget>() {}

fn main() {
    opens_one_leaf::<Tags>();
}
