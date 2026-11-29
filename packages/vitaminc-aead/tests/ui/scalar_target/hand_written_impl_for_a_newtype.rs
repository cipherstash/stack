//! No one implements `ScalarTarget` directly. A target is a `ScalarTarget`
//! when its sink implements `TakesScalar`. The sink of a derived newtype is
//! defined in vitaminc-aead. So an impl of `ScalarTarget` for a newtype of a
//! sequence conflicts with the blanket impl.

// Stack Encrypt's derives. stack-encrypt depends on this crate, so each
// derive here names this crate with `#[aead(crate = "::vitaminc_aead")]`.
use stack_encrypt_derive::Decrypt;
use vitaminc_aead::ScalarTarget;

#[derive(Decrypt)]
#[aead(crate = "::vitaminc_aead")]
struct Tags(Vec<String>);

impl ScalarTarget for Tags {}

fn main() {}
