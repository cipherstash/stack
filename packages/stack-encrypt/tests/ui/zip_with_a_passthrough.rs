//! A `zip` gives one value to both of its sides. With a passthrough as a
//! side, the value would be in the clear beside its own ciphertext. So a
//! passthrough is not a side of a `zip`, in either place.
use stack_encrypt::dynamic::DynamicDeclaration;
use stack_encrypt::encrypt::{ciphertext, passthrough, Declaration as _};
use stack_encrypt::segment;

fn data(data: DynamicDeclaration) {
    // A declaration as data can be a passthrough.
    let _ = data.zip(ciphertext());
}

fn main() {
    // A passthrough as the second side.
    let _ = ciphertext().zip(passthrough());

    // A passthrough as the first side.
    let _ = passthrough().zip(ciphertext());

    // A passthrough beside a ciphertext with its context.
    let _ = ciphertext().path(segment!("users")).zip(passthrough());

    // Two values in the clear.
    let _ = passthrough().zip(passthrough());
}
