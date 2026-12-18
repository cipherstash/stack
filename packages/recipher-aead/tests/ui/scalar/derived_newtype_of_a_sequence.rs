//! A derived newtype has the shape of its inner type. A `Vec<String>` is a
//! sequence, so a newtype over one is not a `Scalar`: the blanket impl of
//! `Scalar` over `Transparent` does not apply.

use recipher_aead::{Encrypt, Scalar};

#[derive(Encrypt)]
struct Tags(Vec<String>);

fn seals_one_leaf<S: Scalar>(_: S) {}

fn main() {
    seals_one_leaf(Tags(vec![String::from("admin")]));
}
