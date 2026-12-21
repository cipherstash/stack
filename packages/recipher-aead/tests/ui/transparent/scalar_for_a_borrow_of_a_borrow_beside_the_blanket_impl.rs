//! A model of a rule for `recipher-aead` itself, as in
//! `scalar_for_a_box_beside_the_blanket_impl.rs`.
//!
//! `recipher-aead` had `impl Scalar for &&T`. Beside the blanket impl of
//! `Scalar` over `Transparent`, that impl does not compile. A crate
//! downstream may implement `Transparent` for `&&Local`, because `&` is a
//! fundamental type. So `&&T` implements `Transparent`, with `&T` as its
//! `Inner`.

trait Scalar {}

trait Transparent {
    type Inner;
}

impl<T> Scalar for T
where
    T: Transparent,
    T::Inner: Scalar,
{
}

impl<'b, T: ?Sized> Scalar for &&'b T where &'b T: Scalar {}

fn main() {}
