//! A model of a rule for `recipher-aead` itself. The traits here copy the
//! blanket impl of `Scalar` over `Transparent`. A crate outside
//! `recipher-aead` cannot add an impl of a shape trait for `Box<T>`. So
//! this test cannot use the real traits.
//!
//! Beside the blanket impl, an impl of a shape trait for `Box<T>` does not
//! compile. A crate downstream may implement `Transparent` for
//! `Box<Local>`. Both impls would then apply. The same goes for `&T`
//! and `Pin<T>`. Such a type implements `Transparent` instead, as `&&T`
//! does in `recipher-aead`.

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

impl<T: Scalar> Scalar for Box<T> {}

fn main() {}
