//! The seal of the traits that take a part of a context.

use crate::NonEmpty;

/// Only this crate implements [`IntoPath`](super::IntoPath),
/// [`IntoPartition`](super::IntoPartition) and
/// [`IntoBind`](super::IntoBind). So every part of a context has passed
/// this crate's checks.
///
/// A type of this crate implements this trait in its own file. The types
/// below are from other crates.
pub trait Sealed {}

/// A value that is proven non-empty.
impl<T> Sealed for NonEmpty<T> {}

/// An integer is never empty.
macro_rules! integers {
    ($($integer:ty),*) => {$(
        impl Sealed for $integer {}
    )*};
}

integers!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);
