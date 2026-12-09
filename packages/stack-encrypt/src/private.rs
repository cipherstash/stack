//! What only this crate can implement.

use crate::NonEmpty;

/// A trait that only this crate implements.
///
/// This module is private, so code outside the crate cannot name the
/// trait. A public trait that has it as a supertrait cannot be implemented
/// outside the crate.
///
/// A type of this crate implements this trait in its own file.
///
/// # The parameter
///
/// Most traits use `PrivateTrait` with no parameter. A trait that this
/// crate implements for every type of some kind uses a parameter of its
/// own, as [`GivenValues`](crate::context::GivenValues) does. An impl for
/// every type of some kind also covers the types of other crates. With a
/// parameter of its own, that impl gives those types nothing that another
/// trait accepts.
pub trait PrivateTrait<For = ()> {}

// The types of other crates that can be a part of a context.

/// A value that is proven non-empty.
impl<T> PrivateTrait for NonEmpty<T> {}

/// An integer is never empty.
macro_rules! integers {
    ($($integer:ty),*) => {$(
        impl PrivateTrait for $integer {}
    )*};
}

integers!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);
