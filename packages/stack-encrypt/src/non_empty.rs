//! The [`IntoNonEmpty`] trait.

use crate::NonEmpty;
use crate::__private::PrivateTrait;

/// A value that is never empty. It converts to a [`NonEmpty`] with no
/// check.
///
/// | Value | Why it is never empty |
/// |---|---|
/// | A [`NonEmpty`] value, such as `nonempty!("acme")` | It was checked when it was made |
/// | An integer | Every integer is a value. Zero is not empty |
///
/// A function takes this trait when an empty value must not compile. Text
/// that is not proven non-empty does not convert:
///
/// ```compile_fail
/// use stack_encrypt::IntoNonEmpty;
///
/// let name = "acme".into_non_empty();
/// ```
///
/// ```
/// use stack_encrypt::{nonempty, IntoNonEmpty, NonEmpty};
///
/// let name: NonEmpty<&str> = nonempty!("acme").into_non_empty();
/// let count: NonEmpty<u64> = 42u64.into_non_empty();
/// # let _ = (name, count);
/// ```
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "`{Self}` can be empty",
    note = "an integer is never empty",
    note = "another value needs a proof: `nonempty!(\"acme\")` for a literal, or `NonEmpty::new(value)` for a value that is checked when the program runs"
)]
pub trait IntoNonEmpty: PrivateTrait {
    /// The type of the value inside the [`NonEmpty`].
    type Value;

    /// This value, as a [`NonEmpty`].
    fn into_non_empty(self) -> NonEmpty<Self::Value>;
}

/// A proof converts to itself.
impl<T> IntoNonEmpty for NonEmpty<T> {
    type Value = T;

    fn into_non_empty(self) -> NonEmpty<T> {
        self
    }
}

/// An integer is never empty.
macro_rules! integers {
    ($($integer:ty),*) => {$(
        impl IntoNonEmpty for $integer {
            type Value = $integer;

            fn into_non_empty(self) -> NonEmpty<$integer> {
                NonEmpty::from(self)
            }
        }
    )*};
}

integers!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonempty;

    mod given_a_value_that_is_proven_non_empty {
        use super::*;

        #[test]
        fn is_that_proof() {
            let proof = nonempty!("acme");

            assert_eq!(
                proof.into_non_empty(),
                proof,
                "a proof should convert to itself"
            );
        }
    }

    mod given_an_integer {
        use super::*;

        #[test]
        fn is_a_proof_of_that_integer() {
            assert_eq!(
                *42u64.into_non_empty().get(),
                42,
                "the proof should have the integer in it"
            );
        }

        #[test]
        fn is_a_proof_for_zero() {
            assert_eq!(
                *0u8.into_non_empty().get(),
                0,
                "zero is a value, so it should convert"
            );
        }

        #[test]
        fn keeps_its_sign_and_its_width() {
            let proof: NonEmpty<i16> = (-7i16).into_non_empty();

            assert_eq!(*proof.get(), -7, "an `i16` should stay an `i16`");
        }
    }
}
