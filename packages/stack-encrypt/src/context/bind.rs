//! A bind: the part of a context that ties one ciphertext to one record.

use crate::{ContextPiece, IntoContext, NonEmpty};

/// What [`bind`](crate::encrypt::BindDeclaration::bind) takes: a value
/// that is never empty.
///
/// | Value | Example |
/// |---|---|
/// | A [`NonEmpty`] value | `nonempty!("record-7")` |
/// | An integer | `42u64` |
///
/// Text that is not proven non-empty does not compile:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, BindDeclaration as _};
///
/// let declaration = ciphertext().bind("record-7");
/// ```
///
/// Empty text does not compile:
///
/// ```compile_fail
/// let record = stack_encrypt::nonempty!("");
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be a bind",
    note = "a bind is a value that is never empty: an integer, or a `NonEmpty` value such as `nonempty!(\"record-7\")`"
)]
pub trait IntoBind: sealed::Sealed {
    /// The bind, as a part of a context.
    #[doc(hidden)]
    fn into_bind(self) -> ContextPiece<'static>;
}

mod sealed {
    /// Only this crate implements [`IntoBind`](super::IntoBind).
    /// So every bind is proven non-empty.
    pub trait Sealed {}
}

impl<T> sealed::Sealed for NonEmpty<T> {}

impl<'c, T: IntoContext<'c>> IntoBind for NonEmpty<T> {
    fn into_bind(self) -> ContextPiece<'static> {
        self.into_context().into_owned()
    }
}

/// An integer is never empty.
macro_rules! integer_binds {
    ($($integer:ty),*) => {$(
        impl sealed::Sealed for $integer {}

        impl IntoBind for $integer {
            fn into_bind(self) -> ContextPiece<'static> {
                self.into_context().into_owned()
            }
        }
    )*};
}

integer_binds!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonempty;

    mod given_text_that_is_not_empty {
        use super::*;

        #[test]
        fn is_that_text_as_a_part_of_a_context() {
            assert_eq!(
                nonempty!("record-7").into_bind(),
                ContextPiece::Text("record-7".into()),
                "the bind should be the text"
            );
        }
    }

    mod given_an_integer {
        use super::*;

        #[test]
        fn keeps_the_type_of_the_integer() {
            assert_eq!(
                42u64.into_bind(),
                ContextPiece::U64(42),
                "a `u64` should be a `u64` part"
            );
            assert_eq!(
                (-7i16).into_bind(),
                ContextPiece::I16(-7),
                "an `i16` should be an `i16` part"
            );
        }

        #[test]
        fn is_not_the_same_part_as_an_integer_of_another_width() {
            assert_ne!(
                42u64.into_bind(),
                42u32.into_bind(),
                "the width of an integer should be a part of the context"
            );
        }
    }

    mod given_a_pair {
        use super::*;

        #[test]
        fn is_a_list_of_the_two_values() {
            let pair = NonEmpty::new(("eu", 7u8)).expect("a pair with a value is not empty");

            assert_eq!(
                pair.into_bind(),
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U8(7)]),
                "a pair should be a list of its two values"
            );
        }
    }
}
