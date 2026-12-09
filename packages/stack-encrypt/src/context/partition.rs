//! A partition: the part of a context that splits data into groups.

use crate::{ContextPiece, IntoContext, NonEmpty};

/// What [`partition`](crate::encrypt::PartitionDeclaration::partition)
/// takes: a value that is never empty.
///
/// | Value | Example |
/// |---|---|
/// | A [`NonEmpty`] value | `nonempty!("tenant-a")` |
/// | An integer | `42u64` |
///
/// Text that is not proven non-empty does not compile:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::{ciphertext, PartitionDeclaration as _};
///
/// let declaration = ciphertext().partition("tenant-a");
/// ```
///
/// Empty text does not compile:
///
/// ```compile_fail
/// let tenant = stack_encrypt::nonempty!("");
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be a partition",
    note = "a partition is a value that is never empty: an integer, or a `NonEmpty` value such as `nonempty!(\"tenant-a\")`"
)]
pub trait IntoPartition: sealed::Sealed {
    /// The partition, as a part of a context.
    #[doc(hidden)]
    fn into_partition(self) -> ContextPiece<'static>;
}

mod sealed {
    /// Only this crate implements [`IntoPartition`](super::IntoPartition).
    /// So every partition is proven non-empty.
    pub trait Sealed {}
}

impl<T> sealed::Sealed for NonEmpty<T> {}

impl<'c, T: IntoContext<'c>> IntoPartition for NonEmpty<T> {
    fn into_partition(self) -> ContextPiece<'static> {
        self.into_context().into_owned()
    }
}

/// An integer is never empty.
macro_rules! integer_partitions {
    ($($integer:ty),*) => {$(
        impl sealed::Sealed for $integer {}

        impl IntoPartition for $integer {
            fn into_partition(self) -> ContextPiece<'static> {
                self.into_context().into_owned()
            }
        }
    )*};
}

integer_partitions!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonempty;

    mod given_text_that_is_not_empty {
        use super::*;

        #[test]
        fn is_that_text_as_a_part_of_a_context() {
            assert_eq!(
                nonempty!("tenant-a").into_partition(),
                ContextPiece::Text("tenant-a".into()),
                "the partition should be the text"
            );
        }
    }

    mod given_an_integer {
        use super::*;

        #[test]
        fn keeps_the_type_of_the_integer() {
            assert_eq!(
                42u64.into_partition(),
                ContextPiece::U64(42),
                "a `u64` should be a `u64` part"
            );
            assert_eq!(
                (-7i16).into_partition(),
                ContextPiece::I16(-7),
                "an `i16` should be an `i16` part"
            );
        }

        #[test]
        fn is_not_the_same_part_as_an_integer_of_another_width() {
            assert_ne!(
                42u64.into_partition(),
                42u32.into_partition(),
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
                pair.into_partition(),
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U8(7)]),
                "a pair should be a list of its two values"
            );
        }
    }
}
