//! A partition: the part of a context that splits data into groups.

use crate::context::sealed::Sealed;
use crate::context::{Given, OuterContext};
use crate::{ContextPiece, IntoContext, MaybeEmpty, NonEmpty};

/// What [`partition`](crate::encrypt::PartitionDeclaration::partition)
/// takes: a value that is never empty.
///
/// | Value | Example |
/// |---|---|
/// | A [`NonEmpty`] value | `nonempty!("tenant-a")` |
/// | An integer | `42u64` |
/// | [`given::<T>()`](crate::context::given()) | The caller gives a `T` at each call |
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
pub trait IntoPartition: Sealed {
    /// The given partitions of a declaration, when the declaration inside it
    /// has `Inner`. It is `Inner`. When the caller gives this partition, the
    /// type of this partition is before it.
    #[doc(hidden)]
    type Given<Inner>;

    /// The partition, as a part of a context. A partition that the caller gives
    /// is taken out of `outer`.
    #[doc(hidden)]
    fn into_partition(self, outer: &mut OuterContext) -> ContextPiece<'static>;
}

impl<'c, T: IntoContext<'c>> IntoPartition for NonEmpty<T> {
    type Given<Inner> = Inner;

    fn into_partition(self, _: &mut OuterContext) -> ContextPiece<'static> {
        self.into_context().into_owned()
    }
}

/// The caller gives this partition. See [`given`](crate::context::given()).
impl<T: IntoContext<'static> + MaybeEmpty> IntoPartition for Given<T> {
    type Given<Inner> = (T, Inner);

    fn into_partition(self, outer: &mut OuterContext) -> ContextPiece<'static> {
        outer.take_given_partition()
    }
}

/// An integer is never empty.
macro_rules! integer_partitions {
    ($($integer:ty),*) => {$(
        impl IntoPartition for $integer {
            type Given<Inner> = Inner;

            fn into_partition(self, _: &mut OuterContext) -> ContextPiece<'static> {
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
                nonempty!("tenant-a").into_partition(&mut OuterContext::empty()),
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
                42u64.into_partition(&mut OuterContext::empty()),
                ContextPiece::U64(42),
                "a `u64` should be a `u64` part"
            );
            assert_eq!(
                (-7i16).into_partition(&mut OuterContext::empty()),
                ContextPiece::I16(-7),
                "an `i16` should be an `i16` part"
            );
        }

        #[test]
        fn is_not_the_same_part_as_an_integer_of_another_width() {
            assert_ne!(
                42u64.into_partition(&mut OuterContext::empty()),
                42u32.into_partition(&mut OuterContext::empty()),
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
                pair.into_partition(&mut OuterContext::empty()),
                ContextPiece::List(vec![ContextPiece::Text("eu".into()), ContextPiece::U8(7)]),
                "a pair should be a list of its two values"
            );
        }
    }

    mod given_a_value_from_the_caller {
        use super::*;
        use crate::context::{given, GivenValues};

        #[test]
        fn takes_the_value_out_of_the_outer_context() {
            let values = GivenValues::<(u64, ())>::into_parts(42u64);
            let mut outer = OuterContext::empty().with_given_partitions(values);

            assert_eq!(
                given::<u64>().into_partition(&mut outer),
                ContextPiece::U64(42),
                "the partition should be the value that the caller gave"
            );
        }
    }
}
