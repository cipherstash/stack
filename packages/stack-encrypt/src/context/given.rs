//! A part that the caller gives: [`given`], and the values that fill it.

use std::marker::PhantomData;

use crate::__private::PrivateTrait;
use crate::context::{IntoBind, IntoPartition, OuterContext};
use crate::{ContextPiece, IntoContext, MaybeEmpty};

/// A part of a context that the caller gives. [`given`] returns it.
pub struct Given<T>(PhantomData<fn() -> T>);

impl<T> PrivateTrait for Given<T> {}

/// A `Given` has no value in it. So it is `Copy` for every `T`, and also
/// for a `T` that is not `Copy`.
impl<T> Clone for Given<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Given<T> {}

/// The caller gives this partition.
impl<T> IntoPartition for Given<T>
where
    T: IntoContext<'static> + MaybeEmpty,
{
    type Given<Inner> = (T, Inner);

    fn into_partition(self, outer: &mut OuterContext) -> ContextPiece<'static> {
        outer.take_given_partition()
    }
}

/// The caller gives this bind.
impl<T> IntoBind for Given<T>
where
    T: IntoContext<'static> + MaybeEmpty,
{
    type Given<Inner> = (T, Inner);

    fn into_bind(self, outer: &mut OuterContext) -> ContextPiece<'static> {
        outer.take_given_bind()
    }
}

/// A part of a context whose value the caller gives at each call.
///
/// The declaration says the type of the value. The caller gives the value
/// on the call, with
/// [`with_partition`](crate::encrypt::EncryptCall::with_partition) or
/// [`with_bind`](crate::encrypt::EncryptCall::with_bind):
///
/// ```
/// use stack_encrypt::context::given;
/// use stack_encrypt::encrypt::{
///     ciphertext, EncryptionDeclaration as _, PartitionDeclaration as _, PathDeclaration as _,
/// };
/// use stack_encrypt::{segment, KeysetCipher, Pending, StackCipherText};
///
/// // The context is `(users, tenant)`, for the tenant of each call.
/// fn seal<'a, K>(
///     tenant: u64,
///     keyset: &'a KeysetCipher<'_, K>,
/// ) -> Pending<'a, StackCipherText, K>
/// where
///     K: 'static,
/// {
///     ciphertext()
///         .path(segment!("users"))
///         .partition(given::<u64>())
///         .encrypt("ada@example.com", keyset)
///         .with_partition(tenant)
///         .pending()
/// }
/// ```
///
/// A value that the caller gives can be empty, such as an empty `String`.
/// An empty value is refused when the call runs, before any key is
/// requested.
pub fn given<T>() -> Given<T>
where
    T: IntoContext<'static> + MaybeEmpty,
{
    Given(PhantomData)
}

/// The types of the given parts of one kind that one call can fill: a
/// list of at most four.
///
/// A call takes the values of one kind as one value or as a tuple of up
/// to four. So a declaration takes at most four `given` partitions and at
/// most four `given` binds. A fifth does not compile, at the line that
/// declares it:
///
/// ```compile_fail
/// use stack_encrypt::context::given;
/// use stack_encrypt::encrypt::{ciphertext, PartitionDeclaration as _};
///
/// let declaration = ciphertext()
///     .partition(given::<u8>())
///     .partition(given::<u16>())
///     .partition(given::<u32>())
///     .partition(given::<u64>())
///     .partition(given::<u128>());
/// ```
///
/// A value in the declaration is not counted, so a declaration can have
/// any number of those:
///
/// ```
/// use stack_encrypt::context::given;
/// use stack_encrypt::encrypt::{ciphertext, PartitionDeclaration as _};
/// use stack_encrypt::nonempty;
///
/// let declaration = ciphertext()
///     .partition(given::<u8>())
///     .partition(given::<u16>())
///     .partition(nonempty!("eu"))
///     .partition(given::<u32>())
///     .partition(given::<u64>())
///     .partition(7u64);
/// # let _ = declaration;
/// ```
#[diagnostic::on_unimplemented(
    message = "a declaration takes at most four `given` partitions and four `given` binds",
    label = "this is the fifth `given` part of its kind",
    note = "put a value in the declaration, or give two values as one part: `given::<(A, B)>()`"
)]
pub trait AtMostFour: PrivateTrait {}

/// `AtMostFour` for a list of the slots, with the part that was declared
/// last first.
macro_rules! at_most_four {
    ($([$($slot:ident),*] $slots:ty),+ $(,)?) => {$(
        impl<$($slot),*> PrivateTrait for $slots {}

        impl<$($slot),*> AtMostFour for $slots {}
    )+};
}

at_most_four!(
    [](),
    [A](A, ()),
    [A, B](B, (A, ())),
    [A, B, C](C, (B, (A, ()))),
    [A, B, C, D](D, (C, (B, (A, ())))),
);

/// The values that the caller gave for the parts of one kind, as parts of
/// a context.
#[derive(Default)]
pub struct GivenParts {
    /// The parts, in the order of the declaration.
    pub(crate) pieces: Vec<ContextPiece<'static>>,
    /// Whether one of the values is empty.
    pub(crate) empty: bool,
}

impl GivenParts {
    /// These parts, then `value`.
    fn then<T>(mut self, value: T) -> Self
    where
        T: IntoContext<'static> + MaybeEmpty,
    {
        self.empty |= value.is_empty();
        self.pieces.push(value.into_context());
        self
    }
}

/// The values that fill the given parts of one kind, for one call.
///
/// `Slots` is the list of the types that the declaration takes. The
/// values match it in number, in type and in order:
///
/// | The declaration has | The caller gives |
/// |---|---|
/// | One given part, of the type `A` | An `A` |
/// | Two, of the types `A` then `B` | `(A, B)` |
/// | Three or four | A tuple of three or four, in the same order |
/// | None | Nothing: the call does not compile |
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not match the parts that the declaration takes from the caller",
    note = "give one value for one `given` part, or a tuple of the values in the order of the declaration",
    note = "a declaration with no `given` part of this kind takes no value"
)]
pub trait GivenValues<Slots>: PrivateTrait<Slots> {
    /// The values, as parts of a context.
    #[doc(hidden)]
    fn into_parts(self) -> GivenParts;
}

/// `GivenValues` for a tuple of values. The list of the slots has the part
/// that was declared last first. Each adapter adds its own slot before the
/// slots of the declaration inside it.
macro_rules! given_values {
    ($values:ty, $slots:ty, [$($value:ident),+], $($index:tt),+) => {
        impl<$($value),+> PrivateTrait<$slots> for $values
        where
            $($value: IntoContext<'static> + MaybeEmpty),+
        {
        }

        impl<$($value),+> GivenValues<$slots> for $values
        where
            $($value: IntoContext<'static> + MaybeEmpty),+
        {
            fn into_parts(self) -> GivenParts {
                GivenParts::default()$(.then(self.$index))+
            }
        }
    };
}

impl<A> PrivateTrait<(A, ())> for A where A: IntoContext<'static> + MaybeEmpty {}

impl<A> GivenValues<(A, ())> for A
where
    A: IntoContext<'static> + MaybeEmpty,
{
    fn into_parts(self) -> GivenParts {
        GivenParts::default().then(self)
    }
}

given_values!((A, B), (B, (A, ())), [A, B], 0, 1);
given_values!((A, B, C), (C, (B, (A, ()))), [A, B, C], 0, 1, 2);
given_values!(
    (A, B, C, D),
    (D, (C, (B, (A, ())))),
    [A, B, C, D],
    0,
    1,
    2,
    3
);

#[cfg(test)]
mod tests {
    use super::*;

    /// The parts of `values`, for a declaration that takes `Slots`.
    fn parts<Slots>(values: impl GivenValues<Slots>) -> GivenParts {
        values.into_parts()
    }

    mod given_one_value {
        use super::*;

        #[test]
        fn is_one_part() {
            let given = parts::<(u64, ())>(42u64);

            assert_eq!(
                given.pieces,
                [ContextPiece::U64(42)],
                "one value should be one part"
            );
        }

        #[test]
        fn is_not_empty_for_an_integer() {
            let given = parts::<(u64, ())>(0u64);

            assert!(!given.empty, "an integer should never be empty");
        }

        #[test]
        fn is_empty_for_empty_text() {
            let given = parts::<(String, ())>(String::new());

            assert!(given.empty, "empty text should be an empty part");
        }
    }

    mod given_a_tuple {
        use super::*;

        #[test]
        fn keeps_two_values_in_the_order_of_the_declaration() {
            let given = parts::<(u8, (&str, ()))>(("eu", 7u8));

            assert_eq!(
                given.pieces,
                [ContextPiece::Text("eu".into()), ContextPiece::U8(7)],
                "the parts should be in the order of the tuple"
            );
        }

        #[test]
        fn keeps_four_values_in_the_order_of_the_declaration() {
            let given = parts::<(u8, (u8, (u8, (u8, ()))))>((1u8, 2u8, 3u8, 4u8));

            assert_eq!(
                given.pieces,
                [1u8, 2, 3, 4].map(ContextPiece::U8),
                "the parts should be in the order of the tuple"
            );
        }

        #[test]
        fn is_empty_when_one_value_is_empty() {
            let given = parts::<(&str, (u8, ()))>((7u8, ""));

            assert!(given.empty, "one empty value should make the parts empty");
        }
    }

    mod given_a_part_that_the_caller_gives {
        use super::*;

        #[test]
        fn is_copied_for_a_type_that_is_not_copy() {
            let values = GivenValues::<(String, ())>::into_parts(String::from("eu"));
            let mut outer = OuterContext::empty().with_given_partitions(values);
            let part = given::<String>();

            // This line moves `part` when a `Given` is not `Copy`. Then the
            // next line does not compile.
            let _copy = part;

            assert_eq!(
                part.into_partition(&mut outer),
                ContextPiece::Text("eu".into()),
                "the part should still take the value after it was copied"
            );
        }

        #[test]
        fn takes_a_partition_out_of_the_outer_context() {
            let values = GivenValues::<(u64, ())>::into_parts(42u64);
            let mut outer = OuterContext::empty().with_given_partitions(values);

            assert_eq!(
                given::<u64>().into_partition(&mut outer),
                ContextPiece::U64(42),
                "the partition should be the value that the caller gave"
            );
        }

        #[test]
        fn takes_a_bind_out_of_the_outer_context() {
            let values = GivenValues::<(u64, ())>::into_parts(42u64);
            let mut outer = OuterContext::empty().with_given_binds(values);

            assert_eq!(
                given::<u64>().into_bind(&mut outer),
                ContextPiece::U64(42),
                "the bind should be the value that the caller gave"
            );
        }
    }
}
