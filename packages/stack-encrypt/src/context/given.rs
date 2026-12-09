//! A part that the caller gives: [`given`], and the values that fill it.

use std::marker::PhantomData;

use crate::{ContextPiece, IntoContext, MaybeEmpty};

/// A part of a context that the caller gives. [`given`] returns it.
pub struct Given<T>(PhantomData<fn() -> T>);

/// A given part can be a partition or a bind.
impl<T> crate::context::sealed::Sealed for Given<T> {}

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
/// fn seal<'a, K: 'static>(
///     tenant: u64,
///     keyset: &'a KeysetCipher<'_, K>,
/// ) -> Pending<'a, StackCipherText, K> {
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
pub fn given<T: IntoContext<'static> + MaybeEmpty>() -> Given<T> {
    Given(PhantomData)
}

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
    fn then<T: IntoContext<'static> + MaybeEmpty>(mut self, value: T) -> Self {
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
pub trait GivenValues<Slots>: sealed::Sealed<Slots> {
    /// The values, as parts of a context.
    #[doc(hidden)]
    fn into_parts(self) -> GivenParts;
}

mod sealed {
    /// Only this crate implements [`GivenValues`](super::GivenValues).
    pub trait Sealed<Slots> {}
}

/// `GivenValues` for a tuple of values. The list of the slots has the part
/// that was declared last first. Each adapter adds its own slot before the
/// slots of the declaration inside it.
macro_rules! given_values {
    ($values:ty, $slots:ty, [$($value:ident),+], $($index:tt),+) => {
        impl<$($value: IntoContext<'static> + MaybeEmpty),+> sealed::Sealed<$slots> for $values {}

        impl<$($value: IntoContext<'static> + MaybeEmpty),+> GivenValues<$slots> for $values {
            fn into_parts(self) -> GivenParts {
                GivenParts::default()$(.then(self.$index))+
            }
        }
    };
}

impl<A: IntoContext<'static> + MaybeEmpty> sealed::Sealed<(A, ())> for A {}

impl<A: IntoContext<'static> + MaybeEmpty> GivenValues<(A, ())> for A {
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
}
