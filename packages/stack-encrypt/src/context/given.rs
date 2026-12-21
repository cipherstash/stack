//! A component that the caller gives: [`given`], and the values that fill it.

use std::marker::PhantomData;

use crate::__private::PrivateTrait;
use crate::context::PathSegment;
use crate::{ContextPiece, IntoContext};

/// A component of a context that the caller gives. [`given`] returns it.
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

/// A component of a context whose value the caller gives at each call.
///
/// The declaration says the type: a
/// [`TenantId`](crate::context::TenantId) for a partition, or a
/// [`UniqueId`](crate::context::UniqueId) for a bind. The caller gives it
/// on the call, with
/// [`with_partition`](crate::encrypt::EncryptCall::with_partition) or
/// [`with_bind`](crate::encrypt::EncryptCall::with_bind):
///
/// ```
/// use stack_encrypt::context::{given, TenantId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, KeysetCipher, Pending, StackCipherText};
///
/// // The context is `(users, (tenant_id, tenant))`, for the tenant of each call.
/// fn seal<'a, K>(
///     tenant: u64,
///     keyset: &'a KeysetCipher<'_, K>,
/// ) -> Pending<'a, StackCipherText, K>
/// where
///     K: 'static,
/// {
///     ciphertext()
///         .path(segment!("users"))
///         .partition(given::<TenantId<u64>>())
///         .encrypt("ada@example.com", keyset)
///         .with_partition(TenantId(tenant))
///         .pending()
/// }
/// ```
///
/// A path segment can come from the caller too. The declaration says
/// `label(given::<PathSegment>())`, and the caller gives the text with
/// [`with_path`](crate::encrypt::EncryptCall::with_path). See
/// [A path that the caller gives](crate::encrypt#a-path-that-the-caller-gives).
///
/// A partition or a bind that the caller gives is never empty, as a value
/// in the declaration is not. Its type says so: an integer, or a
/// [`NonEmpty`](crate::NonEmpty) value that the caller proves before the
/// call. A path segment is text, so its type can be empty.
/// `with_path` and `expect_path` check each segment when the call runs:
/// see [`GivenSegments`].
///
/// ```
/// use stack_encrypt::context::{given, TenantId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, EmptyError, KeysetCipher, NonEmpty, Pending, StackCipherText};
///
/// fn seal<'a, K>(
///     tenant: String,
///     keyset: &'a KeysetCipher<'_, K>,
/// ) -> Result<Pending<'a, StackCipherText, K>, EmptyError>
/// where
///     K: 'static,
/// {
///     // An empty tenant is refused here, by the caller, before the call.
///     let tenant = TenantId(NonEmpty::new(tenant)?);
///     Ok(ciphertext()
///         .path(segment!("users"))
///         .partition(given::<TenantId<NonEmpty<String>>>())
///         .encrypt("ada@example.com", keyset)
///         .with_partition(tenant)
///         .pending())
/// }
/// ```
///
/// A type that can be empty does not compile:
///
/// ```compile_fail
/// use stack_encrypt::context::{given, TenantId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext()
///     .path(segment!("users"))
///     .partition(given::<TenantId<String>>());
/// ```
///
/// A value that is not empty can still be refused when the call runs. A
/// long value can make the context too long for a key descriptor. See
/// [`with_partition`](crate::encrypt::EncryptCall::with_partition).
///
/// A value with no name is not a partition and not a bind:
///
/// ```compile_fail
/// use stack_encrypt::context::given;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().path(segment!("users")).partition(given::<u64>());
/// ```
pub fn given<T>() -> Given<T>
where
    T: IntoContext<'static>,
{
    Given(PhantomData)
}

/// The types of the given components of one kind that one call can fill: a
/// list of at most four.
///
/// A call takes the values of one kind as one value or as a tuple of up
/// to four. So a declaration takes at most four `given` partitions, at
/// most four `given` binds, and at most four `given` path segments.
///
/// A declaration has at most one partition and at most one bind today.
/// So only a path reaches this limit. A list of four types is within it,
/// and a list of five is not:
///
/// ```
/// use stack_encrypt::context::AtMostFour;
///
/// fn within_the_limit<Slots>()
/// where
///     Slots: AtMostFour,
/// {
/// }
///
/// within_the_limit::<(u8, (u16, (u32, (u64, ()))))>();
/// ```
///
/// ```compile_fail
/// use stack_encrypt::context::AtMostFour;
///
/// fn within_the_limit<Slots>()
/// where
///     Slots: AtMostFour,
/// {
/// }
///
/// within_the_limit::<(u8, (u16, (u32, (u64, (u128, ())))))>();
/// ```
#[diagnostic::on_unimplemented(
    message = "a declaration takes at most four `given` components of each kind: partitions, binds, and path segments",
    label = "this is the fifth `given` component of its kind",
    note = "put the value of one component in the declaration"
)]
pub trait AtMostFour: PrivateTrait {}

/// `AtMostFour` for a list of the slots, with the component that was declared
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

/// The values that the caller gave for the components of one kind, as components of
/// a context.
#[derive(Default)]
pub struct GivenComponents {
    /// The components, in the order of the declaration.
    pub(crate) pieces: Vec<ContextPiece<'static>>,
}

impl GivenComponents {
    /// These components, then `value`.
    fn then<T>(mut self, value: T) -> Self
    where
        T: IntoContext<'static>,
    {
        self.pieces.push(value.into_context());
        self
    }
}

/// The values that fill the given components of one kind, for one call.
///
/// `Slots` is the list of the types that the declaration takes. The
/// values match it in number, in type and in order:
///
/// | The declaration has | The caller gives |
/// |---|---|
/// | One given component, of the type `A` | An `A` |
/// | Two, of the types `A` then `B` | `(A, B)` |
/// | Three or four | A tuple of three or four, in the same order |
/// | None | Nothing: the call does not compile |
///
/// The type of each slot cannot be empty: [`partition`] and [`bind`] take a
/// `given` component only of such a type. So no value that fills a slot is
/// empty.
///
/// [`partition`]: crate::encrypt::Declaration::partition
/// [`bind`]: crate::encrypt::Declaration::bind
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not match the components that the declaration takes from the caller",
    note = "give one value for one `given` component, or a tuple of the values in the order of the declaration",
    note = "a declaration with no `given` component of this kind takes no value",
    note = "a decrypt call takes no value for a label: the encrypted value has it. Say what it must be with `expect(..)`"
)]
pub trait GivenValues<Slots>: PrivateTrait<Slots> {
    /// The values, as components of a context.
    #[doc(hidden)]
    fn into_components(self) -> GivenComponents;
}

/// `GivenValues` for a tuple of values. The list of the slots has the component
/// that was declared last first. Each adapter adds its own slot before the
/// slots of the declaration inside it.
macro_rules! given_values {
    ($values:ty, $slots:ty, [$($value:ident),+], $($index:tt),+) => {
        impl<$($value),+> PrivateTrait<$slots> for $values
        where
            $($value: IntoContext<'static>),+
        {
        }

        impl<$($value),+> GivenValues<$slots> for $values
        where
            $($value: IntoContext<'static>),+
        {
            fn into_components(self) -> GivenComponents {
                GivenComponents::default()$(.then(self.$index))+
            }
        }
    };
}

impl<A> PrivateTrait<(A, ())> for A where A: IntoContext<'static> {}

impl<A> GivenValues<(A, ())> for A
where
    A: IntoContext<'static>,
{
    fn into_components(self) -> GivenComponents {
        GivenComponents::default().then(self)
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

/// The text of each path segment that the caller gave, in the order of
/// the declaration. Nothing has checked it yet.
/// [`with_path`](crate::encrypt::EncryptCall::with_path) and
/// [`expect_path`](crate::decrypt::DecryptCall::expect_path) check each
/// segment when the call takes the text. See [`GivenSegments`].
#[derive(Default)]
pub struct GivenPath {
    /// The text of each segment, in the order of the declaration.
    pub(crate) segments: Vec<String>,
}

impl GivenPath {
    /// This path, then the segment `text`.
    fn then(mut self, text: &str) -> Self {
        self.segments.push(text.to_owned());
        self
    }
}

/// The text of the path segments that the caller gives, for one call.
///
/// `Slots` is the list of the segments that the declaration takes from
/// the caller: one [`PathSegment`] for each
/// `label(given::<PathSegment>())` of its path. The caller gives the text
/// of each, as a `&str`, a `String`, or another type that is `AsRef<str>`:
///
/// | The declaration has | The caller gives |
/// |---|---|
/// | One given segment | `"users"` |
/// | Two | `("users", "email")`, in the order of the declaration |
/// | Three or four | A tuple of three or four, in the same order |
/// | None | Nothing: the call does not compile |
///
/// The compiler checks the number of segments. The call checks each
/// segment by the rule of [`segment!`](crate::segment), before any key
/// is requested:
///
/// - a segment is not empty;
/// - it has no control character;
/// - it has no whitespace at its start or end.
///
/// A segment that breaks the rule is refused with
/// [`Error::PathSegment`](crate::Error::PathSegment).
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not match the path segments that the declaration takes from the caller",
    note = "give the text of one segment, or a tuple of the texts in the order of the declaration",
    note = "a declaration takes a path segment from the caller only with `label(given::<PathSegment>())`",
    note = "a call takes the path once: one `with_path` to encrypt, or one `expect_path` to decrypt"
)]
pub trait GivenSegments<Slots>: PrivateTrait<(GivenPath, Slots)> {
    /// The text of each segment, in the order of the declaration.
    #[doc(hidden)]
    fn into_path(self) -> GivenPath;
}

/// One segment, for a declaration that takes one.
impl<A> GivenSegments<(PathSegment, ())> for A
where
    A: AsRef<str>,
{
    fn into_path(self) -> GivenPath {
        GivenPath::default().then(self.as_ref())
    }
}

impl<A> PrivateTrait<(GivenPath, (PathSegment, ()))> for A where A: AsRef<str> {}

/// `GivenSegments` for a tuple of the texts. The list of the slots has the
/// segment that was declared last first. Each adapter adds its slot
/// before the slots of the declaration inside it.
macro_rules! given_segments {
    ($slots:ty, [$($text:ident),+], $($index:tt),+) => {
        impl<$($text),+> PrivateTrait<(GivenPath, $slots)> for ($($text,)+)
        where
            $($text: AsRef<str>),+
        {
        }

        impl<$($text),+> GivenSegments<$slots> for ($($text,)+)
        where
            $($text: AsRef<str>),+
        {
            fn into_path(self) -> GivenPath {
                GivenPath::default()$(.then(self.$index.as_ref()))+
            }
        }
    };
}

given_segments!((PathSegment, (PathSegment, ())), [A, B], 0, 1);
given_segments!(
    (PathSegment, (PathSegment, (PathSegment, ()))),
    [A, B, C],
    0,
    1,
    2
);
given_segments!(
    (PathSegment, (PathSegment, (PathSegment, (PathSegment, ())))),
    [A, B, C, D],
    0,
    1,
    2,
    3
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{IntoPartition as _, OuterContext, TenantId, UniqueId};
    use crate::NonEmpty;

    /// The components of `values`, for a declaration that takes `Slots`.
    fn components<Slots>(values: impl GivenValues<Slots>) -> GivenComponents {
        values.into_components()
    }

    /// The pair of a name and a value, as a named component is in a context.
    fn named(name: &'static str, value: ContextPiece<'static>) -> ContextPiece<'static> {
        ContextPiece::List(vec![ContextPiece::Text(name.into()), value])
    }

    mod given_one_value {
        use super::*;

        #[test]
        fn is_one_component_with_its_name() {
            let given = components::<(TenantId<u64>, ())>(TenantId(42u64));

            assert_eq!(
                given.pieces,
                [named("tenant_id", ContextPiece::U64(42))],
                "one value should be one component: `(tenant_id, 42)`"
            );
        }
    }

    mod given_a_tuple {
        use super::*;

        #[test]
        fn keeps_two_values_in_the_order_of_the_declaration() {
            let given =
                components::<(UniqueId<u8>, (TenantId<&str>, ()))>((TenantId("eu"), UniqueId(7u8)));

            assert_eq!(
                given.pieces,
                [
                    named("tenant_id", ContextPiece::Text("eu".into())),
                    named("unique_id", ContextPiece::U8(7)),
                ],
                "the components should be in the order of the tuple"
            );
        }

        #[test]
        fn keeps_four_values_in_the_order_of_the_declaration() {
            type Slot = TenantId<u8>;
            let given = components::<(Slot, (Slot, (Slot, (Slot, ()))))>((
                TenantId(1u8),
                TenantId(2u8),
                TenantId(3u8),
                TenantId(4u8),
            ));

            assert_eq!(
                given.pieces,
                [1u8, 2, 3, 4].map(|value| named("tenant_id", ContextPiece::U8(value))),
                "the components should be in the order of the tuple"
            );
        }
    }

    mod given_a_component_that_the_caller_gives {
        use super::*;

        #[test]
        fn is_copied_for_a_type_that_is_not_copy() {
            let eu = NonEmpty::new(String::from("eu")).expect("the text is not empty");
            let values =
                GivenValues::<(TenantId<NonEmpty<String>>, ())>::into_components(TenantId(eu));
            let outer = OuterContext::empty().with_given_partitions(values);
            let component = given::<TenantId<NonEmpty<String>>>();

            // This line moves `component` when a `Given` is not `Copy`. Then the
            // next line does not compile.
            let _copy = component;

            assert_eq!(
                component.into_declared(),
                None,
                "a given value is not declared"
            );
            assert_eq!(
                outer.preceded_by_partition(None, None).ciphertext(),
                Some(named("tenant_id", ContextPiece::Text("eu".into()))),
                "the component should still take the value after it was copied"
            );
        }
    }

    mod given_a_list_of_the_types_of_the_given_components {
        use super::*;

        fn within_the_limit<Slots>()
        where
            Slots: AtMostFour,
        {
        }

        #[test]
        fn is_within_the_limit_with_up_to_four_types() {
            // Each line compiles only when the list is within the limit.
            within_the_limit::<()>();
            within_the_limit::<(u8, ())>();
            within_the_limit::<(u8, (u8, ()))>();
            within_the_limit::<(u8, (u8, (u8, ())))>();
            within_the_limit::<(u8, (u8, (u8, (u8, ()))))>();
        }
    }
}
