//! A component that the caller gives: [`given`], and the values that fill it.

use std::convert::Infallible;
use std::marker::PhantomData;

use crate::__private::PrivateTrait;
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
/// A value that the caller gives is never empty, as a value in the
/// declaration is not. Its type says so: an integer, or a
/// [`NonEmpty`](crate::NonEmpty) value that the caller proves before the
/// call:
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
/// to four. So a declaration takes at most four `given` partitions and at
/// most four `given` binds.
///
/// A declaration has at most one partition and at most one bind today.
/// So no declaration reaches this limit yet. A list of four types is
/// within it, and a list of five is not:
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
    message = "a declaration takes at most four `given` partitions and four `given` binds",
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

    /// The values as a list of their own types, the one declared last
    /// first. A typed call keeps each value as its type, and gives it to
    /// the adapter that declared it.
    #[doc(hidden)]
    fn into_typed_list(self) -> Slots;
}

/// `GivenValues` for a tuple of values. The list of the slots has the component
/// that was declared last first. Each adapter adds its own slot before the
/// slots of the declaration inside it.
macro_rules! given_values {
    // The list of the values, built from the first value to the last. Each
    // value goes before the list so far, so the last one is first.
    (@slots $values:ident; $list:tt; $first:tt $(, $rest:tt)*) => {
        given_values!(@slots $values; ($values.$first, $list); $($rest),*)
    };
    (@slots $values:ident; $list:tt; ) => { $list };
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

            fn into_typed_list(self) -> $slots {
                given_values!(@slots self; (); $($index),+)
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

    fn into_typed_list(self) -> (A, ()) {
        (self, ())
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

/// The given partitions of a declaration, against what one stored call
/// gives, such as
/// [`encrypt_with`](crate::KeysetCipher::encrypt_with) or
/// [`decrypt_stored`](crate::StackCipher::decrypt_stored).
///
/// `Self` is the list of the types that the declaration takes, as
/// [`GivenValues`] has it. `GIVEN` is what the call gives: `()` before
/// [`with_partition`](crate::encrypt::StoredEncryptCall::with_partition),
/// and a tuple of one item, the value of `with_partition`, after it.
///
/// | The declaration takes | The call gives | The call compiles |
/// |---|---|---|
/// | Nothing | Nothing | Yes |
/// | One or more values | Nothing | No: the message of [`PartitionToGive`] |
/// | Anything | A value | When the value is the [`GivenValues`] of the list |
///
/// The stored calls check the value at `.await`, once the `let` names
/// what the call returns. The trait is sealed: only this crate
/// implements it.
#[diagnostic::on_unimplemented(
    message = "the call does not give the partitions `{Self}` that the declaration takes",
    label = "give them with `.with_partition(..)` before this",
    note = "a `given` partition says that the caller gives the partition at each call"
)]
pub trait TakesPartitions<GIVEN>: PrivateTrait<GIVEN> + Sized {
    /// The values as a list of their own types, for a typed call.
    #[doc(hidden)]
    fn typed_list(given: GIVEN) -> Self;

    /// The values as components of a context.
    #[doc(hidden)]
    fn components(given: GIVEN) -> GivenComponents;
}

/// A declaration that takes no partition, and a call that gives none.
impl TakesPartitions<()> for () {
    fn typed_list((): ()) {}

    fn components((): ()) -> GivenComponents {
        GivenComponents::default()
    }
}

/// A declaration that takes a partition, and a call that gives none. No
/// type is a [`PartitionToGive`], so this call does not compile. The impl
/// is here for its error. The error names the partition that the call
/// lacks.
impl<SLOT, REST> TakesPartitions<()> for (SLOT, REST)
where
    SLOT: PartitionToGive,
    Self: AtMostFour,
{
    fn typed_list((): ()) -> Self {
        match SLOT::NONE {}
    }

    fn components((): ()) -> GivenComponents {
        match SLOT::NONE {}
    }
}

/// A partition that a stored call lacks.
///
/// No type implements this trait. A declaration with a `given`
/// partition takes its value at each call, in
/// [`with_partition`](crate::encrypt::StoredEncryptCall::with_partition).
/// A developer meets this trait in the error for a call that lacks it. The
/// error names the type of the partition, such as `TenantId<u64>`.
#[diagnostic::on_unimplemented(
    message = "the call lacks a partition of the type `{Self}`: give it with `.with_partition(..)`",
    label = "add `.with_partition(..)` before this",
    note = "a `given` partition says that the caller gives the partition at each call",
    note = "give two or more partitions as a tuple, in the order of the declaration"
)]
pub trait PartitionToGive {
    /// No value: no type implements this trait.
    #[doc(hidden)]
    const NONE: Infallible;
}

/// The value of `with_partition` or `with_bind` fills the list. The
/// parameter of `PrivateTrait` is the tuple of the value, a parameter of
/// its own. So the impl gives no type a bound that another trait takes.
impl<SLOTS, VALUE> PrivateTrait<(VALUE,)> for SLOTS where VALUE: GivenValues<SLOTS> {}

/// The value of `with_partition` fills the list.
impl<SLOTS, VALUE> TakesPartitions<(VALUE,)> for SLOTS
where
    VALUE: GivenValues<SLOTS>,
{
    fn typed_list((values,): (VALUE,)) -> SLOTS {
        values.into_typed_list()
    }

    fn components((values,): (VALUE,)) -> GivenComponents {
        values.into_components()
    }
}

/// The given binds of a declaration, against what one stored call gives.
///
/// `TakesBinds` is [`TakesPartitions`], for the binds. The trait is
/// sealed: only this crate implements it.
#[diagnostic::on_unimplemented(
    message = "the call does not give the binds `{Self}` that the declaration takes",
    label = "give them with `.with_bind(..)` before this",
    note = "a `given` bind says that the caller gives the bind at each call"
)]
pub trait TakesBinds<GIVEN>: PrivateTrait<GIVEN> + Sized {
    /// The values as a list of their own types, for a typed call.
    #[doc(hidden)]
    fn typed_list(given: GIVEN) -> Self;

    /// The values as components of a context.
    #[doc(hidden)]
    fn components(given: GIVEN) -> GivenComponents;
}

/// A declaration that takes no bind, and a call that gives none.
impl TakesBinds<()> for () {
    fn typed_list((): ()) {}

    fn components((): ()) -> GivenComponents {
        GivenComponents::default()
    }
}

/// A declaration that takes a bind, and a call that gives none. No type
/// is a [`BindToGive`], so this call does not compile. The impl is here
/// for its error. The error names the bind that the call lacks.
impl<SLOT, REST> TakesBinds<()> for (SLOT, REST)
where
    SLOT: BindToGive,
    Self: AtMostFour,
{
    fn typed_list((): ()) -> Self {
        match SLOT::NONE {}
    }

    fn components((): ()) -> GivenComponents {
        match SLOT::NONE {}
    }
}

/// A bind that a stored call lacks.
///
/// `BindToGive` is [`PartitionToGive`], for the binds. No type implements
/// this trait.
#[diagnostic::on_unimplemented(
    message = "the call lacks a bind of the type `{Self}`: give it with `.with_bind(..)`",
    label = "add `.with_bind(..)` before this",
    note = "a `given` bind says that the caller gives the bind at each call",
    note = "give two or more binds as a tuple, in the order of the declaration"
)]
pub trait BindToGive {
    /// No value: no type implements this trait.
    #[doc(hidden)]
    const NONE: Infallible;
}

/// `T`, once the type of the output of a call is inferred.
///
/// `<OUTPUT as OnceInferred<T>>::Is` is `T` for every `OUTPUT`. A stored
/// call states a bound of its given values on it, with `OUTPUT` the type
/// that the call returns. Rust checks that bound only once the `let`
/// names `OUTPUT`. Then it reports the bound that failed with its own
/// message, such as the message of [`PartitionToGive`]. A bound on `T`
/// alone fails as soon as the call is awaited, and Rust then reports only
/// that the call "is not a future".
#[doc(hidden)]
pub trait OnceInferred<T> {
    /// `T`.
    type Is;
}

impl<OUTPUT, T> OnceInferred<T> for OUTPUT {
    type Is = T;
}

/// The value of `with_bind` fills the list.
impl<SLOTS, VALUE> TakesBinds<(VALUE,)> for SLOTS
where
    VALUE: GivenValues<SLOTS>,
{
    fn typed_list((values,): (VALUE,)) -> SLOTS {
        values.into_typed_list()
    }

    fn components((values,): (VALUE,)) -> GivenComponents {
        values.into_components()
    }
}

/// The values of one kind that a stored call has not given.
///
/// A stored call takes its partitions in one
/// [`with_partition`](crate::encrypt::StoredEncryptCall::with_partition),
/// and its binds in one `with_bind`. Before that call, the call has `()`
/// for the kind. Only `()` has this trait. The trait is sealed. So a
/// second `with_partition` does not compile.
#[diagnostic::on_unimplemented(
    message = "this call gives `{Self}` already",
    label = "a second value of the same kind",
    note = "call `with_partition` and `with_bind` once each. Give two values of one kind as a tuple, in the order of the declaration"
)]
pub trait NothingGiven: PrivateTrait {}

impl NothingGiven for () {}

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
