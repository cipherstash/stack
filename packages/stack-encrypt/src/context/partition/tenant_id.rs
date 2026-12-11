//! The [`TenantId`] partition.

use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::context::{Given, IntoPartition, OuterContext};
use crate::{ContextPiece, IntoContext, IntoNonEmpty, MaybeEmpty};

/// The name of a [`TenantId`] in a context.
const TENANT_ID: &str = "tenant_id";

/// A [`TenantId`] as it is in a context: the pair of its name and `value`.
fn named<'a>(value: ContextPiece<'a>) -> ContextPiece<'a> {
    ContextPiece::List(vec![ContextPiece::Text(TENANT_ID.into()), value])
}

/// The ID of a tenant: a partition.
///
/// A value of one tenant does not decrypt as a value of another tenant,
/// and the terms of two tenants differ.
///
/// The value is in the declaration, or the caller gives it at each call:
///
/// ```
/// use stack_encrypt::context::{given, TenantId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::{nonempty, segment};
///
/// // The context is `(users, (tenant_id, acme))`.
/// let fixed = ciphertext()
///     .path(segment!("users"))
///     .partition(TenantId(nonempty!("acme")));
///
/// // The context is `(users, (tenant_id, tenant))`, for the tenant of each call.
/// let each_call = ciphertext()
///     .path(segment!("users"))
///     .partition(given::<TenantId<u64>>());
/// # let _ = (fixed, each_call);
/// ```
///
/// A value in the declaration is never empty: an integer, or a
/// [`NonEmpty`](crate::NonEmpty) value. Text that is not proven non-empty
/// does not compile:
///
/// ```compile_fail
/// use stack_encrypt::context::TenantId;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().path(segment!("users")).partition(TenantId("acme"));
/// ```
///
/// A tenant ID is not a bind. A bind is not in the context of a term, so
/// the terms of two tenants would be the same:
///
/// ```compile_fail
/// use stack_encrypt::context::TenantId;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext().path(segment!("users")).bind(TenantId(42u64));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, OpaqueDebug)]
pub struct TenantId<T>(#[non_sensitive] pub T);

impl<T> PrivateTrait for TenantId<T> {}

/// The pair of the name `tenant_id` and the value.
impl<'a, T> IntoContext<'a> for TenantId<T>
where
    T: IntoContext<'a>,
{
    fn into_context(self) -> ContextPiece<'a> {
        named(self.0.into_context())
    }
}

/// A tenant ID is empty when its value is empty. The name does not count.
impl<T> MaybeEmpty for TenantId<T>
where
    T: MaybeEmpty,
{
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A tenant ID in the declaration. Its value is never empty.
impl<'c, V> IntoPartition for TenantId<V>
where
    V: IntoNonEmpty,
    V::Value: IntoContext<'c>,
{
    type Given<Inner> = Inner;

    fn into_partition(self, _: &mut OuterContext) -> ContextPiece<'static> {
        named(self.0.into_non_empty().into_context().into_owned())
    }
}

/// A tenant ID that the caller gives at each call.
impl<T> IntoPartition for Given<TenantId<T>>
where
    T: IntoContext<'static> + MaybeEmpty,
{
    type Given<Inner> = (TenantId<T>, Inner);

    fn into_partition(self, outer: &mut OuterContext) -> ContextPiece<'static> {
        outer.take_given_partition()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{given, GivenValues};
    use crate::{nonempty, Label};

    fn pair(name: &'static str, value: ContextPiece<'static>) -> ContextPiece<'static> {
        ContextPiece::List(vec![ContextPiece::Text(name.into()), value])
    }

    mod given_a_tenant_id {
        use super::*;

        #[test]
        fn has_a_name_that_a_path_segment_can_be() {
            assert!(
                Label::check_segment(0, TENANT_ID).is_ok(),
                "the name should be plain text, so that a descriptor shows it as it is"
            );
        }

        #[test]
        fn is_the_pair_of_its_name_and_its_value_as_a_context() {
            assert_eq!(
                TenantId(42u64).into_context(),
                pair("tenant_id", ContextPiece::U64(42)),
                "a tenant ID should be `(tenant_id, 42)`"
            );
        }

        #[test]
        fn is_the_same_pair_as_a_partition() {
            assert_eq!(
                TenantId(42u64).into_partition(&mut OuterContext::empty()),
                TenantId(42u64).into_context(),
                "a tenant ID in a declaration and one from the caller should be one context"
            );
        }

        #[test]
        fn takes_text_that_is_not_empty() {
            assert_eq!(
                TenantId(nonempty!("acme")).into_partition(&mut OuterContext::empty()),
                pair("tenant_id", ContextPiece::Text("acme".into())),
                "a tenant ID should be `(tenant_id, acme)`"
            );
        }

        #[test]
        fn keeps_the_type_of_an_integer() {
            assert_ne!(
                TenantId(42u64).into_partition(&mut OuterContext::empty()),
                TenantId(42u32).into_partition(&mut OuterContext::empty()),
                "the width of an integer should be in the context"
            );
        }

        #[test]
        fn is_empty_when_its_value_is_empty() {
            assert!(
                TenantId(String::new()).is_empty(),
                "a tenant ID with empty text should be empty"
            );
            assert!(
                !TenantId(String::from("acme")).is_empty(),
                "a tenant ID with text should not be empty"
            );
        }

        #[test]
        fn shows_its_value_in_debug_output() {
            let shown = format!("{:?}", TenantId(42u64));

            assert!(
                shown.contains("42"),
                "a tenant ID is not a secret, so `Debug` should show it, got: {shown}"
            );
        }
    }

    mod given_a_tenant_id_that_the_caller_gives {
        use super::*;

        #[test]
        fn is_taken_out_of_the_outer_context() {
            let values = GivenValues::<(TenantId<u64>, ())>::into_parts(TenantId(42u64));
            let mut outer = OuterContext::empty().with_given_partitions(values);

            assert_eq!(
                given::<TenantId<u64>>().into_partition(&mut outer),
                pair("tenant_id", ContextPiece::U64(42)),
                "the partition should be the tenant ID that the caller gave"
            );
        }
    }
}
