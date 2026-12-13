//! The [`TenantId`] partition.

use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::context::named;
use crate::context::{Given, IntoPartition, Label, Labelled};
use crate::{ContextPiece, IntoContext, IntoNonEmpty, MaybeEmpty};

/// The name of a [`TenantId`] in a context.
const TENANT_ID: &str = "tenant_id";

/// A [`TenantId`] as it is in a context: the pair of its name and `value`.
fn named<'a>(value: ContextPiece<'a>) -> ContextPiece<'a> {
    named::pair(TENANT_ID, value)
}

/// The value of the [`TenantId`] that `piece` is, or `None` when `piece` is
/// not the pair that [`named()`] makes.
#[cfg(feature = "dynamic")]
pub(crate) fn tenant_id_value<'p, 'a>(piece: &'p ContextPiece<'a>) -> Option<&'p ContextPiece<'a>> {
    named::value_of(TENANT_ID, piece)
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

/// A labelled tenant ID is a label. Its node is under `tenant_id`.
impl<T> Label for Labelled<TenantId<T>> {
    const KEY: &'static str = TENANT_ID;
}

/// So is a labelled tenant ID that the caller gives.
impl<T> Label for Labelled<Given<TenantId<T>>> {
    const KEY: &'static str = TENANT_ID;
}

/// As data, a tenant ID is a map with the one key `tenant_id`:
/// `{ "tenant_id": 42 }`.
#[cfg(feature = "dynamic")]
impl<T> serde::Serialize for TenantId<T>
where
    T: serde::Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        named::serialize(TENANT_ID, &self.0, serializer)
    }
}

/// A tenant ID is read from a map with the one key `tenant_id`. A map with
/// another key is refused.
#[cfg(feature = "dynamic")]
impl<'de, T> serde::Deserialize<'de> for TenantId<T>
where
    T: serde::Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        named::deserialize(TENANT_ID, deserializer).map(Self)
    }
}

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
    type GivenAtDecryption<Inner> = Inner;

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        Some(named(self.0.into_non_empty().into_context().into_owned()))
    }
}

/// A tenant ID that the caller gives at each call.
impl<T> IntoPartition for Given<TenantId<T>>
where
    T: IntoContext<'static> + MaybeEmpty,
{
    type Given<Inner> = (TenantId<T>, Inner);
    type GivenAtDecryption<Inner> = (TenantId<T>, Inner);

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::OuterContext;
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
                TenantId(42u64).into_declared(),
                Some(TenantId(42u64).into_context()),
                "a tenant ID in a declaration and one from the caller should be one context"
            );
        }

        #[test]
        fn takes_text_that_is_not_empty() {
            assert_eq!(
                TenantId(nonempty!("acme")).into_declared(),
                Some(pair("tenant_id", ContextPiece::Text("acme".into()))),
                "a tenant ID should be `(tenant_id, acme)`"
            );
        }

        #[test]
        fn keeps_the_type_of_an_integer() {
            assert_ne!(
                TenantId(42u64).into_declared(),
                TenantId(42u32).into_declared(),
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
            let values = GivenValues::<(TenantId<u64>, ())>::into_components(TenantId(42u64));
            let outer = OuterContext::empty().with_given_partitions(values);
            let partition = given::<TenantId<u64>>();

            assert_eq!(
                partition.into_declared(),
                None,
                "the declaration has no value"
            );
            assert_eq!(
                outer.preceded_by_partition(None, None).ciphertext(),
                Some(pair("tenant_id", ContextPiece::U64(42))),
                "the partition should be the tenant ID that the caller gave"
            );
        }
    }

    #[cfg(feature = "dynamic")]
    mod given_a_tenant_id_as_data {
        use serde_json::json;

        use super::*;

        #[test]
        fn is_written_under_its_name() {
            assert_eq!(
                serde_json::to_value(TenantId(42u64)).ok(),
                Some(json!({ "tenant_id": 42 })),
                "a tenant ID should be written under `tenant_id`"
            );
        }

        #[test]
        fn is_read_from_under_its_name() {
            let read: Option<TenantId<u64>> =
                serde_json::from_value(json!({ "tenant_id": 42 })).ok();

            assert_eq!(
                read,
                Some(TenantId(42)),
                "a tenant ID should be read from under `tenant_id`"
            );
        }

        #[test]
        fn is_read_back_from_its_pair_in_a_context() {
            let piece = TenantId(42u64).into_context();

            assert_eq!(
                tenant_id_value(&piece),
                Some(&ContextPiece::U64(42)),
                "the value of a tenant ID should be read back from its pair"
            );
        }

        #[test]
        fn is_not_read_from_the_name_of_another_kind() {
            let read: Result<TenantId<u64>, _> = serde_json::from_value(json!({ "unique_id": 42 }));

            assert!(
                read.is_err(),
                "the name of another kind should be refused, got: {read:?}"
            );
        }
    }
}
