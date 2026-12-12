//! A value of a context as data, with or without a label:
//! [`MaybeLabelled`].

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::{MapAccessDeserializer, SeqAccessDeserializer};
use serde::de::{DeserializeSeed, IntoDeserializer as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use vitaminc_protected::OpaqueDebug;

use super::path::Paths;
use super::DynamicValue;
use crate::__private::PrivateTrait;
use crate::context::{
    IntoBind, IntoPartition, IntoPath, Labelled, OuterContext, TenantId, UniqueId, LABEL,
};
use crate::{ContextPiece, StackCipherText};

/// A value of a context as data: the value alone, or the value as a
/// label.
///
/// A declaration in Rust says a label in its type: a `TenantId<u64>`, or
/// a `Labelled<TenantId<u64>>`. The data says which one only when the
/// program runs. So this type has both, and the data chooses one:
///
/// | The data | In Rust |
/// |---|---|
/// | `{ "tenant_id": 42 }` | `TenantId(42u64)` |
/// | `{ "label": { "tenant_id": 42 } }` | `label(TenantId(42u64))` |
///
/// Each of the two is the type that a declaration in Rust takes. A
/// partition, a bind or a path of this type runs the code of the one
/// that the data chose.
#[derive(Clone, PartialEq, Eq, OpaqueDebug)]
pub(super) enum MaybeLabelled<P> {
    /// The value alone. The encrypted value does not have it.
    Plain(#[non_sensitive] P),
    /// The value as a label. The encrypted value has it too.
    Label(#[non_sensitive] Labelled<P>),
}

impl<P> MaybeLabelled<P> {
    /// `value` as a label when `labelled`, and the value alone when not.
    pub(super) fn new(value: P, labelled: bool) -> Self {
        if labelled {
            Self::Label(Labelled(value))
        } else {
            Self::Plain(value)
        }
    }
}

impl<P> PrivateTrait for MaybeLabelled<P> {}

/// The path that the data chose: the list of segments, or the list as a
/// label.
impl IntoPath for MaybeLabelled<Paths> {
    fn preceding(self, outer: OuterContext) -> OuterContext {
        match self {
            Self::Plain(path) => path.preceding(outer),
            Self::Label(path) => path.preceding(outer),
        }
    }

    fn preceding_at_decryption(
        self,
        encrypted: &mut StackCipherText,
        outer: OuterContext,
    ) -> OuterContext {
        match self {
            Self::Plain(path) => path.preceding_at_decryption(encrypted, outer),
            Self::Label(path) => path.preceding_at_decryption(encrypted, outer),
        }
    }
}

/// The partition that the data chose: the tenant ID, or the tenant ID as
/// a label. The data has the value of both, so no call gives one.
impl IntoPartition for MaybeLabelled<TenantId<DynamicValue>> {
    type Given<Inner> = Inner;
    type GivenAtDecryption<Inner> = Inner;

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        match self {
            Self::Plain(partition) => partition.into_declared(),
            Self::Label(partition) => partition.into_declared(),
        }
    }

    fn into_partition(self, outer: &mut OuterContext) -> ContextPiece<'static> {
        match self {
            Self::Plain(partition) => partition.into_partition(outer),
            Self::Label(partition) => partition.into_partition(outer),
        }
    }

    fn into_partition_at_decryption(
        self,
        encrypted: &mut StackCipherText,
        outer: &mut OuterContext,
    ) -> ContextPiece<'static> {
        match self {
            Self::Plain(partition) => partition.into_partition_at_decryption(encrypted, outer),
            Self::Label(partition) => partition.into_partition_at_decryption(encrypted, outer),
        }
    }
}

/// The bind that the data chose: the unique ID, or the unique ID as a
/// label. The data has the value of both, so no call gives one.
impl IntoBind for MaybeLabelled<UniqueId<DynamicValue>> {
    type Given<Inner> = Inner;
    type GivenAtDecryption<Inner> = Inner;

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        match self {
            Self::Plain(bind) => bind.into_declared(),
            Self::Label(bind) => bind.into_declared(),
        }
    }

    fn into_bind(self, outer: &mut OuterContext) -> ContextPiece<'static> {
        match self {
            Self::Plain(bind) => bind.into_bind(outer),
            Self::Label(bind) => bind.into_bind(outer),
        }
    }

    fn into_bind_at_decryption(
        self,
        encrypted: &mut StackCipherText,
        outer: &mut OuterContext,
    ) -> ContextPiece<'static> {
        match self {
            Self::Plain(bind) => bind.into_bind_at_decryption(encrypted, outer),
            Self::Label(bind) => bind.into_bind_at_decryption(encrypted, outer),
        }
    }
}

/// The data of the one that this value is.
impl<P> Serialize for MaybeLabelled<P>
where
    P: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Plain(value) => value.serialize(serializer),
            Self::Label(label) => label.serialize(serializer),
        }
    }
}

/// A map whose first key is `label` is read as a label. Every other value
/// is read as the value alone.
///
/// Each of the two reads its own data. So the data of a value is refused
/// with the message of that value, with or without a label.
impl<'de, P> Deserialize<'de> for MaybeLabelled<P>
where
    P: Deserialize<'de>,
    Labelled<P>: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(Either(PhantomData))
    }
}

/// Reads a value alone, or a label of one.
struct Either<P>(PhantomData<fn() -> P>);

impl<'de, P> Visitor<'de> for Either<P>
where
    P: Deserialize<'de>,
    Labelled<P>: Deserialize<'de>,
{
    type Value = MaybeLabelled<P>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a value of a context, or a map with the one key `{LABEL}`"
        )
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        P::deserialize(SeqAccessDeserializer::new(seq)).map(MaybeLabelled::Plain)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let first: Option<String> = map.next_key()?;
        let labelled = first.as_deref() == Some(LABEL);
        let whole = MapAccessDeserializer::new(FromFirstKey { first, rest: map });
        if labelled {
            Labelled::deserialize(whole).map(MaybeLabelled::Label)
        } else {
            P::deserialize(whole).map(MaybeLabelled::Plain)
        }
    }
}

/// A map that was read up to its first key. It gives that key again, and
/// then the rest of the map.
///
/// [`Either`] reads the first key to choose what the map is. The value
/// that it chose then reads the whole map, the first key included.
struct FromFirstKey<A> {
    first: Option<String>,
    rest: A,
}

impl<'de, A> MapAccess<'de> for FromFirstKey<A>
where
    A: MapAccess<'de>,
{
    type Error = A::Error;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, A::Error>
    where
        K: DeserializeSeed<'de>,
    {
        match self.first.take() {
            Some(key) => seed.deserialize(key.into_deserializer()).map(Some),
            None => self.rest.next_key_seed(seed),
        }
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, A::Error>
    where
        V: DeserializeSeed<'de>,
    {
        self.rest.next_value_seed(seed)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tests::{pair, text, with_paths};

    type Partition = MaybeLabelled<TenantId<DynamicValue>>;
    type Bind = MaybeLabelled<UniqueId<DynamicValue>>;
    type Path = MaybeLabelled<Paths>;

    fn read<T>(data: serde_json::Value) -> Result<T, String>
    where
        T: serde::de::DeserializeOwned,
    {
        serde_json::from_value(data).map_err(|refused| refused.to_string())
    }

    fn written<T>(value: &T) -> Option<serde_json::Value>
    where
        T: Serialize,
    {
        serde_json::to_value(value).ok()
    }

    mod given_the_data_of_a_value_alone {
        use super::*;

        #[test]
        fn reads_a_partition_that_is_not_a_label() {
            let partition = read::<Partition>(json!({ "tenant_id": 42 }));

            assert!(
                matches!(partition, Ok(MaybeLabelled::Plain(_))),
                "a tenant ID alone should not be a label, got: {partition:?}"
            );
        }

        #[test]
        fn reads_a_path_that_is_not_a_label() {
            let path = read::<Path>(json!(["users", "email"]));

            assert!(
                matches!(path, Ok(MaybeLabelled::Plain(_))),
                "a list of segments alone should not be a label, got: {path:?}"
            );
        }

        #[test]
        fn writes_the_data_that_it_read() {
            let data = json!({ "unique_id": 9 });
            let bind = read::<Bind>(data.clone()).expect("the data is read");

            assert_eq!(
                written(&bind),
                Some(data),
                "a value alone should be written as it was read"
            );
        }

        #[test]
        fn adds_no_label() {
            let partition = read::<Partition>(json!({ "tenant_id": 42 })).expect("data is read");
            let mut outer = OuterContext::empty();

            let _ = partition.into_partition(&mut outer);

            assert_eq!(
                outer.labels(),
                [],
                "a value alone should not be a label of the context"
            );
        }
    }

    mod given_the_data_of_a_label {
        use super::*;

        #[test]
        fn reads_a_partition_that_is_a_label() {
            let partition = read::<Partition>(json!({ "label": { "tenant_id": 42 } }));

            assert!(
                matches!(partition, Ok(MaybeLabelled::Label(_))),
                "a tenant ID under `label` should be a label, got: {partition:?}"
            );
        }

        #[test]
        fn reads_a_path_that_is_a_label() {
            let path = read::<Path>(json!({ "label": ["users", "email"] }));

            assert!(
                matches!(path, Ok(MaybeLabelled::Label(_))),
                "a list of segments under `label` should be a label, got: {path:?}"
            );
        }

        #[test]
        fn writes_the_data_that_it_read() {
            let data = json!({ "label": { "unique_id": 9 } });
            let bind = read::<Bind>(data.clone()).expect("the data is read");

            assert_eq!(
                written(&bind),
                Some(data),
                "a label should be written as it was read"
            );
        }

        #[test]
        fn is_the_partition_that_it_is_with_no_label() {
            let labelled = read::<Partition>(json!({ "label": { "tenant_id": 42 } }));
            let plain = read::<Partition>(json!({ "tenant_id": 42 }));

            assert_eq!(
                labelled
                    .expect("the data is read")
                    .into_partition(&mut OuterContext::empty()),
                plain
                    .expect("the data is read")
                    .into_partition(&mut OuterContext::empty()),
                "a label should not change the partition"
            );
        }

        #[test]
        fn adds_the_label_of_a_partition() {
            let partition = read::<Partition>(json!({ "label": { "tenant_id": "acme" } }));
            let mut outer = OuterContext::empty();

            let _ = partition
                .expect("the data is read")
                .into_partition(&mut outer);

            assert_eq!(
                outer.labels(),
                [("tenant_id", text("acme"))],
                "the value should be the label under `tenant_id`"
            );
        }

        #[test]
        fn adds_the_label_of_a_bind() {
            let bind = read::<Bind>(json!({ "label": { "unique_id": "record-7" } }));
            let mut outer = OuterContext::empty();

            let _ = bind.expect("the data is read").into_bind(&mut outer);

            assert_eq!(
                outer.labels(),
                [("unique_id", text("record-7"))],
                "the value should be the label under `unique_id`"
            );
        }

        #[test]
        fn adds_the_label_of_a_path_and_the_same_context() {
            let path = read::<Path>(json!({ "label": ["users", "email"] }));

            let outer = path
                .expect("the data is read")
                .preceding(OuterContext::empty());

            assert_eq!(
                outer.labels(),
                [(
                    "path",
                    ContextPiece::List(vec![text("users"), text("email")])
                )],
                "the list of the segments should be the label under `path`"
            );
            assert_eq!(
                outer.ciphertext(),
                with_paths(["users", "email"]).ciphertext(),
                "a label should not change the context of the path"
            );
            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the context should be `(users, email)`"
            );
        }
    }

    mod given_data_that_is_neither {
        use super::*;

        #[test]
        fn refuses_another_key_with_the_message_of_the_value() {
            let refused = read::<Partition>(json!({ "unique_id": 9 })).err();
            let alone = read::<TenantId<DynamicValue>>(json!({ "unique_id": 9 })).err();

            assert!(
                refused.is_some(),
                "a bind should not be read as a partition"
            );
            assert_eq!(
                refused, alone,
                "the data should be refused as the value alone refuses it"
            );
        }

        #[test]
        fn refuses_a_label_of_another_kind() {
            let refused = read::<Partition>(json!({ "label": { "unique_id": 9 } })).err();

            assert!(
                refused
                    .as_deref()
                    .is_some_and(|message| message.contains("tenant_id")),
                "a labelled bind should not be read as a partition, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_label_with_a_second_key() {
            let refused =
                read::<Partition>(json!({ "label": { "tenant_id": 42 }, "tenant_id": 42 })).err();

            assert!(
                refused.is_some(),
                "a label with a second key should be refused"
            );
        }

        #[test]
        fn refuses_a_value_with_a_label_beside_it() {
            let refused =
                read::<Partition>(json!({ "tenant_id": 42, "label": { "tenant_id": 42 } })).err();

            assert!(
                refused.is_some(),
                "a value with a second key should be refused"
            );
        }

        #[test]
        fn refuses_a_label_with_an_empty_value() {
            let refused = read::<Partition>(json!({ "label": { "tenant_id": "" } })).err();

            assert!(
                refused.is_some(),
                "a label of an empty value should be refused"
            );
        }

        #[test]
        fn refuses_a_labelled_path_with_no_segment() {
            let refused = read::<Path>(json!({ "label": [] })).err();

            assert!(
                refused.is_some(),
                "a labelled path with no segment should be refused"
            );
        }

        #[test]
        fn refuses_a_value_that_is_no_map_and_no_list() {
            let refused = read::<Partition>(json!(42)).err();

            assert!(
                refused.is_some(),
                "a number should not be read as a partition"
            );
        }
    }
}
