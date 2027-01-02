//! A partition or a bind that the caller gives, as data: [`MaybeGiven`].
//! The values of one call, as data: [`DynamicGivenValues`].

use std::fmt;
use std::marker::PhantomData;

use recipher_aead::output::HNil;
use serde::de::value::MapAccessDeserializer;
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
#[cfg(feature = "test-support")]
use serde::{Serialize, Serializer};
use vitaminc_protected::OpaqueDebug;

use super::from_field::DynamicFromField;
use super::label::{FromFirstKey, MaybeLabelled};
use crate::__private::PrivateTrait;
use crate::context::{
    given, named, FieldValues, GivenValues, IntoBind, IntoPartition, Label, Labelled,
    NotReadFromAField, OuterContext, TenantId, UniqueId,
};
use crate::decrypt::{DecryptCall, ExpectsBind, ExpectsPartition, TypedDecryptCall};
use crate::dynamic::declaration::{DynamicDeclaration, DynamicValue};
use crate::dynamic::serde::{not_null, StrictMap};
use crate::encrypt::{self as adapters, EncryptCall, TypedEncryptCall};
use crate::{ContextPiece, Error, IntoContext as _};

/// The key of a component that the caller gives, as data.
const GIVEN: &str = "given";

/// A partition or a bind as data. The data has its value, the name of its kind
/// when the caller gives the value, or the name of a field of the record.
///
/// | The data | In a static declaration |
/// |---|---|
/// | `{ "tenant_id": 42 }` | `TenantId(42u64)` |
/// | `{ "given": "tenant_id" }` | `given::<TenantId<_>>()` |
/// | `{ "field": "tenant" }`, on a record | `from_field::<TenantId<_>>("tenant")` |
///
/// The reader of this type takes the first two. Only the reader of a record
/// makes the third: see [`MaybeFromField`](super::from_field::MaybeFromField).
///
/// `P` is the kind, such as a `TenantId<DynamicValue>`. The data names the
/// kind, so a partition that names the kind of a bind is refused when the
/// data is read.
#[derive(Clone, PartialEq, Eq, OpaqueDebug)]
pub(in crate::dynamic::declaration) enum MaybeGiven<P> {
    /// The data has the value.
    Stated(#[non_sensitive] P),
    /// The caller gives the value.
    Given,
    /// The record reads the value from one of its fields.
    FromField(#[non_sensitive] DynamicFromField),
}

impl<P> MaybeGiven<P>
where
    Labelled<P>: Label,
{
    /// A component of the kind `name` that the caller gives, or `None` when
    /// `P` is another kind.
    pub(in crate::dynamic::declaration) fn of_kind(name: &str) -> Option<Self> {
        (name == <Labelled<P> as Label>::KEY).then_some(Self::Given)
    }
}

impl<P> MaybeGiven<P> {
    /// The field that the record reads the value from, if it reads one.
    fn read_field(&self) -> Option<&DynamicFromField> {
        match self {
            Self::FromField(field) => Some(field),
            Self::Stated(_) | Self::Given => None,
        }
    }
}

impl<P> PrivateTrait for MaybeGiven<P> {}

/// A labelled partition has the key of its kind, whoever gives its value.
impl Label for Labelled<MaybeGiven<TenantId<DynamicValue>>> {
    const KEY: &'static str = <Labelled<TenantId<DynamicValue>> as Label>::KEY;
}

/// A labelled bind has the key of its kind, whoever gives its value.
impl Label for Labelled<MaybeGiven<UniqueId<DynamicValue>>> {
    const KEY: &'static str = <Labelled<UniqueId<DynamicValue>> as Label>::KEY;
}

/// The partition that the data chose: the value in the data, the value of the
/// caller, or the value of a field.
impl IntoPartition for MaybeGiven<TenantId<DynamicValue>> {
    type Given<Inner> = Inner;
    type Source = NotReadFromAField;
    type GivenAtDecryption<Inner> = Inner;

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        match self {
            Self::Stated(value) => value.into_declared(),
            Self::Given => given::<TenantId<DynamicValue>>().into_declared(),
            Self::FromField(_) => None,
        }
    }

    fn read_from(&self, fields: &FieldValues<'_>) -> Result<Option<ContextPiece<'static>>, Error> {
        self.read_field()
            .map(|field| field.read(fields))
            .transpose()
            .map(|value| value.map(|value| TenantId(value).into_context()))
    }
}

/// The bind that the data chose: the value in the data, the value of the
/// caller, or the value of a field.
impl IntoBind for MaybeGiven<UniqueId<DynamicValue>> {
    type Given<Inner> = Inner;
    type Source = NotReadFromAField;
    type GivenAtDecryption<Inner> = Inner;

    fn into_declared(self) -> Option<ContextPiece<'static>> {
        match self {
            Self::Stated(value) => value.into_declared(),
            Self::Given => given::<UniqueId<DynamicValue>>().into_declared(),
            Self::FromField(_) => None,
        }
    }

    fn read_from(&self, fields: &FieldValues<'_>) -> Result<Option<ContextPiece<'static>>, Error> {
        self.read_field()
            .map(|field| field.read(fields))
            .transpose()
            .map(|value| value.map(|value| UniqueId(value).into_context()))
    }
}

impl<P> MaybeLabelled<MaybeGiven<P>>
where
    Labelled<MaybeGiven<P>>: Label,
{
    /// The key of this component when it is a label that the caller gives.
    pub(in crate::dynamic::declaration) fn given_label(&self) -> Option<&'static str> {
        matches!(self, Self::Label(Labelled(MaybeGiven::Given)))
            .then_some(<Labelled<MaybeGiven<P>> as Label>::KEY)
    }

    /// The key of this component when it is a label whose value is in the
    /// data.
    pub(in crate::dynamic::declaration) fn stated_label(&self) -> Option<&'static str> {
        matches!(self, Self::Label(Labelled(MaybeGiven::Stated(_))))
            .then_some(<Labelled<MaybeGiven<P>> as Label>::KEY)
    }

    /// Whether the caller gives the value of this component.
    pub(in crate::dynamic::declaration) fn is_given(&self) -> bool {
        matches!(
            self,
            Self::Plain(MaybeGiven::Given) | Self::Label(Labelled(MaybeGiven::Given))
        )
    }
}

impl<P> MaybeLabelled<MaybeGiven<P>> {
    /// The field that the record reads this component from, if it reads one.
    pub(in crate::dynamic::declaration) fn read_field(&self) -> Option<&DynamicFromField> {
        match self {
            Self::Plain(component) | Self::Label(Labelled(component)) => component.read_field(),
        }
    }

    /// Whether the record reads this component from a field.
    pub(in crate::dynamic::declaration) fn reads_a_field(&self) -> bool {
        self.read_field().is_some()
    }
}

/// The partition of a dynamic declaration.
pub(in crate::dynamic::declaration) type Partition =
    MaybeLabelled<MaybeGiven<TenantId<DynamicValue>>>;

/// The bind of a dynamic declaration.
pub(in crate::dynamic::declaration) type Bind = MaybeLabelled<MaybeGiven<UniqueId<DynamicValue>>>;

/// `outer` with `partition`, added by the adapter of a static declaration.
pub(in crate::dynamic::declaration) fn with_partition(
    outer: OuterContext,
    partition: Option<Partition>,
) -> OuterContext {
    match partition {
        Some(partition) => adapters::Partition((), partition).inside(outer).1,
        None => outer,
    }
}

/// `outer` with `bind`, added by the adapter of a static declaration.
pub(in crate::dynamic::declaration) fn with_bind(
    outer: OuterContext,
    bind: Option<Bind>,
) -> OuterContext {
    match bind {
        Some(bind) => adapters::Bind((), bind).inside(outer).1,
        None => outer,
    }
}

/// `outer` with `partition` and `bind`, each added by the adapter of a
/// static declaration. A `given` component takes its value from `outer`, as
/// a `given` one of a static declaration does.
///
/// The compiler checks the values of a static call. The checks here are the
/// same rules, for a declaration that is read when the code runs. They run
/// before any key is requested.
///
/// # Errors
///
/// - [`GivenError::NoValue`] when a component took no value;
/// - [`GivenError::ExtraValue`] when a value is left over, or when the call
///   expects a label that neither the declaration nor its record has.
pub(in crate::dynamic::declaration) fn with_components(
    outer: OuterContext,
    partition: Option<Partition>,
    bind: Option<Bind>,
) -> Result<OuterContext, GivenError> {
    let outer = with_bind(outer, bind);
    let left_over = outer.has_a_given_bind_left();
    let outer = checked::<UniqueId<DynamicValue>>(outer, left_over)?;

    let outer = with_partition(outer, partition);
    let left_over = outer.has_a_given_partition_left();
    checked::<TenantId<DynamicValue>>(outer, left_over)
}

/// `outer` for a value in the clear. Such a value has no context.
///
/// # Errors
///
/// [`GivenError::ExtraValue`] when the call gives a value, or expects a
/// label that the record of the value does not have.
pub(in crate::dynamic::declaration) fn with_no_component(
    outer: OuterContext,
) -> Result<OuterContext, GivenError> {
    with_components(outer, None, None)
}

/// `outer`, after the component of the kind `P` has taken its value.
/// `left_over` says that `outer` has a value of this kind that no component
/// took.
///
/// The call can expect a label that `outer` has. That label can be of the
/// record that the declaration is a field of.
fn checked<P>(outer: OuterContext, left_over: bool) -> Result<OuterContext, GivenError>
where
    Labelled<P>: Label,
{
    let key = <Labelled<P> as Label>::KEY;
    if outer.lacks_a_given_value() {
        Err(GivenError::NoValue(key))
    } else if left_over || (outer.expects(key) && !outer.has_a_label(key)) {
        Err(GivenError::ExtraValue(key))
    } else {
        Ok(outer)
    }
}

#[cfg(feature = "test-support")]
impl<P> Serialize for MaybeGiven<P>
where
    P: Serialize,
    Labelled<P>: Label,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Stated(value) => value.serialize(serializer),
            Self::Given => named::serialize(GIVEN, &<Labelled<P> as Label>::KEY, serializer),
            Self::FromField(field) => field.serialize(serializer),
        }
    }
}

/// A map whose first key is `given` is read as the name of a kind. Every
/// other map is read as the value, and refused with the message of the
/// value.
impl<'de, P> Deserialize<'de> for MaybeGiven<P>
where
    P: Deserialize<'de>,
    Labelled<P>: Label,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(ValueOrGiven(PhantomData))
    }
}

/// Reads the value of a component, or the kind of a given one.
struct ValueOrGiven<P>(PhantomData<fn() -> P>);

impl<'de, P> Visitor<'de> for ValueOrGiven<P>
where
    P: Deserialize<'de>,
    Labelled<P>: Label,
{
    type Value = MaybeGiven<P>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a map with the one key `{}` or `{GIVEN}`",
            <Labelled<P> as Label>::KEY
        )
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let first: Option<String> = map.next_key()?;
        let given = first.as_deref() == Some(GIVEN);
        let whole = MapAccessDeserializer::new(FromFirstKey { first, rest: map });
        if !given {
            return P::deserialize(whole).map(MaybeGiven::Stated);
        }
        let name: String = named::deserialize(GIVEN, whole)?;
        MaybeGiven::of_kind(&name).ok_or_else(|| {
            A::Error::custom(format_args!(
                "unknown kind `{name}`, expected `{}`",
                <Labelled<P> as Label>::KEY
            ))
        })
    }
}

/// The partition and the bind that the caller gives for one call, as data.
///
/// ```json
/// { "partition": { "tenant_id": 42 }, "bind": { "unique_id": 9 } }
/// ```
///
/// Each key can be absent. A key that is present has a value: a null is
/// refused. The data is a map. A list of the values is refused.
///
/// Each value is a [`DynamicValue`], as a value in a declaration is.
///
/// # The type of an integer
///
/// The type of an integer is in the context: its width, and whether it has
/// a sign. The declaration does not state the type of a `given` value. So
/// give an integer of the same type each time. An integer of another type
/// is another context. The value does not decrypt under it.
///
/// JSON has no integer types. A JSON number is read as a `u64`, or as an
/// `i64` when it is negative. A frame keeps the type:
///
/// | A static declaration takes | Give the value in |
/// |---|---|
/// | A `u64`, or a negative `i64` | JSON or a frame |
/// | An `i64` that is not negative | A frame |
/// | An integer of another width | A frame |
///
/// # The calls that take the values
///
/// `with_given` takes the values. Each call of a
/// [`DynamicDeclaration`] has the method: the
/// calls of `encrypt` and `decrypt`, and their typed calls. A
/// [`DynamicSequence`](crate::dynamic::DynamicSequence) in the data takes the values
/// too. The caller gives them once, and every element has them. An empty
/// sequence is refused when a value is missing, as a sequence with an
/// element is. A [`DynamicRecord`](crate::dynamic::DynamicRecord) takes the values for
/// every field. A field of a record has no `given` component of its own. A
/// record takes no value for a component that it reads from a field.
///
/// Two calls have no `with_given`: a call of a
/// [`DynamicCiphertext`](crate::dynamic::DynamicCiphertext) alone, and a call of a
/// static `sequence().each(..)` over a `DynamicDeclaration`. The ciphertext
/// refuses data that has a `given` component, with [`GivenError::NoValue`].
/// The static sequence refuses each element so. Use a sequence in the data
/// for data that has one.
///
/// One declaration serves every tenant:
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::dynamic::{DynamicDeclaration, DynamicGivenValues};
/// use stack_encrypt::encrypt::EncryptionDeclaration as _;
/// use stack_encrypt::StackCipher;
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let email: DynamicDeclaration = serde_json::from_str(
///     r#"{ "ciphertext": { "path": ["users"], "partition": { "given": "tenant_id" } } }"#,
/// )?;
/// let tenant: DynamicGivenValues =
///     serde_json::from_str(r#"{ "partition": { "tenant_id": 42 } }"#)?;
///
/// let encrypted = email
///     .clone()
///     .encrypt("ada@example.com", &cipher.default_keyset())
///     .with_given(tenant.clone())
///     .await?;
/// let opened: String = email
///     .decrypt(encrypted, &cipher)
///     .with_given(tenant)
///     .await?;
///
/// assert_eq!(opened, "ada@example.com");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
///
/// # The values that a decrypt call expects
///
/// A label is written in the clear, beside the encrypted value. At
/// decryption, the value of a `given` label is read from there. So
/// `with_given` takes no value for it. Say the value that the label must have
/// with [`expect`](crate::decrypt::DecryptCall::expect), as for a static
/// declaration. The call compares the two, and refuses a label that differs.
///
/// A typed decrypt call needs an `expect` for each `given` label. Without one,
/// the call would decrypt under whatever value the label states. A partition
/// that a record reads from a field needs one for the same reason: see
/// [`DynamicRecord`](crate::dynamic::DynamicRecord).
///
/// A label whose value is in the data takes no `expect` in a typed decrypt
/// call, with a value or with [`any`](crate::decrypt::any()). The call
/// compares the label with the value in the data. A call with such an
/// `expect` is refused with [`GivenError::ExtraValue`], before any key
/// request.
///
/// ```
/// use stack_encrypt::context::TenantId;
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::dynamic::DynamicDeclaration;
/// use stack_encrypt::{Pending, StackCipher, StackCipherText};
///
/// fn open<K>(
///     email: DynamicDeclaration,
///     encrypted: StackCipherText,
///     cipher: &StackCipher<K>,
/// ) -> Pending<'_, String, K> {
///     // The data is `"partition": { "label": { "given": "tenant_id" } }`.
///     email
///         .decrypt(encrypted, cipher)
///         .expect(TenantId(42u64))
///         .pending()
/// }
/// ```
///
/// # What is refused when the call runs
///
/// The values must fit the declaration. A call whose values do not fit is
/// refused with [`Error::Other`]. The error has a
/// [`GivenError`] in it. No key is requested.
#[derive(Clone, Default, PartialEq, Eq, OpaqueDebug)]
pub struct DynamicGivenValues(#[non_sensitive] ValuesData);

/// The keys of [`DynamicGivenValues`].
#[derive(Clone, Default, PartialEq, Eq, OpaqueDebug, Deserialize)]
#[serde(
    deny_unknown_fields,
    default,
    expecting = "a map with the optional keys `partition` and `bind`"
)]
struct ValuesData {
    #[non_sensitive]
    #[serde(deserialize_with = "not_null")]
    partition: Option<TenantId<DynamicValue>>,
    #[non_sensitive]
    #[serde(deserialize_with = "not_null")]
    bind: Option<UniqueId<DynamicValue>>,
}

impl<'de> Deserialize<'de> for DynamicGivenValues {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        StrictMap::deserialize(deserializer).map(|StrictMap(values)| Self(values))
    }
}

impl DynamicGivenValues {
    /// `outer` with these values, as a static call adds the values that it
    /// is given.
    fn given_to(self, outer: OuterContext) -> OuterContext {
        let ValuesData { partition, bind } = self.0;
        outer
            .with_given_partitions(
                partition
                    .map(GivenValues::into_components)
                    .unwrap_or_default(),
            )
            .with_given_binds(bind.map(GivenValues::into_components).unwrap_or_default())
    }
}

/// Adds `with_given` to each call of a [`DynamicDeclaration`].
macro_rules! calls_take_given_values {
    ($([$($parameter:ident),*] $call:ident<$($argument:ty),*>),+ $(,)?) => {$(
        impl<'a, $($parameter),*> $call<'a, $($argument),*> {
            /// Give the partition and the bind that the data takes from
            /// the caller.
            ///
            /// A dynamic declaration can have a `given` component:
            /// `"partition": { "given": "tenant_id" }`. `values` has the
            /// value of each one. See [`DynamicGivenValues`] for an
            /// example.
            ///
            /// Call it once, with every value. A second call replaces the
            /// values of the first.
            ///
            /// # What is refused when the call runs
            ///
            /// The call returns [`Error::Other`](crate::Error::Other) with
            /// a [`GivenError`] in it, before any key is requested, when:
            ///
            /// - a `given` component has no value in `values`;
            /// - `values` has a value that no `given` component takes. At
            ///   decryption, a `given` label takes none.
            pub fn with_given(self, values: DynamicGivenValues) -> Self {
                self.with_outer(|outer| values.given_to(outer))
            }
        }
    )+};
}

calls_take_given_values!(
    [K] EncryptCall<DynamicDeclaration, K, (), ()>,
    [K] TypedEncryptCall<DynamicDeclaration, K, (), ()>,
    [T, K] DecryptCall<DynamicDeclaration, T, K, (), ()>,
    [T, K, EXPECTED] TypedDecryptCall<DynamicDeclaration, T, K, (), (), EXPECTED>,
);

/// The caller can say what the labelled partition must be. The data says
/// only when the code runs whether it has that label, so the fold checks it.
impl<T> ExpectsPartition<TenantId<T>> for DynamicDeclaration {
    type Expected = HNil;
}

/// The caller can say what the labelled bind must be. See the impl for the
/// partition.
impl<T> ExpectsBind<UniqueId<T>> for DynamicDeclaration {
    type Expected = HNil;
}

/// Why the values of a call do not fit a
/// [`DynamicDeclaration`].
///
/// The call returns it in [`Error::Other`], before any
/// key is requested:
///
/// ```
/// use stack_encrypt::dynamic::GivenError;
/// use stack_encrypt::Error;
///
/// fn why(refused: &Error) -> Option<&GivenError> {
///     match refused {
///         Error::Other(inside) => inside.downcast_ref(),
///         _ => None,
///     }
/// }
/// # let _ = why;
/// ```
///
/// Each variant has the name of the kind, such as `tenant_id`. No variant
/// has a value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GivenError {
    /// The call needs a value of this kind from the caller, and has none.
    ///
    /// The method that takes the value depends on the component:
    ///
    /// | The component | To encrypt | To decrypt, in a typed call |
    /// |---|---|---|
    /// | `given`, and not a label | `with_given` | `with_given` |
    /// | A `given` label | `with_given` | [`expect`](crate::decrypt::TypedDecryptCall::expect) |
    /// | A partition that a record reads from a field | Nothing: the record has the value | [`expect`](crate::decrypt::TypedDecryptCall::expect) |
    ///
    /// [`DynamicGivenValues`] says why a decrypt call needs an `expect`.
    ///
    /// A [`DynamicSequence`](crate::dynamic::DynamicSequence) in the data is refused
    /// so when it has no element too.
    ///
    /// Two calls have no `with_given`. A call of a
    /// [`DynamicCiphertext`](crate::dynamic::DynamicCiphertext) alone returns this
    /// error when its data has a `given` component. A call of a static
    /// `sequence().each(..)` over a [`DynamicDeclaration`] returns it for the
    /// first element. With no element, that call is not refused.
    #[error(
        "the call has no value for `{0}`: give one with `with_given`. To decrypt with a label, or \
         with a partition that is read from a field, give the expected value with `expect`"
    )]
    NoValue(&'static str),
    /// The call gives or expects a value of this kind, and no component of
    /// the declaration takes it.
    ///
    /// The declaration has no such component, or states its value. At
    /// decryption, a `given` label takes no value from `with_given`: the
    /// encrypted value has it. Use
    /// [`expect`](crate::decrypt::DecryptCall::expect) for a label. An
    /// `expect` for a component that is not a label is refused so too.
    ///
    /// In a typed decrypt call, an `expect` for a label whose value is in the
    /// data is refused so, with a value or with
    /// [`any`](crate::decrypt::any()). The call compares the label with the
    /// value in the data.
    ///
    /// A call of a static `sequence().each(..)` over a [`DynamicDeclaration`]
    /// returns this error for the first element. With no element, that call is
    /// not refused.
    ///
    /// A record can read a component from one of its fields. That component
    /// takes no value from `with_given`. A partition that is read so takes an
    /// `expect`, with a label or without one. A bind that is read so takes
    /// none. See [`DynamicRecord`](crate::dynamic::DynamicRecord).
    #[error(
        "the declaration takes no `{0}` from this call: remove it from `with_given`, or remove \
         its `expect`"
    )]
    ExtraValue(&'static str),
}

/// The refusal is the caller's to correct. The error of the call has it as
/// it is, so the caller can read it back.
impl From<GivenError> for Error {
    fn from(refused: GivenError) -> Self {
        Self::Other(Box::new(refused))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use vitaminc_protected::Controlled as _;

    use super::*;

    type Partition = MaybeGiven<TenantId<DynamicValue>>;
    type Bind = MaybeGiven<UniqueId<DynamicValue>>;

    fn read<T>(data: serde_json::Value) -> Result<T, String>
    where
        T: serde::de::DeserializeOwned,
    {
        serde_json::from_value(data).map_err(|refused| refused.to_string())
    }

    /// [`read`], from the frame of `data`.
    fn read_frame<T>(data: &serde_json::Value) -> Result<T, String>
    where
        T: serde::de::DeserializeOwned,
    {
        let frame = recipher_frame::serde::to_vec(data).expect("the data has a frame");
        recipher_frame::serde::from_slice(frame.risky_ref()).map_err(|refused| refused.to_string())
    }

    fn tenant() -> TenantId<DynamicValue> {
        read(json!({ "tenant_id": 42 })).expect("the data is a tenant ID")
    }

    mod given_the_data_of_a_component {
        use super::*;

        #[test]
        fn reads_the_name_of_its_kind_as_given() {
            assert_eq!(
                read::<Partition>(json!({ "given": "tenant_id" })),
                Ok(MaybeGiven::Given),
                "a partition should name the kind `tenant_id`"
            );
            assert_eq!(
                read::<Bind>(json!({ "given": "unique_id" })),
                Ok(MaybeGiven::Given),
                "a bind should name the kind `unique_id`"
            );
        }

        #[test]
        fn reads_a_value_as_stated() {
            assert_eq!(
                read::<Partition>(json!({ "tenant_id": 42 })),
                Ok(MaybeGiven::Stated(tenant())),
                "a map with the name of the kind should be the value"
            );
        }

        #[test]
        fn writes_the_data_that_it_read() {
            for data in [json!({ "given": "tenant_id" }), json!({ "tenant_id": 42 })] {
                let component = read::<Partition>(data.clone()).expect("the data is read");

                assert_eq!(
                    serde_json::to_value(component).ok(),
                    Some(data),
                    "a component should be written as it was read"
                );
            }
        }

        #[test]
        fn refuses_the_kind_of_the_other_component() {
            assert_eq!(
                read::<Partition>(json!({ "given": "unique_id" })),
                Err("unknown kind `unique_id`, expected `tenant_id`".to_owned()),
                "a partition should not name the kind of a bind"
            );
            assert_eq!(
                read::<Bind>(json!({ "given": "tenant_id" })),
                Err("unknown kind `tenant_id`, expected `unique_id`".to_owned()),
                "a bind should not name the kind of a partition"
            );
        }

        #[test]
        fn refuses_another_shape() {
            for data in [
                json!(null),
                json!(["tenant_id"]),
                json!("given"),
                json!({}),
                json!({ "given": null }),
                json!({ "given": ["tenant_id"] }),
                json!({ "given": { "tenant_id": 42 } }),
                json!({ "given": "tenant_id", "tenant_id": 42 }),
                json!({ "tenant_id": 42, "given": "tenant_id" }),
            ] {
                let refused = read::<Partition>(data.clone());

                assert!(
                    refused.is_err(),
                    "{data} should be refused, got: {refused:?}"
                );
            }
        }
    }

    mod given_the_values_of_a_call {
        use super::*;

        #[test]
        fn reads_each_value_under_its_component() {
            let values = read::<DynamicGivenValues>(json!({
                "partition": { "tenant_id": 42 },
                "bind": { "unique_id": 9 },
            }))
            .expect("the data is read");

            assert_eq!(
                values.0.partition,
                Some(tenant()),
                "the partition should be the tenant ID"
            );
            assert!(values.0.bind.is_some(), "the bind should be read");
        }

        #[test]
        fn reads_an_empty_map_as_no_value() {
            assert_eq!(
                read(json!({})),
                Ok(DynamicGivenValues::default()),
                "each key can be absent"
            );
        }

        #[test]
        fn refuses_another_shape() {
            for data in [
                json!(null),
                json!([]),
                json!([{ "tenant_id": 42 }, { "unique_id": 9 }]),
                json!({ "partition": null }),
                json!({ "bind": null }),
                json!({ "partition": [42] }),
                json!({ "partition": { "tenant_id": null } }),
                json!({ "partition": { "tenant_id": "" } }),
                json!({ "partition": { "unique_id": 9 } }),
                json!({ "bind": { "tenant_id": 42 } }),
                json!({ "partition": { "given": "tenant_id" } }),
                json!({ "tenant_id": 42 }),
            ] {
                for refused in [read::<DynamicGivenValues>(data.clone()), read_frame(&data)] {
                    assert!(
                        refused.is_err(),
                        "{data} should be refused, got: {refused:?}"
                    );
                }
            }
        }

        #[test]
        fn says_which_form_it_expected() {
            for (data, expected) in [
                (
                    json!([{ "tenant_id": 42 }, { "unique_id": 9 }]),
                    "expected a map with the optional keys `partition` and `bind`",
                ),
                (
                    json!(null),
                    "expected a map with the optional keys `partition` and `bind`",
                ),
                (
                    json!({ "partition": null }),
                    "expected a map with the one key `tenant_id`",
                ),
                (
                    json!({ "bind": null }),
                    "expected a map with the one key `unique_id`",
                ),
            ] {
                for refused in [read::<DynamicGivenValues>(data.clone()), read_frame(&data)] {
                    assert!(
                        refused
                            .as_ref()
                            .is_err_and(|message| message.contains(expected)),
                        "{data} should be refused with `{expected}`, got: {refused:?}"
                    );
                }
            }
        }
    }

    mod given_a_component_that_a_record_reads_from_a_field {
        use super::*;
        use crate::context::FieldValue;
        use crate::encrypt::StatedPlaintext;
        use crate::tests::{pair, text};

        fn of_a_field<P>() -> MaybeGiven<P> {
            DynamicFromField::of("id".to_owned(), StatedPlaintext::of::<u32>())
                .map(MaybeGiven::FromField)
                .expect("an ID can be a `u32`")
        }

        #[test]
        fn is_the_value_of_the_field_under_the_name_of_its_kind() {
            let fields = FieldValues::none().with_field("id", FieldValue::staged(true, &7u32));
            let (partition, bind): (Partition, Bind) = (of_a_field(), of_a_field());

            assert_eq!(
                partition.read_from(&fields).ok(),
                Some(Some(pair(text("tenant_id"), ContextPiece::U32(7)))),
                "the partition should be a tenant ID"
            );
            assert_eq!(
                bind.read_from(&fields).ok(),
                Some(Some(pair(text("unique_id"), ContextPiece::U32(7)))),
                "the bind should be a unique ID"
            );
            assert_eq!(partition.into_declared(), None, "the data has no value");
            assert_eq!(bind.into_declared(), None, "the data has no value");
        }

        #[test]
        fn is_not_given_and_any_other_component_reads_no_field() {
            let from_a_field: super::super::Partition = MaybeLabelled::new(of_a_field(), true);

            assert!(from_a_field.reads_a_field(), "it reads a field");
            assert!(!from_a_field.is_given(), "the caller gives no value");
            assert_eq!(
                from_a_field.given_label(),
                None,
                "the caller gives no label"
            );
            for other in [Partition::Given, Partition::Stated(tenant())] {
                assert_eq!(
                    other.read_from(&FieldValues::none()).ok(),
                    Some(None),
                    "{other:?} should read no field"
                );
            }
        }

        #[test]
        fn is_not_read_by_the_reader_of_a_ciphertext() {
            for refused in [
                read::<Partition>(json!({ "field": "id" })),
                read_frame(&json!({ "field": "id" })),
            ] {
                assert!(
                    refused.is_err(),
                    "only a record has fields, got: {refused:?}"
                );
            }
        }
    }

    mod given_the_components_and_the_values_of_a_call {
        use super::*;
        use crate::tests::{pair, text};

        /// A `given` component. It is a label when `labelled`.
        fn taken<P>(labelled: bool) -> Option<MaybeLabelled<MaybeGiven<P>>> {
            Some(MaybeLabelled::new(MaybeGiven::Given, labelled))
        }

        /// The partition 42, stated in the data.
        fn stated() -> Option<super::super::Partition> {
            Some(MaybeLabelled::new(MaybeGiven::Stated(tenant()), false))
        }

        /// The context of a call with the values `data`.
        fn call(data: serde_json::Value) -> OuterContext {
            read::<DynamicGivenValues>(data)
                .expect("the data has the values of a call")
                .given_to(OuterContext::empty())
        }

        fn tenant_and_row() -> OuterContext {
            call(json!({ "partition": { "tenant_id": 42 }, "bind": { "unique_id": 9 } }))
        }

        /// The refusal of the components, or `None` when they fit.
        fn refusal(
            outer: OuterContext,
            partition: Option<super::super::Partition>,
            bind: Option<super::super::Bind>,
        ) -> Option<GivenError> {
            with_components(outer, partition, bind).err()
        }

        #[test]
        fn puts_each_value_in_its_component_and_in_its_label() {
            let outer = with_components(tenant_and_row(), taken(false), taken(true))
                .expect("the values fit the components");

            assert_eq!(
                outer.ciphertext(),
                Some(pair(
                    pair(text("tenant_id"), ContextPiece::U64(42)),
                    pair(text("unique_id"), ContextPiece::U64(9)),
                )),
                "the context should have the tenant ID, then the unique ID"
            );
            assert_eq!(
                outer.labels(),
                [("unique_id", ContextPiece::U64(9))],
                "the label should have the value of the call"
            );
        }

        #[test]
        fn is_the_context_of_the_same_value_in_the_data() {
            let given = with_components(
                call(json!({ "partition": { "tenant_id": 42 } })),
                taken(false),
                None,
            );
            let stated = with_components(OuterContext::empty(), stated(), None);

            assert_eq!(
                given.map(|outer| outer.ciphertext()),
                stated.map(|outer| outer.ciphertext()),
                "a value from the call and a value in the data should give one context"
            );
        }

        #[test]
        fn refuses_a_missing_value_by_the_name_of_its_kind() {
            assert_eq!(
                [
                    refusal(
                        call(json!({ "bind": { "unique_id": 9 } })),
                        taken(false),
                        taken(true),
                    ),
                    refusal(
                        call(json!({ "partition": { "tenant_id": 42 } })),
                        taken(false),
                        taken(true),
                    ),
                ],
                [
                    Some(GivenError::NoValue("tenant_id")),
                    Some(GivenError::NoValue("unique_id")),
                ],
                "each missing value should be refused with its kind"
            );
        }

        #[test]
        fn refuses_a_value_that_no_given_component_takes() {
            let tenant = || call(json!({ "partition": { "tenant_id": 42 } }));
            let row = || call(json!({ "bind": { "unique_id": 9 } }));

            assert_eq!(
                [
                    refusal(tenant(), stated(), None),
                    refusal(row(), stated(), None),
                    with_no_component(tenant()).err(),
                    with_no_component(row()).err(),
                ],
                [
                    Some(GivenError::ExtraValue("tenant_id")),
                    Some(GivenError::ExtraValue("unique_id")),
                    Some(GivenError::ExtraValue("tenant_id")),
                    Some(GivenError::ExtraValue("unique_id")),
                ],
                "a value that is not used should be refused with its kind"
            );
        }

        #[test]
        fn takes_no_value_for_a_label_at_decryption() {
            let with_a_value = tenant_and_row().at_decryption();
            let with_none = OuterContext::empty().at_decryption();

            assert_eq!(
                [
                    refusal(with_a_value, taken(true), taken(true)),
                    refusal(with_none.clone(), taken(true), taken(true)),
                    refusal(with_none, taken(false), taken(true)),
                ],
                [
                    Some(GivenError::ExtraValue("unique_id")),
                    None,
                    Some(GivenError::NoValue("tenant_id")),
                ],
                "only a component that is not a label should take a value"
            );
        }

        #[test]
        fn refuses_what_the_call_expects_of_a_component_that_is_not_a_label() {
            let expecting = |component| OuterContext::empty().at_decryption().expecting(component);
            let tenant = || expecting(pair(text("tenant_id"), ContextPiece::U64(42)));
            let row = || expecting(pair(text("unique_id"), ContextPiece::U64(9)));

            assert_eq!(
                [
                    refusal(tenant(), stated(), None),
                    refusal(row(), None, None),
                    refusal(tenant(), taken(true), None),
                ],
                [
                    Some(GivenError::ExtraValue("tenant_id")),
                    Some(GivenError::ExtraValue("unique_id")),
                    None,
                ],
                "only a label should have a value that the call expects"
            );
        }
    }

    mod given_a_field_of_a_record_with_a_label {
        use super::*;
        use crate::tests::{pair, text};

        /// The outer context that a record with a labelled bind gives a
        /// field, in a call that expects the unique ID 9.
        fn outer() -> OuterContext {
            let outer = OuterContext::empty()
                .at_decryption()
                .expecting(pair(text("unique_id"), ContextPiece::U64(9)));
            let bind = MaybeLabelled::new(MaybeGiven::Given, true);
            with_components(outer, None, Some(bind)).expect("the record has the label")
        }

        #[test]
        fn takes_what_the_call_expects_of_the_record() {
            assert!(
                with_no_component(outer()).is_ok(),
                "a field in the clear should not refuse the label of its record"
            );
            assert!(
                with_components(
                    outer(),
                    Some(MaybeLabelled::new(MaybeGiven::Stated(tenant()), false)),
                    None,
                )
                .is_ok(),
                "a field with a partition should not refuse it either"
            );
        }

        #[test]
        fn refuses_what_neither_the_field_nor_the_record_has() {
            let outer = outer().expecting(pair(text("tenant_id"), ContextPiece::U64(42)));

            assert_eq!(
                with_no_component(outer).err(),
                Some(GivenError::ExtraValue("tenant_id")),
                "only a label should have a value that the call expects"
            );
        }
    }

    mod given_a_component_with_or_without_a_label {
        use super::*;

        #[test]
        fn is_given_with_or_without_a_label() {
            let is_given = |component: MaybeGiven<_>, labelled| {
                let component: super::super::Partition = MaybeLabelled::new(component, labelled);
                component.is_given()
            };

            assert_eq!(
                [
                    is_given(MaybeGiven::Given, true),
                    is_given(MaybeGiven::Given, false),
                    is_given(MaybeGiven::Stated(tenant()), true),
                    is_given(MaybeGiven::Stated(tenant()), false),
                ],
                [true, true, false, false],
                "only a value of the caller is given"
            );
        }

        #[test]
        fn has_a_given_label_only_when_it_is_both() {
            let key = |component: MaybeGiven<_>, labelled| {
                let component: super::super::Partition = MaybeLabelled::new(component, labelled);
                component.given_label()
            };

            assert_eq!(
                [
                    key(MaybeGiven::Given, true),
                    key(MaybeGiven::Given, false),
                    key(MaybeGiven::Stated(tenant()), true),
                ],
                [Some("tenant_id"), None, None],
                "a stated label and a `given` value with no label are not `given` labels"
            );
        }
    }

    mod given_a_refusal {
        use super::*;

        #[test]
        fn is_read_back_from_the_error_of_the_call() {
            let refused = Error::from(GivenError::NoValue("tenant_id"));

            assert!(
                matches!(
                    &refused,
                    Error::Other(inside)
                        if inside.downcast_ref() == Some(&GivenError::NoValue("tenant_id"))
                ),
                "the error of the call should have the refusal in it, got: {refused:?}"
            );
            assert_eq!(
                refused.to_string(),
                GivenError::NoValue("tenant_id").to_string(),
                "the message should be the message of the refusal"
            );
        }

        #[test]
        fn names_each_method_that_takes_a_missing_value() {
            assert_eq!(
                GivenError::NoValue("tenant_id").to_string(),
                "the call has no value for `tenant_id`: give one with `with_given`. To decrypt \
                 with a label, or with a partition that is read from a field, give the expected \
                 value with `expect`",
            );
        }
    }
}
