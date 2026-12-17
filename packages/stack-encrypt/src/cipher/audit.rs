//! Audit metadata: facts about a call that ZeroKMS writes to its audit log.
//!
//! Every encrypt and decrypt asks ZeroKMS for data keys. ZeroKMS logs each
//! request with the identity that made it. [`AuditMetadata`] adds facts
//! that only the application knows, such as the purpose of the call.
//!
//! To send it, call `.audit(..)` on a call before you await it. These
//! decrypt methods show how, with an example:
//!
//! - [`KeysetCipher::decrypt`](crate::KeysetCipher::decrypt) and
//!   [`decrypt_with_context`](crate::KeysetCipher::decrypt_with_context),
//!   for one value;
//! - [`KeysetCipher::decrypt_tree`](crate::KeysetCipher::decrypt_tree) and
//!   [`StackCipher::decrypt`](crate::StackCipher::decrypt), for a tree of
//!   values.
//!
//! A derived record's decrypt,
//! [`DecryptFrom::decrypt_from`](crate::DecryptFrom::decrypt_from), and
//! every encrypt call take `.audit(..)` in the same way. Audit metadata is
//! optional: a call without it sends none.
//!
//! In the ZeroKMS protocol, audit metadata is the key request's
//! *unverified context*. Audit metadata is not one of the contexts
//! described elsewhere in this crate. Those contexts are bound into the
//! ciphertext. The same context is needed to decrypt.

use std::fmt;
use std::sync::Arc;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::kms::{UnverifiedContext, UnverifiedContextValue};

/// Audit metadata in the form ZeroKMS takes, ready to send, or `None` for
/// none. Shared, so a call that makes several key requests sends it with
/// each one without a copy.
pub(crate) type Unverified = Option<Arc<UnverifiedContext>>;

/// Facts about one call that ZeroKMS writes to its audit log.
///
/// Typical facts are the purpose of the call, a request id, a trace id,
/// and the end user that the call acts for. Add each fact with
/// [`with`](Self::with), then pass the metadata to `.audit(..)` on the
/// call. The decrypt methods show this with examples, starting at
/// [`KeysetCipher::decrypt`](crate::KeysetCipher::decrypt).
///
/// ```
/// use stack_encrypt::AuditMetadata;
///
/// let metadata = AuditMetadata::new()
///     .with("purpose", "list issues")
///     .with("request_id", "req_01J9Z3");
/// assert_eq!(metadata.len(), 2);
/// ```
///
/// # Rules
///
/// - **ZeroKMS does not verify the facts.** The application states them
///   and ZeroKMS records them as given. No key depends on them, so do not
///   use them for access control.
/// - **A decrypt does not need them.** A decrypt can send different facts
///   from the encrypt, or none.
/// - **Do not send plaintext or secrets.** ZeroKMS writes the facts to its
///   logs. Do not send anything derived from plaintext either. An IP
///   address or a user agent is personal data. This crate sends only what
///   you pass, and adds nothing.
/// - **A call sends one map.** A call can make more than one key request:
///   one to generate keys, and one to retrieve keys for each keyset it
///   decrypts values from. Each request is sent with the same facts. A call
///   that requests no data key sends none, and still succeeds: see
///   [`Audited`].
///
/// # Values
///
/// [`AuditValue`] lists the types that a value can have. ZeroKMS records
/// each value as you give it, with one exception: a float that is not
/// finite is sent as `null`. Metadata contains only those values, so
/// attaching it to a call cannot fail.
///
/// # From data
///
/// A language binding has the facts as data, not as Rust values. For that
/// case, `AuditMetadata` implements serde's `Deserialize`. It reads a map
/// that has text keys, from any serde format.
///
/// ```
/// use serde_json::json;
/// use stack_encrypt::AuditMetadata;
///
/// let metadata: AuditMetadata = serde_json::from_value(json!({
///     "purpose": "export",
///     "rows": 250,
///     "tables": ["users", "orders"],
/// }))?;
/// let built = AuditMetadata::new()
///     .with("purpose", "export")
///     .with("rows", 250)
///     .with("tables", vec!["users", "orders"]);
/// assert_eq!(metadata, built);
/// # Ok::<(), serde_json::Error>(())
/// ```
///
/// A value in the data follows the rules of [`AuditValue`]. Five kinds of
/// data are refused, because ZeroKMS has no form for them:
///
/// - data that is not a map, at the top level;
/// - bytes;
/// - an integer that does not fit a signed 64-bit integer;
/// - a key that is not text;
/// - a key that appears twice in one map.
///
/// The message of this reader names the kind of data that was refused. The
/// message does not show a key or a value.
///
/// One limit comes from the format, and not from this reader. `serde_json`
/// reads a JSON number above `u64::MAX` as a float, before this reader sees
/// the number. So that number is sent as a float, and it is not refused.
#[derive(Clone, Default, PartialEq)]
pub struct AuditMetadata {
    fields: UnverifiedContext,
}

impl AuditMetadata {
    /// Metadata with no facts. A call given empty metadata sends none.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add the fact `key`. A fact already under that key is replaced.
    ///
    /// ```
    /// use stack_encrypt::AuditMetadata;
    ///
    /// let metadata = AuditMetadata::new()
    ///     .with("purpose", "export")
    ///     .with("rows", 250)
    ///     .with("tables", vec!["users", "orders"])
    ///     .with("filters", AuditMetadata::new().with("team", "platform"));
    /// assert_eq!(metadata.len(), 4);
    /// ```
    pub fn with(mut self, key: impl Into<String>, value: impl Into<AuditValue>) -> Self {
        // A fact already under this key is replaced, as documented.
        let _replaced = self.fields.0.insert(key.into(), value.into().0);
        self
    }

    /// The number of facts.
    pub fn len(&self) -> usize {
        self.fields.0.len()
    }

    /// Whether there are no facts. A call given empty metadata sends none.
    pub fn is_empty(&self) -> bool {
        self.fields.0.is_empty()
    }

    /// The metadata as ZeroKMS takes it, or `None` when there is nothing to
    /// send.
    pub(crate) fn into_unverified(self) -> Unverified {
        if self.fields.0.is_empty() {
            None
        } else {
            Some(Arc::new(self.fields))
        }
    }
}

/// Shows the keys and not the values. The values are the caller's facts.
/// A debug log is not the audit log.
impl fmt::Debug for AuditMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut keys = self.fields.0.keys().collect::<Vec<_>>();
        keys.sort();
        f.debug_struct("AuditMetadata")
            .field("keys", &keys)
            .finish()
    }
}

/// One value in [`AuditMetadata`].
///
/// ZeroKMS records each value as you give it. There is one exception: a
/// float that is not finite is sent as `null`. See [Numbers](#numbers).
///
/// You do not name this type. [`AuditMetadata::with`] converts to it from:
///
/// - a `bool`;
/// - text: `&str` or `String`;
/// - a float: `f32` or `f64`;
/// - an integer of type `i8`, `i16`, `i32`, `i64`, `u8`, `u16`, or `u32`;
/// - `None`, sent as JSON `null`;
/// - `Some` of any of these;
/// - a `Vec` of any of these;
/// - another [`AuditMetadata`], for a nested map.
///
/// # Numbers
///
/// ZeroKMS reads a number as a signed 64-bit integer or a 64-bit float.
/// A `u64` above `i64::MAX` fits neither exactly, so there is no conversion
/// from `u64`. Convert the number with `i64::try_from`, or send it as text.
///
/// ```
/// use stack_encrypt::AuditMetadata;
///
/// let rows: u64 = 250;
/// let metadata = AuditMetadata::new()
///     .with("rows", i64::try_from(rows).ok())
///     .with("cursor", u64::MAX.to_string());
/// assert_eq!(metadata.len(), 2);
/// ```
///
/// JSON has no form for a float that is not finite: `NaN` or an infinity.
/// That float is sent as `null`, so the audit log does not show which of
/// the three it was. To record that, send the float as text.
#[derive(Clone, PartialEq)]
pub struct AuditValue(Option<UnverifiedContextValue>);

/// Shows nothing of the value. The value is the caller's fact. A debug log
/// is not the audit log.
impl fmt::Debug for AuditValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditValue").finish_non_exhaustive()
    }
}

impl From<bool> for AuditValue {
    fn from(value: bool) -> Self {
        Self(Some(UnverifiedContextValue::Bool(value)))
    }
}

/// The integer types that always fit a signed 64-bit integer.
macro_rules! from_integer {
    ($($integer:ty),+) => {$(
        impl From<$integer> for AuditValue {
            fn from(value: $integer) -> Self {
                Self(Some(UnverifiedContextValue::I64(i64::from(value))))
            }
        }
    )+};
}
from_integer!(i8, i16, i32, i64, u8, u16, u32);

impl From<f64> for AuditValue {
    fn from(value: f64) -> Self {
        Self(
            value
                .is_finite()
                .then_some(UnverifiedContextValue::F64(value)),
        )
    }
}

impl From<f32> for AuditValue {
    fn from(value: f32) -> Self {
        Self::from(f64::from(value))
    }
}

impl From<String> for AuditValue {
    fn from(value: String) -> Self {
        Self(Some(UnverifiedContextValue::String(value)))
    }
}

impl From<&str> for AuditValue {
    fn from(value: &str) -> Self {
        Self::from(value.to_owned())
    }
}

/// `None` is sent as JSON `null`.
impl<T: Into<AuditValue>> From<Option<T>> for AuditValue {
    fn from(value: Option<T>) -> Self {
        Self(value.and_then(|value| value.into().0))
    }
}

impl<T: Into<AuditValue>> From<Vec<T>> for AuditValue {
    fn from(values: Vec<T>) -> Self {
        Self(Some(UnverifiedContextValue::List(
            values.into_iter().map(|value| value.into().0).collect(),
        )))
    }
}

/// A nested map of facts.
impl From<AuditMetadata> for AuditValue {
    fn from(metadata: AuditMetadata) -> Self {
        Self(Some(UnverifiedContextValue::Map(metadata.fields.0)))
    }
}

/// Reads metadata from a map that has text keys. The type documents the
/// rules, under "From data".
impl<'de> Deserialize<'de> for AuditMetadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // `deserialize_any`, not `deserialize_map`: asked for a map, a format
        // that holds another kind of data writes the error itself, and
        // serde_json's shows the data. Asked for anything, the format hands
        // the data to the visitor, which refuses it without showing it.
        deserializer.deserialize_any(MetadataVisitor)
    }
}

/// Refuse the scalars that serde's own message would show. For a scalar
/// that a visitor does not take, serde's default error prints the scalar:
/// `invalid type: string "..."`. Each method here gives `$message` in its
/// place. serde's defaults pass the narrower integers, `f32`, a `char` and
/// owned or borrowed text to these methods. Its messages for the other
/// kinds (null, bytes, a list, a map) name the kind and show no content.
macro_rules! refuse_without_showing {
    ($message:expr; $($method:ident($scalar:ty)),+ $(,)?) => {$(
        fn $method<E: de::Error>(self, _: $scalar) -> Result<Self::Value, E> {
            Err(E::custom($message))
        }
    )+};
}

/// The message for top-level data that is a scalar.
const NOT_A_MAP: &str = "a scalar where a map of audit metadata belongs";

/// Reads the top-level map. Anything else is refused, `null` included.
struct MetadataVisitor;

impl<'de> Visitor<'de> for MetadataVisitor {
    type Value = AuditMetadata;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map of audit metadata")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<AuditMetadata, A::Error> {
        read_map(map)
    }

    refuse_without_showing! {
        NOT_A_MAP;
        visit_bool(bool), visit_i64(i64), visit_u64(u64), visit_i128(i128),
        visit_u128(u128), visit_f64(f64), visit_str(&str),
    }
}

/// Read one map of facts. A key that appears twice is refused: the builder
/// replaces a fact on purpose, but data that names a key twice is a mistake
/// in the sender.
fn read_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<AuditMetadata, A::Error> {
    let mut metadata = AuditMetadata::new();
    while let Some(Key(key)) = map.next_key()? {
        let Fact(value) = map.next_value()?;
        if metadata.fields.0.insert(key, value.0).is_some() {
            return Err(de::Error::custom("a key that appears twice in one map"));
        }
    }
    Ok(metadata)
}

/// The message for a key that is a scalar other than text.
const KEY_NOT_TEXT: &str = "a key that is not text";

/// One key of a map of facts: text, and nothing else.
struct Key(String);

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // `deserialize_any`, for the reason [`AuditMetadata`]'s reader
        // gives.
        deserializer.deserialize_any(KeyVisitor).map(Key)
    }
}

struct KeyVisitor;

impl Visitor<'_> for KeyVisitor {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a text key")
    }

    fn visit_str<E: de::Error>(self, key: &str) -> Result<String, E> {
        Ok(key.to_owned())
    }

    fn visit_string<E: de::Error>(self, key: String) -> Result<String, E> {
        Ok(key)
    }

    refuse_without_showing! {
        KEY_NOT_TEXT;
        visit_bool(bool), visit_i64(i64), visit_u64(u64), visit_i128(i128),
        visit_u128(u128), visit_f64(f64),
    }
}

/// One value, read from data.
struct Fact(AuditValue);

impl<'de> Deserialize<'de> for Fact {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(FactVisitor).map(Fact)
    }
}

/// The message for an integer that ZeroKMS cannot read exactly. It does not
/// show the integer: serde's own message would.
const INTEGER_TOO_WIDE: &str = "an integer that does not fit a signed 64-bit integer";

/// Reads one value. Each method goes through the same `From` conversion
/// that [`AuditMetadata::with`] uses, so data and Rust values follow one
/// set of rules. serde's defaults pass the narrower integers to
/// `visit_i64` and `visit_u64`, and `f32` to `visit_f64`. Bytes have no
/// method here, so serde's default refuses them.
struct FactVisitor;

impl<'de> Visitor<'de> for FactVisitor {
    type Value = AuditValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bool, an integer, a float, text, null, a list or a map")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<AuditValue, E> {
        Ok(AuditValue::from(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<AuditValue, E> {
        Ok(AuditValue::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<AuditValue, E> {
        i64::try_from(value)
            .map(AuditValue::from)
            .map_err(|_| E::custom(INTEGER_TOO_WIDE))
    }

    fn visit_i128<E: de::Error>(self, value: i128) -> Result<AuditValue, E> {
        i64::try_from(value)
            .map(AuditValue::from)
            .map_err(|_| E::custom(INTEGER_TOO_WIDE))
    }

    fn visit_u128<E: de::Error>(self, value: u128) -> Result<AuditValue, E> {
        i64::try_from(value)
            .map(AuditValue::from)
            .map_err(|_| E::custom(INTEGER_TOO_WIDE))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<AuditValue, E> {
        Ok(AuditValue::from(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<AuditValue, E> {
        Ok(AuditValue::from(value))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<AuditValue, E> {
        Ok(AuditValue::from(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<AuditValue, E> {
        Ok(AuditValue(None))
    }

    fn visit_none<E: de::Error>(self) -> Result<AuditValue, E> {
        Ok(AuditValue(None))
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<AuditValue, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<AuditValue, A::Error> {
        let mut values = Vec::new();
        while let Some(Fact(value)) = seq.next_element()? {
            values.push(value);
        }
        Ok(AuditValue::from(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<AuditValue, A::Error> {
        read_map(map).map(AuditValue::from)
    }
}

/// A call with [audit metadata](AuditMetadata) attached. `.audit(..)` on a
/// [`Pending`](crate::Pending) returns this type.
///
/// You can only await it. Awaiting runs the call, and sends the metadata
/// with every data-key request that the call makes.
///
/// # A call that requests no data key
///
/// ZeroKMS logs data-key requests, and the metadata is sent with those
/// requests. Some calls make none:
///
/// - a query term, because the cipher derives it from the index key of
///   the keyset;
/// - a record that has only terms and passthrough fields;
/// - a call over no values, such as an absent value (`None`) or an empty
///   list.
///
/// Such a call sends no metadata, and it still succeeds. ZeroKMS released
/// no data key for the call. So its log has no data-key request to add
/// the facts to, with or without metadata.
///
/// The last case depends on the data, not on the code. So an audited call
/// with nothing to send is not an error: a program that audits every
/// decrypt must not fail on an empty list.
///
/// # Attach the metadata once, last
///
/// An audited call has no `.audit(..)` and no `zip`. A batch does not take
/// an audited call. So you attach the metadata once, last, to the whole
/// call. A call cannot be given two different maps.
///
/// Merge the calls first, then attach the metadata:
///
/// ```
/// use stack_encrypt::{AuditMetadata, SealedValue, StackCipher};
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
/// let purpose = AuditMetadata::new().with("purpose", "import");
///
/// let (first, second): (SealedValue, SealedValue) = keyset
///     .encrypt(1i64)
///     .zip(keyset.encrypt(2i64))
///     .audit(purpose)
///     .await?;
/// # let _ = (first, second);
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// An audited call does not merge. The following code does not compile:
///
/// ```compile_fail
/// use stack_encrypt::{AuditMetadata, SealedValue, StackCipher};
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
/// let purpose = AuditMetadata::new().with("purpose", "import");
///
/// let (first, second): (SealedValue, SealedValue) = keyset
///     .encrypt(1i64)
///     .audit(purpose)
///     .zip(keyset.encrypt(2i64))
///     .await?;
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
#[must_use = "an audited call does nothing until it is awaited"]
pub struct Audited<C> {
    call: C,
    // Not named `audit`. With a field of that name, rustc reports a second
    // `.audit(..)` as "private field, not a method".
    metadata: Unverified,
}

impl<C> Audited<C> {
    /// Wrap `call`, so that its key requests are sent with `metadata`.
    pub(crate) fn new(call: C, metadata: AuditMetadata) -> Self {
        Self {
            call,
            metadata: metadata.into_unverified(),
        }
    }

    /// The call, and the metadata to send with its key requests.
    pub(crate) fn into_parts(self) -> (C, Unverified) {
        (self.call, self.metadata)
    }

    /// The same metadata, on the call `wrap` makes of this one: what
    /// attaching a credential to an audited call does.
    pub(crate) fn rewrap<D>(self, wrap: impl FnOnce(C) -> D) -> Audited<D> {
        Audited {
            call: wrap(self.call),
            metadata: self.metadata,
        }
    }
}

/// Shows the call and nothing of the metadata.
impl<C: fmt::Debug> fmt::Debug for Audited<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Audited")
            .field("call", &self.call)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
