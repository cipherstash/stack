//! A declaration that is read from data: [`DynamicDeclaration`].
//!
//! | File | What it has |
//! |---|---|
//! | `ciphertext` | A ciphertext and its context, as data |
//! | `index` | The indexes of a ciphertext |
//! | `given` | A `given` partition or bind, and the values of one call |
//! | `path` | The paths, as a list of segments |
//! | `maybe_labelled` | A path, a partition or a bind, with or without a label |
//! | `value` | The value of a partition or a bind, as data |
//! | `serialize` | A static declaration, written as a dynamic declaration |

mod ciphertext;
mod given;
mod index;
mod maybe_labelled;
mod path;
mod plaintext;
mod serialize;
mod typed;
mod value;

use std::fmt;

use recipher_aead::decrypt::Either;
use recipher_aead::{Decrypt, Encrypt, Node, Plaintext};
use serde::de::value::MapAccessDeserializer;
use serde::de::{Error as _, IgnoredAny, IntoDeserializer as _, MapAccess, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use vitaminc_protected::OpaqueDebug;
use zeroize::Zeroize;

pub use ciphertext::DynamicCiphertext;
pub use given::{DynamicGivenValues, GivenError};
pub(crate) use index::DynamicIndex;
pub use path::PathError;
pub use serialize::NotDynamic;
pub use value::DynamicValue;
#[doc(hidden)]
pub use value::LabelForm;

use crate::__private::PrivateTrait;
use crate::cipher::CipherRef;
use crate::context::OuterContext;
use crate::decrypt::{DecryptFold, DecryptionDeclaration, Decrypts, WalkOpened};
use crate::encrypt::traits::{stage_any_shape, StageError};
use crate::encrypt::{
    passthrough, Declaration, ElementDeclaration, EncryptFold, EncryptionDeclaration, Encrypts,
    Passthrough, PathLabelling,
};
use crate::error::refusal;
use crate::{KeysetCipher, Pending, StackCipherText};

/// A declaration that is read from data.
///
/// A static declaration has its shape in its type:
/// `ciphertext().path(..).partition(..)`. A language adapter does not have
/// that type. It sends the declaration as data, and serde reads the data
/// into this type.
///
/// The data is a [`Declaration`], as a static declaration is. Each
/// component of its context is added by the adapter that adds it in a
/// static declaration. So the two give the same context for the same
/// paths, partition and bind.
///
/// | To | Call |
/// |---|---|
/// | Encrypt | [`encrypt`](EncryptionDeclaration::encrypt) |
/// | Decrypt | [`decrypt`](DecryptionDeclaration::decrypt) |
///
/// The data has its whole context. So it takes no path, partition or bind
/// from a method:
///
/// ```compile_fail
/// use stack_encrypt::dynamic::DynamicDeclaration;
/// use stack_encrypt::encrypt::Declaration as _;
/// use stack_encrypt::segment;
///
/// fn with_a_path(data: DynamicDeclaration) {
///     let declaration = data.path(segment!("users"));
/// }
/// ```
///
/// # Where the data differs from a static declaration
///
/// The data runs the code of a static declaration: the same adapters,
/// the same operations, and the same calls. It differs only in these
/// places:
///
/// | In a static declaration | With the data | Why |
/// |---|---|---|
/// | A rule is checked when the program compiles: the order of the context, the kind of a partition or a bind, a segment that follows the rule of [`segment!`](crate::segment), a value that is not empty | The same rules are checked when the data is read. serde refuses data that breaks one | The data does not exist before the program runs |
/// | `path`, `partition` and `bind` add to the context | Those methods do not compile on the data | The data has its whole context. A method would add its value after the bind |
/// | A ciphertext takes an index, with `index(..)` | `index(..)` does not compile on the data. The data has a list of its indexes, under `index` | The data is one value. A method would add an index after the context |
/// | The compiler checks the indexes: each answers operators that no other answers, and each takes the stated plaintext | serde refuses data with indexes that break one of these rules | The data does not exist before the program runs |
/// | A plaintext that can be null has an `Option` in its list of terms for each order index and match index. It is `None` for a null | The list of terms has no item for that index when the value is null | The list has no fixed length. A visitor is given no term from either |
/// | The type of a declaration says which values the caller gives, with [`given`](crate::context::given()). A call with a missing value, or with a value that the declaration does not take, does not compile | The data says it: `{ "given": "tenant_id" }`. `with_given` on the call takes [`DynamicGivenValues`]. A missing value and an extra value are refused with a [`GivenError`] when the call runs, before any key request | The data does not exist before the program runs |
/// | A `given` value has the type that the declaration states | The value is a [`DynamicValue`]. The data does not state its type. An integer of another type gives another context: see [`DynamicGivenValues`] | The data has no Rust type |
/// | [`expect`](crate::decrypt::DecryptCall::expect) on a component that is not a label does not compile. A typed decrypt call with no `expect` for a `given` label does not compile | The two are refused with a [`GivenError`] when the call runs, before any key request | The data says which components are labels |
/// | A path is a label when each segment is labelled. A mix does not compile | The list of segments is labelled as a whole | The list is one value |
/// | The walk stages the value for the one operation | The walk stages the value for the operation that the data says. The fold checks that the staged value is of that operation | The data says its operation only when the program runs |
/// | A value has a type, and the type gives its form in a context | serde reads the value. A frame keeps the type of an integer: its width of 8, 16, 32, 64 or 128 bits, and whether it has a sign. JSON has no integer types, so a JSON number is read as a `u64`, or as an `i64` when it is negative. A value is written only in a form that reads back as the same value: see [`DynamicValue`] | The data has no Rust type |
/// | A partition or a bind that is not a label takes a type of the caller's own | The data takes text, bytes, an integer, or a list of those. A declaration whose value has a part with no form as data, such as the unit context `()` in a tuple, is refused when it is written | A frame and JSON have no form for such a part |
///
/// # The form of the data
///
/// As JSON, a declaration is one of these:
///
/// ```json
/// { "ciphertext": {
///     "path": ["users", "email"],
///     "partition": { "tenant_id": 42 },
///     "bind": { "unique_id": 9 }
/// } }
/// ```
///
/// ```json
/// "passthrough"
/// ```
///
/// | Key | Needed | What it is |
/// |---|---|---|
/// | `path` | Yes | One or more segments. A segment is text that is not empty, with no control character, and with no whitespace at its start or end |
/// | `partition` | No | One kind of partition, by its name, with its value |
/// | `bind` | No | One kind of bind, by its name, with its value |
/// | `plaintext` | No | The kind of the plaintext, and whether it can be null |
/// | `index` | No | A list of indexes: `"equality"`, `"matching"`, or an order index with its kind, such as `{ "ore": "uint32" }` |
///
/// [`DynamicCiphertext`] says more of the last two.
///
/// The data has no order to get wrong. A value in the clear has no place
/// for a context.
///
/// The reader refuses these forms:
///
/// - A list of the values, with no keys, in place of a map. A ciphertext,
///   its plaintext, and the options of a match index are maps.
/// - A null under a key, such as `"partition": null`. Leave the key out
///   instead.
/// - The map `{ "passthrough": null }`. A passthrough is the text
///   `"passthrough"`.
/// - The tokenizer `{ "standard": null }` of a match index. The standard
///   tokenizer is the text `"standard"`.
///
/// The path, the partition, and the bind can each be a
/// [label](crate::context::label()). A label is the same data under the
/// key `label`:
///
/// ```json
/// { "ciphertext": {
///     "path": { "label": ["users", "email"] },
///     "partition": { "label": { "tenant_id": 42 } },
///     "bind": { "label": { "unique_id": 9 } }
/// } }
/// ```
///
/// A labelled path, partition, or bind runs the code of
/// [`label(..)`](crate::context::label()) in a static declaration.
/// Encryption writes the same label node. At decryption, the label of the
/// encrypted value must be the value in the data, when the data has one.
///
/// The caller can give the value of the partition or the bind on each call.
/// Then the data has the name of the kind, such as
/// `{ "given": "tenant_id" }`, in the place of the value. `with_given` on
/// the call takes the value: see [`DynamicGivenValues`].
///
/// # Examples
///
/// ```
/// use stack_encrypt::dynamic::DynamicDeclaration;
///
/// let email: DynamicDeclaration = serde_json::from_str(
///     r#"{ "ciphertext": { "path": ["users", "email"], "partition": { "tenant_id": 42 } } }"#,
/// )?;
/// # let _ = email;
/// # Ok::<(), serde_json::Error>(())
/// ```
///
/// The data encrypts and decrypts with the calls of a static declaration:
///
/// ```
/// use stack_encrypt::decrypt::DecryptionDeclaration as _;
/// use stack_encrypt::dynamic::DynamicDeclaration;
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
/// let email: DynamicDeclaration =
///     serde_json::from_str(r#"{ "ciphertext": { "path": ["users", "email"] } }"#)
///         .expect("the data is a declaration");
///
/// let encrypted = email
///     .clone()
///     .encrypt("ada@example.com", &cipher.default_keyset())
///     .await?;
/// let opened: String = email.decrypt(encrypted, &cipher).await?;
///
/// assert_eq!(opened, "ada@example.com");
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// A static declaration is written as the same data:
///
/// ```
/// use stack_encrypt::context::TenantId;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
/// use stack_encrypt::segment;
///
/// let email = ciphertext()
///     .path(segment!("users"))
///     .path(segment!("email"))
///     .partition(TenantId(42u64));
///
/// assert_eq!(
///     serde_json::to_string(&email)?,
///     r#"{"ciphertext":{"path":["users","email"],"partition":{"tenant_id":42}}}"#,
/// );
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq, OpaqueDebug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DynamicDeclaration {
    /// The value is encrypted, under the context in the data.
    Ciphertext(#[non_sensitive] DynamicCiphertext),
    /// The value is kept in the clear. It has no context. It states no
    /// plaintext, so it takes a value of any kind.
    Passthrough,
}

impl PrivateTrait for DynamicDeclaration {}

impl DynamicDeclaration {
    /// The ciphertext of this data, changed by `change`.
    ///
    /// # Errors
    ///
    /// The refusal of `change`, and [`NotDynamic::Kind`] for a passthrough.
    fn map_ciphertext(
        self,
        change: impl FnOnce(DynamicCiphertext) -> Result<DynamicCiphertext, NotDynamic>,
    ) -> Result<Self, NotDynamic> {
        match self {
            Self::Ciphertext(data) => change(data).map(Self::Ciphertext),
            Self::Passthrough => Err(NotDynamic::Kind),
        }
    }

    /// This data with `index` after its other indexes. A static declaration
    /// with an index is written so.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when the data takes no such index. A passthrough
    /// takes none. The compiler checks the rules of the indexes on a static
    /// declaration, so its ciphertext takes each one.
    pub(crate) fn with_index(self, index: DynamicIndex) -> Result<Self, NotDynamic> {
        self.map_ciphertext(|data| data.with_index(index).map_err(|_| NotDynamic::Kind))
    }

    /// This data with a partition of the kind `name` that the caller gives.
    /// It is a label when `labelled`. A static declaration with a `given`
    /// partition is written so.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when the data has no such kind of partition.
    pub(crate) fn with_given_partition(
        self,
        name: &str,
        labelled: bool,
    ) -> Result<Self, NotDynamic> {
        self.map_ciphertext(|data| data.with_given_partition(name, labelled))
    }

    /// This data with a bind of the kind `name` that the caller gives. See
    /// [`with_given_partition`](Self::with_given_partition).
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when the data has no such kind of bind.
    pub(crate) fn with_given_bind(self, name: &str, labelled: bool) -> Result<Self, NotDynamic> {
        self.map_ciphertext(|data| data.with_given_bind(name, labelled))
    }
}

/// The operations of a [`DynamicDeclaration`], as serde reads them.
///
/// serde reads an operation with no data from its name, and from a map of
/// its name to a null. [`OperationVisitor`] refuses the map.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum OperationData {
    Ciphertext(DynamicCiphertext),
    Passthrough,
}

/// Reads a declaration from the name of an operation, or from a map of the
/// name to the data of the operation.
struct OperationVisitor;

impl<'de> Visitor<'de> for OperationVisitor {
    type Value = DynamicDeclaration;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("`\"passthrough\"`, or a map with the one key `ciphertext`")
    }

    fn visit_str<E>(self, name: &str) -> Result<DynamicDeclaration, E>
    where
        E: serde::de::Error,
    {
        match OperationData::deserialize(name.into_deserializer())? {
            OperationData::Ciphertext(data) => Ok(DynamicDeclaration::Ciphertext(data)),
            OperationData::Passthrough => Ok(DynamicDeclaration::Passthrough),
        }
    }

    fn visit_map<A>(self, mut map: A) -> Result<DynamicDeclaration, A::Error>
    where
        A: MapAccess<'de>,
    {
        let OperationData::Ciphertext(data) =
            OperationData::deserialize(MapAccessDeserializer::new(&mut map))?
        else {
            return Err(A::Error::invalid_type(
                Unexpected::Map,
                &"the text `\"passthrough\"` alone",
            ));
        };
        match map.next_key::<IgnoredAny>()? {
            None => Ok(DynamicDeclaration::Ciphertext(data)),
            Some(_) => Err(A::Error::invalid_length(2, &self)),
        }
    }
}

impl<'de> Deserialize<'de> for DynamicDeclaration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(OperationVisitor)
    }
}

/// The data says which components the caller gives only when the code runs.
/// So the lists of the given types are empty.
impl Declaration for DynamicDeclaration {
    type GivenPartitions = ();
    type GivenBinds = ();

    fn to_dynamic(self, outer: OuterContext) -> Result<DynamicDeclaration, NotDynamic> {
        match self {
            Self::Ciphertext(data) => data.to_dynamic(outer),
            Self::Passthrough => passthrough().to_dynamic(outer),
        }
    }
}

/// The steps of the operation that the data says.
///
/// The operation is known only when the program runs. So the staged value
/// is the staged value of one operation or the other. The sink is the sink
/// of the operation that the data says.
impl EncryptFold for DynamicDeclaration {
    type StagedPlaintext = Either<
        <DynamicCiphertext as EncryptFold>::StagedPlaintext,
        <Passthrough as EncryptFold>::StagedPlaintext,
    >;
    type Sink<'s> = Either<
        <DynamicCiphertext as EncryptFold>::Sink<'s>,
        <Passthrough as EncryptFold>::Sink<'s>,
    >;

    fn sink(&self) -> Self::Sink<'_> {
        match self {
            Self::Ciphertext(data) => Either::Left(data.sink()),
            Self::Passthrough => Either::Right(EncryptFold::sink(&passthrough())),
        }
    }

    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        match (self, staged) {
            (Self::Ciphertext(data), Either::Left(staged)) => {
                data.fold_encrypt(staged, cipher, outer)
            }
            (Self::Passthrough, Either::Right(staged)) => match given::with_no_component(outer) {
                Ok(outer) => passthrough().fold_encrypt(staged, cipher, outer),
                Err(refused) => Pending::failed(cipher, refused.into()),
            },
            // The sink of the same data stages the value, so the operation
            // of the data and of the staged value agree. A staged value of
            // the other operation is a bug of this crate. It is refused as
            // an internal error. Nothing is sealed.
            _ => Pending::failed(cipher, refusal::Error::Internal.into()),
        }
    }
}

/// The step of the operation that the data says.
impl DecryptFold for DynamicDeclaration {
    type DecryptPartitions = ();
    type DecryptBinds = ();

    fn fold_decrypt<'a, K>(
        self,
        encrypted: StackCipherText,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a,
    {
        match self {
            Self::Ciphertext(data) => data.fold_decrypt(encrypted, cipher, outer),
            Self::Passthrough => match given::with_no_component(outer) {
                Ok(outer) => passthrough().fold_decrypt(encrypted, cipher, outer),
                Err(refused) => Pending::failed(cipher, refused.into()),
            },
        }
    }
}

/// The data takes no path. So only
/// [`PathDeclaration`](crate::encrypt::PathDeclaration) refuses one.
impl<Segment> PathLabelling<Segment> for DynamicDeclaration {}

/// A ciphertext as data always has a path, and a passthrough needs no
/// context. So the data can encrypt.
impl EncryptionDeclaration for DynamicDeclaration {}

/// The data can be the declaration of each element of a sequence.
impl ElementDeclaration for DynamicDeclaration {}

/// For the same reasons, the data can decrypt.
impl DecryptionDeclaration for DynamicDeclaration {}

/// The data names its operation only when the code runs, so the data
/// takes a value of any shape. The operation checks the value when the
/// code runs. A ciphertext in the data takes a scalar or a null, and
/// refuses any other shape. A passthrough in the data takes every shape.
impl<V> Encrypts<V> for DynamicDeclaration
where
    V: Encrypt,
{
    fn stage(&self, value: V) -> Result<Self::StagedPlaintext, StageError> {
        stage_any_shape(self, value)
    }
}

/// The data decrypts into any type for the compiler. The value is checked
/// against the type when the code runs.
impl<T> Decrypts<T> for DynamicDeclaration
where
    T: Decrypt + Zeroize,
{
    type Opened = WalkOpened;
}

#[cfg(test)]
mod tests;
