//! The [`Ciphertext`] class: one encrypted value, as a JavaScript object.
//!
//! The engine that encrypts it is the Stack Encrypt engine, the
//! `stack-encrypt` crate.

use napi::bindgen_prelude::{
    ClassInstance, FromNapiValue, JavaScriptClassExt, JsValue, Object, Uint8Array, Uint8ArraySlice,
    Unknown,
};
use napi::{Env, ValueType};
use napi_derive::napi;
use serde::{Deserialize, Deserializer};
use stack_encrypt::dynamic::frame::OwnedFrame;
use stack_encrypt::dynamic::{read, ValueKind};
use stack_encrypt::json::JsonPlaintext;
use vitaminc_protected::OpaqueDebug;

use crate::error::{Error, RecipherErrorFields};
use crate::js;
use crate::outcome::{failed, not_made, settle, Outcome};

/// One encrypted value: the engine's opaque ciphertext of the whole value,
/// with its own data key. A data key is the key that encrypts one value.
///
/// The ciphertext's bytes are the engine's format for an encrypted value.
/// Rust's `keyset.encrypt` writes the same bytes. `toString()` and Node's
/// `inspect` hide the bytes, because the object has no own properties.
///
/// The SDK uses a class rather than plain bytes for two reasons. First,
/// `decrypt` can tell a ciphertext from any other value. Second, the class
/// records the type the value decrypts as. A JSON document is encrypted as
/// its JSON text, and nothing in the bytes says that it is JSON.
#[napi]
#[derive(Clone, OpaqueDebug)]
pub struct Ciphertext {
    sealed: stack_encrypt::Ciphertext,
    opens_as: Option<Declared>,
}

/// A kind as the package's `kinds` and `nullable(..)` write it: the
/// engine's kind, and whether a null is allowed in its place.
///
/// A plain kind, such as `kinds.int64`, is not nullable: a stored null read
/// as it is refused, as Rust's `decrypt::<i64>` refuses one. `nullable(..)`
/// of a kind is nullable: a stored null reads as `null`, as Rust's
/// `decrypt::<Option<i64>>` reads one as `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Declared {
    /// The engine's kind.
    pub(crate) kind: ValueKind,
    /// Whether a null is allowed in place of a value of the kind.
    pub(crate) nullable: bool,
}

impl Declared {
    /// Returns `kind`, not nullable.
    pub(crate) fn plain(kind: ValueKind) -> Self {
        Self {
            kind,
            nullable: false,
        }
    }
}

/// A decrypted value, before the addon builds it in JavaScript. Both forms
/// are plaintext. Both are wiped when they drop.
#[derive(OpaqueDebug)]
pub(crate) enum Opened {
    /// A value of the engine's value model, in a frame.
    Value(OwnedFrame),
    /// A JSON document.
    Document(JsonPlaintext),
}

impl Ciphertext {
    /// Wraps `sealed`. When `opens_as` is `None`, the ciphertext decrypts as
    /// the type it was encrypted as. Otherwise it decrypts as that kind.
    pub(crate) fn new(sealed: stack_encrypt::Ciphertext, opens_as: Option<Declared>) -> Self {
        Self { sealed, opens_as }
    }

    /// Returns the engine's ciphertext.
    pub(crate) fn sealed(&self) -> &stack_encrypt::Ciphertext {
        &self.sealed
    }

    /// Returns a copy of `value` when it is a `Ciphertext`, or `None` when
    /// it is not.
    pub(crate) fn of(env: &Env, value: Unknown<'_>) -> Option<Self> {
        if !Self::instance_of(env, &value).unwrap_or(false) {
            return None;
        }
        ClassInstance::<Ciphertext>::from_unknown(value)
            .ok()
            .map(|instance| Ciphertext::clone(&instance))
    }

    /// Returns a decrypted value as the kind this ciphertext decrypts as.
    /// A null decrypts as null when the kind is nullable, as
    /// `nullable(kinds.int64)` is.
    ///
    /// # Errors
    ///
    /// Returns `recipher_js::opened_null` for a null with a kind that is not
    /// nullable. Returns `recipher_js::opened_type` for a value encrypted as
    /// another type. Returns `recipher_js::not_a_document` for a JSON kind
    /// whose value is not a JSON document.
    pub(crate) fn opened(&self, value: OwnedFrame) -> Outcome<Opened> {
        opened_as(self.opens_as, value)
    }
}

#[napi]
impl Ciphertext {
    /// Reads a ciphertext from stored bytes. The bytes are a `Uint8Array`
    /// or a `Buffer`. This method checks only the format of the bytes.
    /// Decrypting checks that the bytes are authentic. A failure does not
    /// quote the bytes.
    ///
    /// A kind names the type that a ciphertext decrypts to. To decrypt the
    /// value as one kind, pass that kind, such as `kinds.string`. `decrypt`
    /// then refuses a value that was encrypted as another type.
    /// `kinds.json` decrypts a JSON document. A kind from `kinds` refuses a
    /// stored null, with the code `recipher_js::opened_null`. To read a
    /// value that may be absent, pass `nullable(..)` of the kind, such as
    /// `nullable(kinds.int64)`. A stored null then decrypts as `null`.
    ///
    /// With no kind, the value decrypts as the type it was encrypted as. A
    /// JSON document then decrypts as its JSON text. `JSON.parse` of that
    /// text loses the digits of an integer outside a `number`'s safe range.
    ///
    /// This method does not throw. The method returns an `Err` with one of
    /// two codes:
    ///
    /// - `recipher_js::not_bytes`, when the bytes are not a `Uint8Array`;
    /// - `recipher_js::not_a_kind`, when the kind is not one of `kinds`, or
    ///   `nullable(..)` of one.
    #[napi(
        ts_type = "<K extends Kind>(bytes: Uint8Array, kind: K): Result<Ciphertext<ReadAs<K>>, RecipherError>
static fromBytes(bytes: Uint8Array): Result<Ciphertext, RecipherError>"
    )]
    pub fn from_bytes<'e>(
        env: &'e Env,
        bytes: Unknown<'_>,
        kind: Option<Unknown<'_>>,
    ) -> napi::Result<Object<'e>> {
        let Some(bytes) = bytes_of(bytes) else {
            return failed(env, Error::NotBytes.into());
        };
        let outcome = kind_of(env, kind).and_then(|opens_as| {
            stack_encrypt::Ciphertext::from_bytes(&bytes)
                .map(|sealed| Ciphertext::new(sealed, opens_as))
                .map_err(|error| RecipherErrorFields::engine(&error))
        });
        settle(env, outcome, |env, ciphertext| {
            Ok(ciphertext
                .into_instance(env)
                .map_err(not_made)?
                .to_unknown())
        })
    }

    /// Returns the bytes to store. They are a copy, so changing them does
    /// not change any ciphertext.
    #[napi]
    pub fn to_bytes(&self) -> Uint8Array {
        Uint8Array::from(self.sealed.to_bytes())
    }

    /// Returns the type's name, and hides the bytes.
    #[napi(js_name = "toString")]
    pub fn describe(&self) -> &'static str {
        "Ciphertext(***)"
    }
}

/// A kind, in the form the package writes it: `{ name: "string" }` from
/// `kinds`, or `{ name: "string", nullable: true }` from `nullable(..)`.
/// Any other key is refused, so a misspelt `nullable` is never read as a
/// kind that is not nullable.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KindArgument {
    name: String,
    #[serde(default)]
    nullable: Nullable,
}

/// The `nullable` key of a kind: absent, or `true`. `nullable(..)` writes
/// `true`, and nothing in the package writes any other value. So `false`,
/// `null`, and any other value are refused.
#[derive(Default)]
struct Nullable(bool);

impl<'de> Deserialize<'de> for Nullable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if bool::deserialize(deserializer)? {
            Ok(Self(true))
        } else {
            Err(serde::de::Error::custom("`nullable` is `true` or absent"))
        }
    }
}

/// The shape of the options of `keyset.encrypt`: `{ kind }`. Any other key
/// is refused, so an option that this version does not have is never
/// ignored. The kind is read after the shape, so a kind that is not one is
/// refused as a kind, not as options.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptOptions {
    #[serde(rename = "kind")]
    _kind: serde::de::IgnoredAny,
}

/// The kind in the options of `keyset.encrypt`, read once the options have
/// the shape [`EncryptOptions`] checks.
#[derive(Deserialize)]
struct OptionsKind {
    kind: KindArgument,
}

/// Returns `value`, or `None` when `value` is absent or `undefined`.
fn given(value: Option<Unknown<'_>>) -> Option<Unknown<'_>> {
    value.filter(|value| value.get_type().ok() != Some(ValueType::Undefined))
}

/// Returns the kind that `value` names, or `None` when `value` is absent or
/// `undefined`.
fn kind_of(env: &Env, value: Option<Unknown<'_>>) -> Outcome<Option<Declared>> {
    let Some(value) = given(value) else {
        return Ok(None);
    };
    let frame = js::read(env, value).map_err(|_| Error::NotAKind)?;
    let argument: KindArgument =
        stack_encrypt::dynamic::frame::serde::from_slice(frame.frame().as_bytes())
            .map_err(|_| Error::NotAKind)?;
    named(&argument).map(Some)
}

/// Returns the kind that the options of `keyset.encrypt` declare, or
/// `None` when there are no options.
///
/// # Errors
///
/// - `recipher_js::options`, when the options are not an object whose only
///   key is `kind`, `null` included;
/// - `recipher_js::not_a_kind`, when the kind is not one of `kinds`, or
///   `nullable(..)` of one.
pub(crate) fn declared_kind(env: &Env, value: Unknown<'_>) -> Outcome<Option<Declared>> {
    // A missing argument reaches the addon as `undefined`. `null` is read,
    // and refused like any other value that is not `{ kind }`.
    let Some(value) = given(Some(value)) else {
        return Ok(None);
    };
    let frame = js::read(env, value).map_err(|_| Error::Options)?;
    let bytes = frame.frame().as_bytes();
    stack_encrypt::dynamic::frame::serde::from_slice::<EncryptOptions>(bytes)
        .map_err(|_| Error::Options)?;
    let options: OptionsKind =
        stack_encrypt::dynamic::frame::serde::from_slice(bytes).map_err(|_| Error::NotAKind)?;
    named(&options.kind).map(Some)
}

/// Returns the kind that `argument` names, when it is one of `kinds`, or
/// `nullable(..)` of one.
fn named(argument: &KindArgument) -> Outcome<Declared> {
    let kind = argument
        .name
        .parse::<ValueKind>()
        .ok()
        .filter(|kind| readable(*kind))
        .ok_or(Error::NotAKind)?;
    Ok(Declared {
        kind,
        nullable: argument.nullable.0,
    })
}

/// Returns whether a stored ciphertext can be read as `kind`: whether
/// `kind` is one of the package's `kinds`.
///
/// The engine has names for more kinds than the package exports. The list
/// here is the kinds a ciphertext decrypts as, so a kind the engine adds is
/// refused until the package has it. A suite that loads the addon checks
/// the list against `kinds`.
fn readable(kind: ValueKind) -> bool {
    integer(kind)
        || matches!(
            kind,
            ValueKind::String
                | ValueKind::Bool
                | ValueKind::Float32
                | ValueKind::Float64
                | ValueKind::Decimal
                | ValueKind::Date
                | ValueKind::Timestamp
                | ValueKind::Bytes
                | ValueKind::Uuid
                | ValueKind::Json
        )
}

/// Returns whether `kind` is an integer kind.
pub(crate) fn integer(kind: ValueKind) -> bool {
    matches!(
        kind,
        ValueKind::Int8
            | ValueKind::Int16
            | ValueKind::Int32
            | ValueKind::Int64
            | ValueKind::Int128
            | ValueKind::UInt8
            | ValueKind::UInt16
            | ValueKind::UInt32
            | ValueKind::UInt64
            | ValueKind::UInt128
    )
}

/// Returns whether `kind` is fixed-width: whether every value of it takes
/// the same number of bytes. A null of such a kind can be padded to look
/// like a value of it. The engine says which kinds those are. Of the
/// package's kinds, they are the ones `FixedWidthName` in `src/kinds.ts`
/// names, and a test checks the two lists agree.
pub(crate) fn fixed_width(kind: ValueKind) -> bool {
    kind.sealed_null().is_some()
}

/// Returns `value` as `kind`. The value is not a null: the caller decides
/// what a null opens as.
///
/// A value of that kind is returned unchanged. The engine's `read` converts
/// an integer to another integer width, or a float to another float width,
/// when the conversion is exact. Any other value is refused.
fn as_kind(kind: ValueKind, value: OwnedFrame) -> Outcome<OwnedFrame> {
    let refused = || RecipherErrorFields::from(Error::OpenedType { kind });
    let opened = value.frame().kind();
    if opened == Some(kind) {
        return Ok(value);
    }
    let float = |kind| matches!(kind, ValueKind::Float32 | ValueKind::Float64);
    let same_family = opened
        .is_some_and(|opened| (integer(opened) && integer(kind)) || (float(opened) && float(kind)));
    if !same_family {
        return Err(refused());
    }
    read(kind, &value).map_err(|_| refused())
}

/// Returns a decrypted value as `opens_as`, for [`Ciphertext::opened`].
fn opened_as(opens_as: Option<Declared>, value: OwnedFrame) -> Outcome<Opened> {
    let Some(declared) = opens_as else {
        return Ok(Opened::Value(value));
    };
    if value.frame().is_null() {
        return if declared.nullable {
            Ok(Opened::Value(value))
        } else {
            Err(Error::OpenedNull.into())
        };
    }
    match declared.kind {
        ValueKind::Json => crate::json::opened(&value).map(Opened::Document),
        kind => as_kind(kind, value).map(Opened::Value),
    }
}

/// Returns a copy of the bytes of a `Uint8Array`, or `None` for any other
/// value. A `Buffer` is a `Uint8Array`.
///
/// The function reads the bytes as a borrowed slice. That is how the value
/// bridge reads bytes. This function does not use napi's owned
/// `Uint8Array`. When that type refuses a typed array of another element
/// type, it still keeps a reference to that array.
pub(crate) fn bytes_of(value: Unknown<'_>) -> Option<Vec<u8>> {
    if !value.is_typedarray().unwrap_or(false) {
        return None;
    }
    Uint8ArraySlice::from_unknown(value)
        .ok()
        .map(|bytes| bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::{as_kind, fixed_width, opened_as, readable, Declared, Opened};
    use stack_encrypt::dynamic::frame::OwnedFrame;
    use stack_encrypt::dynamic::ValueKind;
    use vitaminc_aead::plaintext::{FixedType, Width};

    #[test]
    fn a_ciphertext_is_read_as_a_kind_the_package_exports_and_no_other() {
        for name in [
            "string",
            "bool",
            "int8",
            "int16",
            "int32",
            "int64",
            "int128",
            "uint8",
            "uint16",
            "uint32",
            "uint64",
            "uint128",
            "float32",
            "float64",
            "decimal",
            "date",
            "timestamp",
            "bytes",
            "uuid",
            "json",
        ] {
            assert!(readable(name.parse::<ValueKind>().unwrap()), "{name}");
        }
        // The engine names these kinds, and no ciphertext decrypts as one.
        for kind in [ValueKind::Array, ValueKind::Object] {
            assert!(!readable(kind), "{kind}");
        }
    }

    #[test]
    fn an_integer_opens_at_any_width_that_holds_it() {
        let opened = as_kind(ValueKind::Int64, OwnedFrame::of(5i8).unwrap()).unwrap();
        assert_eq!(opened.frame(), OwnedFrame::of(5i64).unwrap().frame());
        assert!(as_kind(ValueKind::UInt8, OwnedFrame::of(300i16).unwrap()).is_err());
    }

    #[test]
    fn a_value_of_another_type_is_refused_as_not_opened() {
        let refused = as_kind(ValueKind::Int64, OwnedFrame::of(5.0f64).unwrap()).unwrap_err();
        assert_eq!(refused.code, "recipher_js::opened_type");
        assert!(as_kind(ValueKind::String, OwnedFrame::of(true).unwrap()).is_err());
        assert!(as_kind(ValueKind::String, OwnedFrame::of("x").unwrap()).is_ok());
    }

    /// Returns whether `value` opened as a null.
    fn null(opened: Opened) -> bool {
        matches!(opened, Opened::Value(value) if value.frame().is_null())
    }

    #[test]
    fn a_null_opens_as_null_for_a_nullable_kind_of_any_width() {
        let typed = || OwnedFrame::typed_null(FixedType::plain(Width::I64).unwrap());
        // A stored null can exist for any type: Rust's
        // `encrypt_tree(None::<String>)` writes one.
        for kind in [
            ValueKind::Int64,
            ValueKind::UInt8,
            ValueKind::Bool,
            ValueKind::Float64,
            ValueKind::Decimal,
            ValueKind::Date,
            ValueKind::Timestamp,
            ValueKind::Uuid,
            ValueKind::String,
            ValueKind::Bytes,
            ValueKind::Json,
        ] {
            let declared = Declared {
                kind,
                nullable: true,
            };
            for stored in [OwnedFrame::null(), typed()] {
                let opened = opened_as(Some(declared), stored).unwrap();
                assert!(null(opened), "{kind}");
            }
        }
    }

    #[test]
    fn a_null_is_refused_for_a_kind_that_is_not_nullable() {
        for kind in [
            ValueKind::Int64,
            ValueKind::Bool,
            ValueKind::Timestamp,
            ValueKind::String,
            ValueKind::Json,
        ] {
            let Err(refused) = opened_as(Some(Declared::plain(kind)), OwnedFrame::null()) else {
                panic!("{kind}: a null opened as a kind that is not nullable");
            };
            assert_eq!(refused.code, "recipher_js::opened_null", "{kind}");
            assert!(refused
                .help
                .is_some_and(|help| help.contains("nullable(kinds.int64)")));
        }
        // With no kind, a stored null opens as null, as it always has.
        assert!(null(opened_as(None, OwnedFrame::null()).unwrap()));
    }

    #[test]
    fn the_fixed_width_kinds_are_the_ones_that_fixed_width_name_lists() {
        // `FixedWidthName` in `src/kinds.ts` lists the same names, in the
        // same order. A null of one of these kinds can be padded to look
        // like a value of it.
        let fixed: Vec<&str> = ValueKind::ALL
            .into_iter()
            .filter(|kind| readable(*kind) && fixed_width(*kind))
            .map(ValueKind::name)
            .collect();
        assert_eq!(
            fixed,
            [
                "bool",
                "int8",
                "int16",
                "int32",
                "int64",
                "int128",
                "uint8",
                "uint16",
                "uint32",
                "uint64",
                "uint128",
                "float32",
                "float64",
                "decimal",
                "date",
                "timestamp",
                "uuid",
            ]
        );
    }

    #[test]
    fn a_value_opens_the_same_with_a_nullable_kind() {
        let declared = Declared {
            kind: ValueKind::Int64,
            nullable: true,
        };
        let Opened::Value(opened) =
            opened_as(Some(declared), OwnedFrame::of(5i8).unwrap()).unwrap()
        else {
            panic!("an int64 opens as a value");
        };
        assert_eq!(opened.frame(), OwnedFrame::of(5i64).unwrap().frame());
    }
}
