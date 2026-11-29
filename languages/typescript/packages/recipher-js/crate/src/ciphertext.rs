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
use serde::Deserialize;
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
    opens_as: Option<ValueKind>,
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
    pub(crate) fn new(sealed: stack_encrypt::Ciphertext, opens_as: Option<ValueKind>) -> Self {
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
    /// A null decrypts as null when the kind is fixed-width, such as
    /// `int64`.
    ///
    /// # Errors
    ///
    /// Returns `recipher_js::opened_type` for a value encrypted as another
    /// type, and for a null with a variable-width kind, such as `string`.
    /// Returns `recipher_js::not_a_document` for a JSON kind whose value is
    /// not a JSON document.
    pub(crate) fn opened(&self, value: OwnedFrame) -> Outcome<Opened> {
        match self.opens_as {
            None => Ok(Opened::Value(value)),
            Some(ValueKind::Json) => crate::json::opened(&value).map(Opened::Document),
            Some(kind) => as_kind(kind, value).map(Opened::Value),
        }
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
    /// `kinds.json` decrypts a JSON document. With a fixed-width kind, such
    /// as `kinds.int64`, a stored null decrypts as `null`. With any other
    /// kind, a stored null is refused.
    ///
    /// With no kind, the value decrypts as the type it was encrypted as. A
    /// JSON document then decrypts as its JSON text. `JSON.parse` of that
    /// text loses the digits of an integer outside a `number`'s safe range.
    ///
    /// This method does not throw. The method returns an `Err` with one of
    /// two codes:
    ///
    /// - `recipher_js::not_bytes`, when the bytes are not a `Uint8Array`;
    /// - `recipher_js::not_a_kind`, when the kind is not one of `kinds`.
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

/// A kind, in the form the package's `kinds` object writes it:
/// `{ name: "string" }`.
#[derive(Deserialize)]
struct KindArgument {
    name: String,
}

/// The options of `keyset.encrypt`: `{ kind }`. Any other key is refused,
/// so an option that this version does not have is never ignored.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptOptions {
    kind: KindArgument,
}

/// Returns `value`, or `None` when `value` is absent or `undefined`.
fn given(value: Option<Unknown<'_>>) -> Option<Unknown<'_>> {
    value.filter(|value| value.get_type().ok() != Some(ValueType::Undefined))
}

/// Returns the kind that `value` names, or `None` when `value` is absent or
/// `undefined`.
fn kind_of(env: &Env, value: Option<Unknown<'_>>) -> Outcome<Option<ValueKind>> {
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
/// - `recipher_js::not_a_kind`, when the kind is not one of `kinds`.
pub(crate) fn declared_kind(env: &Env, value: Unknown<'_>) -> Outcome<Option<ValueKind>> {
    // A missing argument reaches the addon as `undefined`. `null` is read,
    // and refused like any other value that is not `{ kind }`.
    let Some(value) = given(Some(value)) else {
        return Ok(None);
    };
    let frame = js::read(env, value).map_err(|_| Error::Options)?;
    let options: EncryptOptions =
        stack_encrypt::dynamic::frame::serde::from_slice(frame.frame().as_bytes())
            .map_err(|_| Error::Options)?;
    named(&options.kind).map(Some)
}

/// Returns the kind that `argument` names, when it is one of `kinds`.
fn named(argument: &KindArgument) -> Outcome<ValueKind> {
    Ok(argument
        .name
        .parse::<ValueKind>()
        .ok()
        .filter(|kind| readable(*kind))
        .ok_or(Error::NotAKind)?)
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
/// like a value of it. The list matches `FixedWidthName` in `src/kinds.ts`.
pub(crate) fn fixed_width(kind: ValueKind) -> bool {
    integer(kind)
        || matches!(
            kind,
            ValueKind::Bool
                | ValueKind::Float32
                | ValueKind::Float64
                | ValueKind::Decimal
                | ValueKind::Date
                | ValueKind::Timestamp
                | ValueKind::Uuid
        )
}

/// Returns `value` as `kind`.
///
/// A value of that kind is returned unchanged. The engine's `read` converts
/// an integer to another integer width, or a float to another float width,
/// when the conversion is exact. When `kind` is fixed-width, a plain null
/// or a typed null is returned unchanged. Any other value is refused.
fn as_kind(kind: ValueKind, value: OwnedFrame) -> Outcome<OwnedFrame> {
    let refused = || RecipherErrorFields::from(Error::OpenedType { kind });
    if value.frame().is_null() {
        return if fixed_width(kind) {
            Ok(value)
        } else {
            Err(refused())
        };
    }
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
    use super::{as_kind, readable};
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

    #[test]
    fn a_null_opens_as_null_for_a_fixed_width_kind_and_no_other() {
        let typed = || OwnedFrame::typed_null(FixedType::plain(Width::I64).unwrap());
        for kind in [
            ValueKind::Int64,
            ValueKind::UInt8,
            ValueKind::Bool,
            ValueKind::Float64,
            ValueKind::Decimal,
            ValueKind::Date,
            ValueKind::Timestamp,
            ValueKind::Uuid,
        ] {
            for null in [OwnedFrame::null(), typed()] {
                let opened = as_kind(kind, null).unwrap();
                assert!(opened.frame().is_null(), "{kind}");
            }
        }
        // A value of a variable-width kind has no fixed size, so no null
        // stands in for one.
        for kind in [ValueKind::String, ValueKind::Bytes] {
            let refused = as_kind(kind, OwnedFrame::null()).unwrap_err();
            assert_eq!(refused.code, "recipher_js::opened_type", "{kind}");
        }
    }
}
