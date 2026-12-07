//! JSON documents: the [`Json`] class that `json(..)` makes.
//!
//! The engine is the Stack Encrypt engine, the `stack-encrypt` crate. The
//! engine encrypts a JSON document as the document's JSON text, through its
//! [`JsonPlaintext`] type. Rust's `keyset.encrypt` of a `JsonPlaintext`
//! writes the same ciphertext, so each side decrypts the other's documents.
//!
//! The value bridge, the `recipher-value-napi` crate, converts between a
//! JavaScript value and a JSON document. This module converts nothing. This
//! module passes the document between the bridge and the engine:
//!
//! - To encrypt, `json(..)` asks the bridge for the document's JSON text,
//!   and keeps the text in a [`Json`]. `encrypt` gives the text to the
//!   engine's `dynamic::value::encrypt`, with the declared kind `json`. The
//!   engine parses the text into the [`JsonPlaintext`] it encrypts.
//! - To decrypt, [`opened`] gives the decrypted text to the engine's
//!   parser. The bridge then builds the JavaScript value of the document.
//!
//! The text and the document are plaintext. Each is wiped when it is
//! dropped, and nothing prints either.

use napi::bindgen_prelude::{ClassInstance, FromNapiValue, JavaScriptClassExt, Unknown};
use napi::Env;
use napi_derive::napi;
use stack_encrypt::dynamic::frame::OwnedFrame;
use stack_encrypt::dynamic::read_json;
use stack_encrypt::index::json::JsonPlaintext;
use vitaminc_protected::{Buffer, Controlled, OpaqueDebug};

use crate::error::{Error, RecipherErrorFields};
use crate::js;

/// The deepest a document can nest. The engine's JSON parser reads 127
/// levels of arrays and objects, and `[1]` is one level.
///
/// The bridge checks this depth when `json(..)` reads the document, so the
/// refusal says the document is too deep. The engine's parser would refuse
/// the same text without a reason.
const MAX_DEPTH: usize = 127;

/// The native handle of a JSON document, made by `json(..)`. It holds the
/// document's JSON text, or the failure `encrypt` returns for it.
/// `toString()` and Node's `inspect` hide the document. The package's `Json`
/// type, in `src/value-types.ts`, is what an application sees. napi-rs gives
/// the handle no constructor.
#[napi]
#[derive(OpaqueDebug)]
pub struct Json {
    /// The document's JSON text, or the reason `json(..)` refused it.
    text: Result<Buffer, RecipherErrorFields>,
}

#[napi]
impl Json {
    /// Returns the type's name, and hides the document.
    #[napi(js_name = "toString")]
    pub fn describe(&self) -> &'static str {
        "Json(***)"
    }
}

impl Json {
    /// Returns the document in `value`, when `value` is a `Json`.
    ///
    /// The result records two facts, so it has three cases:
    ///
    /// - `None`: `value` is not a `Json`. That is not a failure. The caller
    ///   reads `value` as any other value.
    /// - `Some(Err(..))`: `value` is a `Json`, and `json(..)` refused its
    ///   document. `json(..)` never throws, so it kept the refusal for
    ///   `encrypt` to return.
    /// - `Some(Ok(..))`: `value` is a `Json`. The result contains its
    ///   document's JSON text, as a bytes value in a frame.
    ///
    /// The `Option` is `Some` when `value` is a `Json`. The `Result` is `Ok`
    /// when that `Json`'s document can be encrypted. A single `Result`
    /// could not tell "not a `Json`" from "a `Json` that was refused".
    ///
    /// `encrypt` calls this function to choose how to read each value:
    ///
    /// ```ignore
    /// let leaf = match Json::of(env, value) {
    ///     // `keyset.encrypt(json({ name: 'Ada' }))`: the document's
    ///     // text, or the refusal that `json(..)` kept.
    ///     Some(text) => Sealable { value: text?, kind: Some(Declared::plain(ValueKind::Json)) },
    ///     // `keyset.encrypt('Ada')`: any other value.
    ///     None => Sealable { value: js::read(env, value)?, kind: None },
    /// };
    /// ```
    pub(crate) fn of(
        env: &Env,
        value: Unknown<'_>,
    ) -> Option<Result<OwnedFrame, RecipherErrorFields>> {
        if !Self::instance_of(env, &value).unwrap_or(false) {
            return None;
        }
        ClassInstance::<Json>::from_unknown(value)
            .ok()
            .map(|json| json.text())
    }

    /// Returns the document's JSON text in a frame, or the refusal that
    /// `json(..)` kept. Each call copies the text, so each `encrypt` of one
    /// `Json` gets a frame of its own to wipe.
    fn text(&self) -> Result<OwnedFrame, RecipherErrorFields> {
        match &self.text {
            Ok(text) => text_frame(text.risky_ref()),
            Err(refusal) => Err(refusal.clone()),
        }
    }
}

/// Makes a JSON document to encrypt as one ciphertext. The document is read
/// now, and a document that cannot be encrypted is kept as its failure,
/// which `encrypt` returns. This function never throws. The package's
/// `json`, in `src/values.ts`, documents which documents are accepted and
/// how a number is stored.
#[napi(js_name = "json", ts_args_type = "document: JsonValue")]
pub fn json_document(env: &Env, document: Unknown<'_>) -> Json {
    Json {
        text: js::read_json(env, document, MAX_DEPTH),
    }
}

/// Returns `text`, the JSON text of a document, as a bytes value in a
/// frame. The engine's `dynamic::value::encrypt` takes a document in this
/// form, and checks the text.
///
/// # Errors
///
/// Returns `recipher_js::value` when the frame cannot be written.
pub(crate) fn text_frame(text: &[u8]) -> Result<OwnedFrame, RecipherErrorFields> {
    OwnedFrame::of(text).map_err(|_| Error::Value.into())
}

/// Returns the document in a decrypted value. The value is the document's
/// JSON text.
///
/// # Errors
///
/// Returns `recipher_js::not_a_document` for a value that is not the text
/// of a JSON document. The failure quotes none of the text.
pub(crate) fn opened(value: &OwnedFrame) -> Result<JsonPlaintext, RecipherErrorFields> {
    read_json(value.frame()).map_err(|_| Error::NotADocument.into())
}

#[cfg(test)]
mod tests {
    use super::{opened, text_frame, MAX_DEPTH};
    use serde_json::json;
    use stack_encrypt::dynamic::frame::OwnedFrame;
    use stack_encrypt::dynamic::read_json;

    /// The text of `levels` arrays, each inside the one before.
    fn nested(levels: usize) -> String {
        format!("{}{}", "[".repeat(levels), "]".repeat(levels))
    }

    // `dynamic::value::encrypt` reads a document declared as `json` with
    // `read_json`. So these tests call `read_json` on the frame that
    // `text_frame` makes, and need no key.

    #[test]
    fn the_text_of_a_document_is_the_document_the_engine_encrypts() {
        let text = text_frame(br#"{"n":5000000000,"big":18446744073709551615,"f":1.5}"#).unwrap();
        assert_eq!(
            read_json(text.frame()).unwrap().value(),
            &json!({"n": 5_000_000_000u64, "big": u64::MAX, "f": 1.5})
        );
    }

    #[test]
    fn the_depth_limit_is_the_depth_the_engine_reads() {
        let deepest = text_frame(nested(MAX_DEPTH).as_bytes()).unwrap();
        assert!(read_json(deepest.frame()).is_ok());
        let too_deep = text_frame(nested(MAX_DEPTH + 1).as_bytes()).unwrap();
        assert!(read_json(too_deep.frame()).is_err());
    }

    #[test]
    fn decrypted_text_opens_as_its_document() {
        let text =
            OwnedFrame::of(r#"{"small": 5, "big": 18446744073709551615, "f": 1e20}"#).unwrap();
        assert_eq!(
            opened(&text).unwrap().value(),
            &json!({"small": 5, "big": u64::MAX, "f": 1e20})
        );
    }

    #[test]
    fn text_that_is_not_a_document_does_not_open() {
        let error = opened(&OwnedFrame::of("{not json").unwrap()).unwrap_err();
        assert_eq!(error.code, "recipher_js::not_a_document");
        assert!(!error.message.contains("not json"));
        // A value that is not text is not a document.
        let error = opened(&OwnedFrame::of(5i64).unwrap()).unwrap_err();
        assert_eq!(error.code, "recipher_js::not_a_document");
    }
}
