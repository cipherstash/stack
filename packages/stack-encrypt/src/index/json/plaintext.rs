//! A JSON document as a plaintext: [`JsonPlaintext`].

use recipher_aead::plaintext::{depth, AnySink, Error as _, Scalar, SourceError, TakesScalar};
use recipher_aead::{FromScalar, Logical, Physical, SealedNull, ValueKind};
use serde_json::Value;
use vitaminc_protected::{Controlled, OpaqueDebug, Protected};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::text::{nests_within, parse_text, to_wiped_text, MAX_DEPTH};
use super::{plain, JsonTextError};
use crate::{Encrypt, EncryptNull};

/// A JSON document that is wiped when it is dropped.
///
/// `serde_json::Value` does not implement [`Zeroize`], and Rust's orphan
/// rule stops this crate adding it. `JsonPlaintext` holds a `Value` and
/// wipes it: every string, object keys included, is overwritten, every
/// number is set to zero and every boolean to `false`. Numbers and booleans
/// are overwritten best-effort, as [`wipe_value`](super::wipe_value) says.
///
/// Build one from a `Value` you already hold, or parse JSON text with
/// [`parse`](Self::parse). Read the document with [`value`](Self::value).
///
/// ```
/// use serde_json::json;
/// use stack_encrypt::index::json::JsonPlaintext;
///
/// let built = JsonPlaintext::from(json!({"name": "Ada", "age": 36}));
/// assert_eq!(built.value()["age"], 36);
///
/// let parsed = JsonPlaintext::parse(r#"{"name": "Ada", "age": 36}"#)?;
/// assert_eq!(parsed.value(), built.value());
/// # Ok::<(), stack_encrypt::index::json::JsonTextError>(())
/// ```
///
/// # One ciphertext
///
/// A `JsonPlaintext` encrypts as **one ciphertext**. It is a single value
/// to the cipher, as a `String` is, so [`KeysetCipher::encrypt`] takes one
/// and returns one [`SealedValue`](crate::SealedValue):
///
/// ```
/// # async fn example() -> Result<(), stack_encrypt::Error> {
/// use serde_json::json;
/// use stack_encrypt::index::json::JsonPlaintext;
/// use stack_encrypt::StackCipher;
///
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
///
/// let profile = JsonPlaintext::from(json!({"name": "Ada", "tags": ["maths"]}));
/// let stored = keyset
///     .encrypt_with_context(profile, ("users", "profile"))
///     .await?;
///
/// let opened: JsonPlaintext = keyset
///     .decrypt_with_context(stored, ("users", "profile"))
///     .await?;
/// assert_eq!(opened.value()["tags"][0], "maths");
/// # Ok(())
/// # }
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(example()).unwrap();
/// ```
///
/// Nothing inside the ciphertext can be searched, and all of it decrypts or
/// none of it does. To search inside a document, use the
/// [JSON index](super).
///
/// ## The stored format
///
/// The plaintext of the ciphertext is the document's **JSON text**, sealed
/// as one text leaf. It is the text `serde_json` writes: no whitespace
/// between tokens, each number in its shortest form that reads back as the
/// same number, and the members of an object in the order the `Value`
/// holds them. That is the same ciphertext as sealing a `String` that holds
/// the text.
///
/// The document is stored as values, not as the text it was parsed from.
/// So whitespace, the order of an object's members, and the spelling of a
/// number (`1.0` or `1e0`) are not kept.
///
/// ## Documents that are refused
///
/// A document is sealed only if decrypting can read it back. Its depth is
/// checked, and its text is parsed by the rules of [`parse_text`], before
/// it is sealed. A document those rules refuse is
/// [`Error::Aead`](crate::Error::Aead), the error for any value that
/// cannot be sealed as given. The depth check does not recurse past the
/// limit, so a document of any depth is refused and not a stack overflow. No key is requested
/// and nothing is stored. A `Value` can hold two such documents:
///
/// - one nested deeper than 127 levels of arrays and objects;
/// - with `serde_json`'s `arbitrary_precision` feature, a number that is
///   not a 64-bit integer or a double. Without that feature every number
///   in a `Value` is one of those.
///
/// [`parse`](Self::parse) refuses both when the document is built.
///
/// ## Decryption
///
/// The ciphertext is checked before the text is parsed. The leaf is opened
/// and authenticated first. Then the text is parsed by the rules of
/// [`parse_text`]. These refusals are possible:
///
/// - [`Error::Aead`](crate::Error::Aead): the leaf did not open.
/// - [`Error::OpenedType`](crate::Error::OpenedType): the leaf opened, but
///   it does not hold a JSON document. It holds a value that is not text,
///   such as a number, or text that [`parse_text`] refuses. The ciphertext
///   is authentic. It was sealed as something else, not altered.
///
/// A leaf does not record that its text is JSON. So a `JsonPlaintext`
/// decrypted as a `String` gives the JSON text, and a `String` that holds
/// JSON text decrypts as a `JsonPlaintext`. The context is checked either
/// way, so neither lets a caller read data they could not read before.
///
/// ## Equality terms
///
/// A `JsonPlaintext` is a single value, so a target that derives an
/// equality term from a single value can derive one from a document. The
/// term is the equality term of the document's JSON text, the same term a
/// `String` holding that text has. Two documents have the same term when
/// they are written as the same text.
///
/// Equal documents are written as the same text when `serde_json` keeps an
/// object's members in key order, which is its default. With its
/// `preserve_order` feature, two objects with the same members in a
/// different order are equal values with different texts, and so have
/// different terms. Numbers compare as `serde_json` compares them: `1` and
/// `1.0` are different values.
///
/// An equality term shows which rows hold the same document. Encrypting a
/// document with `encrypt`, or into a target that has only a ciphertext,
/// derives no term.
///
/// ## What the ciphertext reveals
///
/// The ciphertext is as long as the JSON text, plus a constant. So it
/// shows the size of the document, as the ciphertext of a `String` shows
/// the length of the string. An `Option<JsonPlaintext>` that is `None`
/// seals as a null with no padding, so its length can show that the value
/// is absent.
///
/// # What wiping covers
///
/// The document is wiped when the `JsonPlaintext` is dropped
/// ([`ZeroizeOnDrop`]). It is not `Clone`, so there is one document to
/// wipe. The JSON
/// text written to seal the document is built in a buffer of its final
/// size, and that buffer is wiped when the document has been sealed.
///
/// A `Value` read through [`value`](Self::value) and then cloned is an
/// ordinary value. The caller looks after it, with
/// [`wipe_value`](super::wipe_value).
///
/// `Debug` is redacted. There is no `PartialEq`, which would compare
/// plaintext in variable time: compare the documents that
/// [`value`](Self::value) returns.
///
/// [`KeysetCipher::encrypt`]: crate::KeysetCipher::encrypt
#[derive(OpaqueDebug)]
pub struct JsonPlaintext(Value);

impl JsonPlaintext {
    /// Parse a document from JSON text, by the rules of [`parse_text`].
    ///
    /// # Errors
    ///
    /// [`JsonTextError`]: the text is not JSON, an object repeats a member,
    /// or an integer is outside the 64-bit range. The error says what kind
    /// of mistake it was and where, and never includes any of the text.
    pub fn parse(text: &str) -> Result<Self, JsonTextError> {
        Self::parse_bytes(text.as_bytes())
    }

    /// [`parse`](Self::parse) for text held as bytes, which is refused if
    /// it is not UTF-8.
    pub(crate) fn parse_bytes(text: &[u8]) -> Result<Self, JsonTextError> {
        parse_text(text).map(Self)
    }

    /// The document.
    pub fn value(&self) -> &Value {
        &self.0
    }

    /// Move the document out, for an operation that consumes it and wipes
    /// it itself. What is left behind is a JSON `null`.
    pub(crate) fn into_value(mut self) -> Value {
        std::mem::take(&mut self.0)
    }
}

impl From<Value> for JsonPlaintext {
    /// Take ownership of a document, so it is wiped when the
    /// `JsonPlaintext` is dropped.
    ///
    /// A `Value` holds no NaN or infinity: serde_json stores either as
    /// `null` when it builds one (`json!`, `to_value`, `Value::from`), so
    /// the document holds `null` where the float was. Check a computed
    /// float before it goes into a document.
    fn from(value: Value) -> Self {
        Self(value)
    }
}

impl Zeroize for JsonPlaintext {
    /// Wipe the document. What is left is a JSON `null`.
    fn zeroize(&mut self) {
        plain::wipe(&mut self.0);
        self.0 = Value::Null;
    }
}

impl Drop for JsonPlaintext {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for JsonPlaintext {}

/// One child of a JSON node, decrypted: its value, and its key or index in
/// its parent. Decrypt a [`JsonChild`](super::JsonChild) into this type when
/// your app needs to know which child each value is.
///
/// A member of an object has a [`key`](Self::key) and no
/// [`index`](Self::index). An element of an array has an index and no key.
///
/// The database returns an object's members in a random order. So the
/// value alone does not say which member it is: the key does. The key or
/// index was encrypted with the value, and decrypting checks it against the
/// parent's path. [`JsonSubtreeKey::open_child`](super::JsonSubtreeKey::open_child)
/// describes the whole read. To get the value alone, decrypt into a
/// [`JsonPlaintext`] instead.
///
/// ```
/// # async fn example() -> Result<(), stack_encrypt::Error> {
/// use serde_json::json;
/// use stack_encrypt::index::json::{
///     JsonChildPlaintext, JsonDocument, JsonOptions, JsonPath, JsonPlaintext,
/// };
/// use stack_encrypt::context::{AeadContext, CallerContext};
/// // `eql_simulator` needs this crate's `eql-simulator` feature. The
/// // feature is off by default.
/// use stack_encrypt::{eql_simulator, nonempty, DecryptFrom, EncryptInto, StackCipher};
///
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
/// let profile = json!({"limits": {"seats": 5, "projects": 20}});
/// let stored: JsonDocument = JsonPlaintext::from(profile)
///     .encrypt_into_with_context(
///         &keyset,
///         CallerContext::from(nonempty!("users").with("profile")),
///     )
///     .await?;
///
/// // Your app derives the parent's key, and sends its token as $1.
/// let parent = keyset
///     .json_subtree_key(
///         &JsonPath::parse("$.limits").unwrap(),
///         &JsonOptions::default(),
///         nonempty!("users").with("profile"),
///     )
///     .await?;
///
/// // The database returns the entries. In production, this query does it:
/// //   SELECT eql_v4.json_tree_children(profile, $1::text) FROM users WHERE id = $2
/// let token = &parent.token_bytes()[0];
/// let entries = eql_simulator::json_tree_children(&stored, token)
///     .into_iter()
///     .filter_map(|(slot, _, _)| eql_simulator::entry_row(&stored, slot));
///
/// // Your app decrypts each entry. The key says which member it is.
/// let mut limits = serde_json::Map::new();
/// for entry in entries {
///     let child = JsonChildPlaintext::decrypt_from_with_context(
///         parent.open_child(entry),
///         &cipher,
///         AeadContext::from(nonempty!("users").with("profile")),
///     )
///     .await?;
///     limits.insert(child.key().unwrap().to_owned(), child.value().clone());
/// }
/// assert_eq!(limits, json!({"seats": 5, "projects": 20}).as_object().unwrap().clone());
/// # Ok(())
/// # }
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(example()).unwrap();
/// ```
///
/// The key, the index, and the value are plaintext. Each is wiped when the
/// child is dropped. `Debug` hides all three. The type has no `PartialEq`,
/// like [`JsonPlaintext`].
#[derive(OpaqueDebug)]
pub struct JsonChildPlaintext {
    label: ChildLabel,
    value: JsonPlaintext,
}

/// A child's place in its parent: a member's key or an element's index.
/// Each variant wipes its value when it is dropped.
pub(crate) enum ChildLabel {
    Key(Protected<String>),
    Index(Protected<u64>),
}

impl JsonChildPlaintext {
    /// A member of an object, with its key.
    pub(crate) fn member(key: Protected<String>, value: JsonPlaintext) -> Self {
        Self {
            label: ChildLabel::Key(key),
            value,
        }
    }

    /// An element of an array, with its index.
    pub(crate) fn element(index: u64, value: JsonPlaintext) -> Self {
        Self {
            label: ChildLabel::Index(Protected::new(index)),
            value,
        }
    }

    /// The member's key, for a child of an object. `None` for an element of
    /// an array.
    pub fn key(&self) -> Option<&str> {
        match &self.label {
            ChildLabel::Key(key) => Some(key.risky_ref()),
            ChildLabel::Index(_) => None,
        }
    }

    /// The element's index, for a child of an array. `None` for a member of
    /// an object.
    pub fn index(&self) -> Option<u64> {
        match &self.label {
            ChildLabel::Index(index) => Some(*index.risky_ref()),
            ChildLabel::Key(_) => None,
        }
    }

    /// The child's value: a scalar, or `{}` or `[]` for an empty object or
    /// array.
    pub fn value(&self) -> &Value {
        self.value.value()
    }

    /// The value alone. The key or index is wiped when it is dropped here.
    pub(crate) fn into_value(self) -> JsonPlaintext {
        self.value
    }

    /// The key or the index, for the dynamic interface to write out.
    #[cfg(feature = "dynamic")]
    pub(crate) fn label(&self) -> &ChildLabel {
        &self.label
    }
}

impl Zeroize for JsonChildPlaintext {
    /// Wipes the key or the index, and the value. What is left is an empty
    /// key or the index 0, and a JSON `null`.
    fn zeroize(&mut self) {
        match &mut self.label {
            ChildLabel::Key(key) => key.zeroize(),
            ChildLabel::Index(index) => index.zeroize(),
        }
        self.value.zeroize();
    }
}

/// Every field wipes itself when it is dropped. The key and the index are
/// `Protected`. The value is a [`JsonPlaintext`].
impl ZeroizeOnDrop for JsonChildPlaintext {}

/// The refusal of a document nested deeper than the parser reads.
const TOO_DEEP: &str = "a JSON document nested deeper than 127 levels";

/// A document describes itself to Vitamin C as its JSON text, with
/// [`json_text`](TakesScalar::json_text). A sink that builds a JSON
/// document reads the text as the document. Every other sink takes it as
/// one text scalar. The text is written into a buffer of its final size,
/// read by the sink in place, and wiped when the sink returns.
///
/// The document's depth is checked, and then its text is parsed once
/// before the sink sees it, by the rules decrypting uses. So a document
/// that would not open is a source error here and is never sealed.
impl Encrypt for &JsonPlaintext {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl Scalar for &JsonPlaintext {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        // Depth first, with a walk that stops at the limit: writing a
        // document recurses once per level, so one nested deep enough would
        // overflow the stack before the parser below could refuse it.
        if !nests_within(&self.0, MAX_DEPTH) {
            return Err(S::Error::source(SourceError::msg(TOO_DEEP)));
        }
        let text = to_wiped_text(&self.0).map_err(|e| S::Error::source(SourceError::new(e)))?;
        // What is sealed must open. Decrypting reads the text with
        // `parse_text`, which refuses text a `Value` can hold, so the text
        // is read the same way here and a document that would never open is
        // refused before it is sealed. The document read back is wiped.
        match parse_text(&text) {
            Ok(mut read) => plain::wipe(&mut read),
            Err(refused) => return Err(S::Error::source(SourceError::new(refused))),
        }
        // `parse_text` accepts only UTF-8, so this conversion does not fail.
        // It is checked, not assumed, to keep the text out of an unchecked
        // conversion.
        let text = std::str::from_utf8(&text)
            .map_err(|_| S::Error::source(SourceError::msg("JSON text that is not UTF-8")))?;
        sink.json_text(text)
    }
}

/// The owned form visits through the borrowed one, and is then dropped and
/// wiped.
impl Encrypt for JsonPlaintext {
    const DEPTH: Option<usize> = depth::SCALAR;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl EncryptNull for JsonPlaintext {
    const SEALED_NULL: SealedNull = ValueKind::Json.sealed_null();
}

impl Scalar for JsonPlaintext {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        (&self).visit_scalar(sink)
    }
}

/// A document reads exactly a text scalar that holds JSON text. The text
/// is parsed where the cipher opened it, so no second copy of it is made.
impl FromScalar for JsonPlaintext {
    const EXPECTED: &'static str = "JSON document";
    fn from_scalar(ty: Option<Logical>, value: Physical<'_>) -> Option<Self> {
        match (ty, value) {
            (None, Physical::Text(text)) => Self::parse(text).ok(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use recipher_aead::plaintext::{Raw, Sink};
    use recipher_aead::{Decrypt, Int};
    use serde_json::json;

    /// The text scalar a document describes itself as: what a `String`
    /// reads from the same sink.
    fn text(document: impl Encrypt) -> String {
        document.visit(String::sink().checked()).unwrap()
    }

    #[test]
    fn a_document_is_one_text_scalar_holding_its_compact_json() {
        let document = JsonPlaintext::from(json!({"b": [1, 2.5, null], "a": "é"}));
        let sealed = text(&document);
        // serde_json's map is ordered by key, and writes no whitespace.
        assert_eq!(sealed, r#"{"a":"é","b":[1,2.5,null]}"#);
        assert_eq!(text(document), sealed, "the owned form");
        assert_eq!(<&JsonPlaintext as Encrypt>::DEPTH, depth::SCALAR);
        assert_eq!(
            <JsonPlaintext as EncryptNull>::SEALED_NULL,
            ValueKind::Json.sealed_null(),
            "a document seals its null as the JSON kind says"
        );
        assert_eq!(
            <JsonPlaintext as EncryptNull>::SEALED_NULL,
            SealedNull::Plain,
            "the null of a document is the null leaf"
        );
    }

    /// The length of the one leaf that `value` seals to.
    fn sealed_len<P: Encrypt>(value: P) -> usize {
        use vitaminc_protected::Controlled as _;
        match recipher_aead::plan::<_, core::convert::Infallible>(value) {
            Ok(recipher_aead::CipherText::Single(leaf)) => leaf.risky_ref().len(),
            _ => panic!("not one leaf"),
        }
    }

    /// The null of a document is the one-byte null leaf. The shortest
    /// document is one character of JSON text, such as `0`, and its leaf
    /// is the text tag and that character: two bytes. So the length of a
    /// sealed null of a document is one byte shorter than any document.
    #[test]
    fn the_null_of_a_document_is_one_byte_shorter_than_the_shortest_document() {
        assert_eq!(sealed_len(None::<JsonPlaintext>), 1);
        assert_eq!(sealed_len(JsonPlaintext::from(json!(0))), 2);
    }

    #[test]
    fn every_kind_of_document_reads_back_as_itself() {
        for value in [
            json!(null),
            json!(true),
            json!(-7),
            json!(18_446_744_073_709_551_615u64),
            json!(1.5),
            json!("text with \"quotes\" and \n"),
            json!([]),
            json!({}),
            json!({"nested": {"list": [1, {"k": null}]}}),
        ] {
            let sealed = text(JsonPlaintext::from(value.clone()));
            let read = sealed
                .as_str()
                .visit(JsonPlaintext::sink().checked())
                .unwrap();
            assert_eq!(read.value(), &value, "{sealed}");
        }
    }

    /// A document of `levels` nested arrays.
    fn nested(levels: usize) -> Value {
        (0..levels).fold(Value::Null, |inner, _| Value::Array(vec![inner]))
    }

    #[test]
    fn a_document_the_parser_would_not_read_back_is_refused_as_a_source() {
        // 127 levels is the deepest text `parse_text` reads.
        let deepest = JsonPlaintext::from(nested(127));
        let sealed = text(&deepest);
        assert_eq!(sealed.len(), 127 * 2 + 4, "127 brackets each side of null");
        assert!(JsonPlaintext::parse(&sealed).is_ok());

        let deeper = JsonPlaintext::from(nested(128));
        let refused = (&deeper).visit(String::sink().checked()).unwrap_err();
        assert!(
            matches!(refused, recipher_aead::DecodeError::Source(_)),
            "the source refuses, not the sink: {refused:?}"
        );
        // The depth check refuses it, before any text is written, and its
        // message names no part of the document.
        let recipher_aead::DecodeError::Source(source) = refused else {
            unreachable!()
        };
        assert_eq!(source.to_string(), TOO_DEEP);
        // The owned form refuses the same way.
        assert!(deeper.visit(String::sink().checked()).is_err());
        // So does a document far deeper than writing one could recurse.
        assert!(JsonPlaintext::from(nested(3_000))
            .visit(String::sink().checked())
            .is_err());
    }

    /// The depth walk counts levels as the parser does, for arrays and
    /// objects alike, and agrees with it at the limit.
    #[test]
    fn the_depth_walk_counts_levels_as_the_parser_does() {
        let object =
            |levels: usize| (0..levels).fold(Value::Null, |inner, _| json!({ "k": inner }));
        assert!(nests_within(&json!(1), 0), "a scalar is no level");
        assert!(!nests_within(&json!([]), 0), "an empty array is one level");
        assert!(!nests_within(&json!({}), 0), "an empty object is one level");
        assert!(nests_within(&json!([]), 1));
        assert!(nests_within(&json!({}), 1));
        // The deepest member decides, wherever it sits.
        assert!(nests_within(&json!([1, [2], 3]), 2));
        assert!(!nests_within(&json!([1, [2, [3]], 4]), 2));
        assert!(!nests_within(&json!({"a": 1, "b": {"c": [1]}}), 2));
        for (value, levels) in [
            (nested(127), 127),
            (object(127), 127),
            (nested(128), 128),
            (object(128), 128),
        ] {
            let fits = levels <= MAX_DEPTH;
            assert_eq!(nests_within(&value, MAX_DEPTH), fits, "{levels} levels");
            // The parser agrees, on the text of the same document.
            let text = serde_json::to_vec(&value).unwrap();
            assert_eq!(parse_text(&text).is_ok(), fits, "{levels} levels");
        }
    }

    #[test]
    fn parse_applies_the_engines_rules() {
        let parsed = JsonPlaintext::parse(r#" {"a": 1} "#).unwrap();
        assert_eq!(parsed.value(), &json!({"a": 1}));
        assert!(matches!(
            JsonPlaintext::parse(r#"{"a": 1, "a": 2}"#),
            Err(JsonTextError::DuplicateKey { .. })
        ));
        assert!(matches!(
            JsonPlaintext::parse("18446744073709551616"),
            Err(JsonTextError::IntegerRange)
        ));
        assert!(matches!(
            JsonPlaintext::parse("{"),
            Err(JsonTextError::Syntax { .. })
        ));
    }

    #[test]
    fn only_json_text_reads_as_a_document() {
        let refused = |value: Raw<'_>| value.visit(JsonPlaintext::sink().checked()).is_err();
        // Text that is not a document by the engine's rules.
        assert!(refused(Raw(None, Physical::Text("{"))));
        assert!(refused(Raw(None, Physical::Text(r#"{"a":1,"a":2}"#))));
        // The same text in a bytes leaf: a document is stored as text.
        assert!(refused(Raw(None, Physical::Bytes(b"{}"))));
        // A number is a JSON document as text, and not as an integer leaf.
        assert!(refused(Raw(None, Physical::Int(Int::I32(1)))));
        assert!(!refused(Raw(None, Physical::Text("1"))));
        // Text with a logical type is not plain text.
        assert!(refused(Raw(Some(Logical::Date), Physical::Text("1"))));
        assert!(
            None::<i32>.visit(JsonPlaintext::sink().checked()).is_err(),
            "a null"
        );
        assert_eq!(<JsonPlaintext as FromScalar>::EXPECTED, "JSON document");
    }

    #[test]
    fn an_absent_document_is_none_and_a_json_null_is_a_document() {
        let absent = None::<JsonPlaintext>
            .visit(Option::<JsonPlaintext>::sink().checked())
            .unwrap();
        assert!(absent.is_none());
        let null = Some(JsonPlaintext::from(Value::Null))
            .visit(Option::<JsonPlaintext>::sink().checked())
            .unwrap()
            .expect("a JSON null is present");
        assert_eq!(null.value(), &Value::Null);
    }

    #[test]
    fn zeroize_leaves_a_null() {
        let mut document = JsonPlaintext::from(json!({"secret": "hunter2", "pin": 1234}));
        document.zeroize();
        assert_eq!(document.value(), &Value::Null);
    }

    #[test]
    fn debug_never_shows_the_document() {
        let document = JsonPlaintext::from(json!({"secret": "hunter2"}));
        let shown = format!("{document:?}");
        assert_eq!(
            shown,
            r#"stack_encrypt::index::json::plaintext::JsonPlaintext("***")"#
        );
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    mod given_an_opened_child {
        use super::*;

        fn member() -> JsonChildPlaintext {
            JsonChildPlaintext::member(
                Protected::new("secret".to_owned()),
                JsonPlaintext::from(json!("hunter2")),
            )
        }

        fn element() -> JsonChildPlaintext {
            JsonChildPlaintext::element(7, JsonPlaintext::from(json!(1234)))
        }

        #[test]
        fn a_member_has_its_key_and_no_index() {
            let child = member();
            assert_eq!(child.key(), Some("secret"), "the member's key");
            assert_eq!(child.index(), None, "a member has no index");
            assert_eq!(child.value(), &json!("hunter2"), "the member's value");
        }

        #[test]
        fn an_element_has_its_index_and_no_key() {
            let child = element();
            assert_eq!(child.index(), Some(7), "the element's index");
            assert_eq!(child.key(), None, "an element has no key");
            assert_eq!(child.value(), &json!(1234), "the element's value");
        }

        #[test]
        fn zeroize_wipes_the_key_and_the_value() {
            let mut child = member();
            child.zeroize();
            assert_eq!(child.key(), Some(""), "the key is wiped");
            assert_eq!(child.value(), &Value::Null, "the value is wiped");
        }

        #[test]
        fn zeroize_wipes_the_index_and_the_value() {
            let mut child = element();
            child.zeroize();
            assert_eq!(child.index(), Some(0), "the index is wiped");
            assert_eq!(child.value(), &Value::Null, "the value is wiped");
        }

        #[test]
        fn debug_shows_neither_label_nor_value() {
            for child in [member(), element()] {
                assert_eq!(
                    format!("{child:?}"),
                    "stack_encrypt::index::json::plaintext::JsonChildPlaintext { label: \"***\", value: \"***\" }",
                    "the key, the index and the value are plaintext"
                );
            }
        }

        #[test]
        fn into_value_keeps_the_value_alone() {
            for (child, value) in [(member(), json!("hunter2")), (element(), json!(1234))] {
                assert_eq!(
                    child.into_value().value(),
                    &value,
                    "the value, without its key or index"
                );
            }
        }
    }
}
