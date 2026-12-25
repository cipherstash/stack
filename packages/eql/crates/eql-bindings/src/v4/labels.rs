//! The labels of a stored EQL v4 value: its key `l`.

use std::collections::{btree_map, BTreeMap};
use std::fmt;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};
use serde::de::{Error as _, MapAccess};
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use stack_encrypt::index::{EqualityTerm, MatchConfig, MatchTerms, OpeTerm, OreBlockTerm, OreTerm};
use stack_encrypt::sealed::{MapReader, Reader, SealedValue, SequenceReader, Visitor};
use stack_encrypt::{Error, Orderable, PassthroughFrame, Term};
use ts_rs::TS;

/// The labels of the declaration that encrypted a stored EQL v4 value,
/// other than the label of its path. They are the key `l` of the value.
///
/// A declaration writes each label beside the sealed value, in the clear.
/// An example is the tenant of a labelled partition. Each label is under
/// its key, such as `tenant_id` or `unique_id`. Its value is the frame
/// that the declaration wrote, as it is. The label of the path is the
/// table and the column in `i`, so it is not here.
///
/// In JSON, `l` is an object. Each key maps to the frame of its label, in
/// base64 with padding, the alphabet that `c` uses. A value with no label
/// but its path leaves `l` out. So its JSON is the JSON that the value had
/// before the key `l` was added. An empty object reads as no labels.
///
/// A label is not a secret, so this type has no `Protected` value.
///
/// # Example
///
/// The column `users`, `email` in the partition of tenant 42 stores the
/// label `tenant_id`. Its value is the integer 42, of 64 bits:
///
/// ```
/// use eql_bindings::v4::text::TextEq;
/// use stack_encrypt::sealed::label_value;
/// use stack_encrypt::ContextPiece;
///
/// let stored: TextEq = serde_json::from_str(
///     r#"{
///         "v": 4,
///         "i": { "t": "users", "c": "email" },
///         "c": "stack-encrypt:1:AA==",
///         "hm": "00",
///         "l": { "tenant_id": "ByoAAAAAAAAA" }
///     }"#,
/// )?;
///
/// let frame = stored.l.frame("tenant_id").expect("a label under tenant_id");
/// assert_eq!(label_value(frame), Some(ContextPiece::U64(42)));
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, TS)]
#[ts(type = "Record<string, string>")]
pub struct Labels(BTreeMap<String, PassthroughFrame>);

impl Labels {
    /// Whether there are no labels. A value with no labels leaves `l` out
    /// of its JSON.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The number of labels.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The frame of the label under `key`, or `None` when there is no
    /// label under `key`.
    pub fn frame(&self, key: &str) -> Option<&PassthroughFrame> {
        self.0.get(key)
    }

    /// The key of each label, in the order of the keys.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Each label: its key, then its frame, in the order of the keys.
    pub(crate) fn into_frames(self) -> btree_map::IntoIter<String, PassthroughFrame> {
        self.0.into_iter()
    }

    /// These labels, with the frame of `node` under `key` when `node` is a
    /// label. Another kind of node is skipped, such as the term of an
    /// index that the EQL type does not store.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedShape`] when `node` is a second label under
    /// `key`.
    pub(crate) fn with_node<N: Reader>(self, key: &str, node: N) -> Result<Self, Error> {
        match node.read(LabelFrameVisitor)? {
            Some(frame) => self.with_label(key, frame),
            None => Ok(self),
        }
    }

    /// These labels, with `frame` under `key`.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedShape`] when there is a label under `key`
    /// already.
    fn with_label(mut self, key: &str, frame: PassthroughFrame) -> Result<Self, Error> {
        match self.0.insert(key.to_owned(), frame) {
            Some(_) => Err(Error::UnsupportedShape),
            None => Ok(self),
        }
    }
}

/// Reads a node as the frame of a label. Every other kind of node gives
/// `None`, and is dropped.
struct LabelFrameVisitor;

impl Visitor for LabelFrameVisitor {
    type Value = Option<PassthroughFrame>;

    fn label(self, frame: PassthroughFrame) -> Result<Self::Value, Error> {
        Ok(Some(frame))
    }

    fn sealed(self, _: SealedValue) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn sequence<R: SequenceReader>(self, _: R) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn map<R: MapReader>(self, _: R) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn empty_sequence(self, _: SealedValue) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn empty_map(self, _: SealedValue) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn passthrough(self, _: PassthroughFrame) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn term(self, _: Term) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn equality(self, _: EqualityTerm) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn matching<O: MatchConfig>(self, _: MatchTerms<O>) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn ore<T: Orderable>(self, _: OreTerm<T>) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn ope<T: Orderable>(self, _: OpeTerm<T>) -> Result<Self::Value, Error> {
        Ok(None)
    }

    fn ore_block<T: Orderable>(self, _: OreBlockTerm<T>) -> Result<Self::Value, Error> {
        Ok(None)
    }
}

/// An object: each key, then the frame of its label in base64.
impl Serialize for Labels {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, frame) in &self.0 {
            map.serialize_entry(key, &STANDARD.encode(&frame.0))?;
        }
        map.end()
    }
}

/// Reads an object of base64 text, each the frame of a label.
///
/// # Errors
///
/// The error of the deserializer when the JSON is not an object of text.
/// A key that is in the object twice is refused. So is text that is not
/// base64. The frame is not read: a declaration reads it when it opens the
/// value.
impl<'de> Deserialize<'de> for Labels {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(LabelsVisitor)
    }
}

/// The serde visitor of [`Labels`].
struct LabelsVisitor;

impl<'de> serde::de::Visitor<'de> for LabelsVisitor {
    type Value = Labels;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("an object of labels, each the base64 of a frame")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Labels, A::Error> {
        let mut labels = BTreeMap::new();
        while let Some((key, encoded)) = map.next_entry::<String, String>()? {
            let frame = STANDARD.decode(&encoded).map_err(|error| {
                A::Error::custom(format_args!("the label `{key}` is not base64: {error}"))
            })?;
            if labels.contains_key(&key) {
                return Err(A::Error::custom(format_args!(
                    "the label `{key}` is in `l` twice"
                )));
            }
            labels.insert(key, PassthroughFrame(frame));
        }
        Ok(Labels(labels))
    }
}

/// An object of base64 text.
impl JsonSchema for Labels {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Labels".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "object",
            "additionalProperties": { "type": "string", "contentEncoding": "base64" },
            "description": "The labels of the declaration, other than the label of its path: each key, then the frame of its label in base64."
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The labels of `json`.
    fn labels(json: &str) -> Result<Labels, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn reads_an_empty_object_as_no_labels() {
        assert_eq!(labels("{}").expect("labels"), Labels::default());
    }

    #[test]
    fn writes_each_frame_in_base64_in_the_order_of_the_keys() {
        let read =
            labels(r#"{"unique_id":"BwkAAAAAAAAA","tenant_id":"ByoAAAAAAAAA"}"#).expect("labels");

        assert_eq!(
            serde_json::to_string(&read).expect("labels are JSON"),
            r#"{"tenant_id":"ByoAAAAAAAAA","unique_id":"BwkAAAAAAAAA"}"#
        );
        assert_eq!(read.keys().collect::<Vec<_>>(), ["tenant_id", "unique_id"]);
        assert_eq!(read.len(), 2);
    }

    #[test]
    fn reads_the_bytes_of_each_frame_as_they_are() {
        let read = labels(r#"{"tenant_id":"ByoAAAAAAAAA"}"#).expect("labels");

        assert_eq!(
            read.frame("tenant_id").map(|frame| frame.0.as_slice()),
            Some([7, 42, 0, 0, 0, 0, 0, 0, 0].as_slice())
        );
        assert!(read.frame("unique_id").is_none());
    }

    #[test]
    fn refuses_text_that_is_not_base64() {
        let refused = labels(r#"{"tenant_id":"not base64!"}"#).unwrap_err();

        assert!(
            refused
                .to_string()
                .starts_with("the label `tenant_id` is not base64"),
            "{refused}"
        );
    }

    #[test]
    fn refuses_a_key_that_is_in_the_object_twice() {
        let refused =
            labels(r#"{"tenant_id":"ByoAAAAAAAAA","tenant_id":"ByoAAAAAAAAA"}"#).unwrap_err();

        assert!(
            refused
                .to_string()
                .starts_with("the label `tenant_id` is in `l` twice"),
            "{refused}"
        );
    }

    #[test]
    fn refuses_a_value_that_is_not_text() {
        assert!(labels(r#"{"tenant_id":42}"#).is_err());
        assert!(labels(r#"["tenant_id"]"#).is_err());
    }

    #[test]
    fn refuses_a_second_label_under_one_key() {
        let labels = Labels::default()
            .with_label("tenant_id", PassthroughFrame(vec![1]))
            .expect("one label");

        let refused = labels.with_label("tenant_id", PassthroughFrame(vec![2]));

        assert!(
            matches!(refused, Err(Error::UnsupportedShape)),
            "{refused:?}"
        );
    }
}
