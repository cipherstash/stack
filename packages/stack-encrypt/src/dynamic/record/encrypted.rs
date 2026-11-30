//! An encrypted record as typed values: [`EncryptedRecord`], and the
//! [`EncryptedField`] of each of its fields. The form, and how a language
//! binding moves it across, are in the
//! [`record` module docs](super#an-encrypted-record-as-a-type).

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use vitaminc_aead::frame::{Frame, OwnedFrame};
use vitaminc_protected::Controlled;

use crate::dynamic::TermBytes;
use crate::dynamic::{Error, Found, Reason};
use crate::{Ciphertext, PassthroughFrame, StackCipherText};

/// One encrypted record: the outputs of each of its fields, in the order
/// the plan names the fields.
///
/// [`record::encrypt`](super::encrypt) returns one when the caller asks
/// for it, and [`record::decrypt`](super::decrypt) takes one back. A
/// language binding moves it to its language and back as a frame:
/// [`to_frame`](Self::to_frame) and [`from_frame`](Self::from_frame). A
/// batch is a `Vec<EncryptedRecord>`, and moves as
/// [`batch_to_frame`](Self::batch_to_frame) and
/// [`batch_from_frame`](Self::batch_from_frame).
///
/// A field with `"null": "sql"` and no value has no entry.
///
/// `Debug` prints each field's name and the names of its outputs. It
/// prints no value, term, or ciphertext.
#[derive(Clone, Default)]
pub struct EncryptedRecord {
    fields: Vec<(String, EncryptedField)>,
}

/// The outputs of one field of an [`EncryptedRecord`], under Stack
/// Encrypt's keys. Each output is optional: a field has the outputs its plan
/// field declares.
///
/// | Key | Output | Type |
/// |---|---|---|
/// | `c` | the sealed value | [`Ciphertext`] |
/// | `eq`, `match`, `ore`, `ope`, `ore_block` | an index term | [`TermBytes`] |
/// | `passthrough` | the field's value, not encrypted | [`PassthroughFrame`] |
/// | `target` | the value of a field that names a target type | bytes |
///
/// `c` is always one sealed value. A field whose value is a list, a map,
/// or an empty container is refused before it is encrypted.
///
/// `Debug` prints the names of the outputs that the field has. It prints
/// no value, term, or ciphertext.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedField {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sealed")]
    c: Option<Ciphertext>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "term")]
    eq: Option<TermBytes>,
    #[serde(
        rename = "match",
        default,
        skip_serializing_if = "Option::is_none",
        with = "term"
    )]
    match_: Option<TermBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "term")]
    ore: Option<TermBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "term")]
    ope: Option<TermBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "term")]
    ore_block: Option<TermBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "clear")]
    passthrough: Option<PassthroughFrame>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bytes")]
    target: Option<Vec<u8>>,
}

/// The output keys, in the order a field writes them.
pub(super) const KEYS: [&str; 8] = [
    "c",
    "eq",
    "match",
    "ore",
    "ope",
    "ore_block",
    "passthrough",
    "target",
];

impl EncryptedRecord {
    /// A record of `fields`, in order.
    pub(super) fn new(fields: Vec<(String, EncryptedField)>) -> Self {
        Self { fields }
    }

    /// The fields and their outputs, in order.
    pub(super) fn into_fields(self) -> Vec<(String, EncryptedField)> {
        self.fields
    }

    /// Each field's name and outputs, in the record's order.
    pub fn fields(&self) -> impl ExactSizeIterator<Item = (&str, &EncryptedField)> {
        self.fields
            .iter()
            .map(|(name, field)| (name.as_str(), field))
    }

    /// The outputs of the field named `name`, if the record has it.
    pub fn field(&self, name: &str) -> Option<&EncryptedField> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, field)| field)
    }

    /// The record as a frame: an object with one entry for each field, each
    /// an object of the field's outputs. The frame is in a buffer that is
    /// wiped when it is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] with [`Reason::Unframeable`] when a passthrough
    /// value nests too deep to be written where it sits in the frame.
    pub fn to_frame(&self) -> Result<OwnedFrame, Error> {
        written(recipher_frame::serde::to_vec(self), |at| {
            self.fields.get(at).map(|(name, _)| name.as_str())
        })
    }

    /// The record in `frame`. Only the frame's structure is
    /// checked. Whether the record fits a plan is checked by
    /// [`record::decrypt`](super::decrypt).
    ///
    /// # Errors
    ///
    /// [`Error::Record`], naming the field and the output where there is
    /// one:
    ///
    /// - [`Reason::NotAnObject`]: the frame is not an object.
    /// - [`Reason::OutputsNotMap`]: a field is not an object of outputs.
    /// - [`Reason::NotAnOutput`]: a field has a key that is not an output.
    /// - [`Reason::NotSealed`]: `c` is not one sealed value's bytes.
    /// - [`Reason::NotPassthrough`]: a term or a target value is not bytes.
    pub fn from_frame(frame: Frame<'_>) -> Result<Self, Error> {
        recipher_frame::serde::from_frame(frame).map_err(|error| read(&error, frame))
    }

    /// A batch of records as a frame: an array of records.
    ///
    /// # Errors
    ///
    /// As [`to_frame`](Self::to_frame), with the row of the record.
    pub fn batch_to_frame(records: &[EncryptedRecord]) -> Result<OwnedFrame, Error> {
        let result = recipher_frame::serde::to_vec(records);
        let row = result
            .as_ref()
            .err()
            .and_then(|error| match error.path().first() {
                Some(recipher_frame::serde::PathSegment::Index(at)) => Some(*at),
                _ => None,
            });
        let fields = row
            .and_then(|at| records.get(at))
            .map(|record| &record.fields);
        written(result, |at| {
            fields
                .and_then(|fields| fields.get(at))
                .map(|(name, _)| name.as_str())
        })
    }

    /// The batch of records in `frame`, an array of records.
    ///
    /// # Errors
    ///
    /// As [`from_frame`](Self::from_frame), with the row of the record. A
    /// frame that is not an array is [`Reason::NotAnObject`].
    pub fn batch_from_frame(frame: Frame<'_>) -> Result<Vec<Self>, Error> {
        recipher_frame::serde::from_frame(frame).map_err(|error| read(&error, frame))
    }
}

impl EncryptedField {
    /// The sealed value, `c`.
    pub fn ciphertext(&self) -> Option<&Ciphertext> {
        self.c.as_ref()
    }

    /// The index term under `key`: `eq`, `match`, `ore`, `ope`, or
    /// `ore_block`. `None` for any other key, and for a term the field does
    /// not have.
    pub fn term(&self, key: &str) -> Option<&TermBytes> {
        match key {
            "eq" => self.eq.as_ref(),
            "match" => self.match_.as_ref(),
            "ore" => self.ore.as_ref(),
            "ope" => self.ope.as_ref(),
            "ore_block" => self.ore_block.as_ref(),
            _ => None,
        }
    }

    /// The field's value, not encrypted, for a passthrough field.
    pub fn passthrough(&self) -> Option<&PassthroughFrame> {
        self.passthrough.as_ref()
    }

    /// The value of a field that names a target type: the bytes the target
    /// returned.
    pub fn target(&self) -> Option<&[u8]> {
        self.target.as_deref()
    }

    /// The names of the outputs the field has, in the order it writes them.
    pub fn outputs(&self) -> impl Iterator<Item = &'static str> + '_ {
        KEYS.into_iter().filter(|key| self.has(key))
    }

    fn has(&self, key: &str) -> bool {
        match key {
            "c" => self.c.is_some(),
            "passthrough" => self.passthrough.is_some(),
            "target" => self.target.is_some(),
            key => self.term(key).is_some(),
        }
    }

    /// The field as a frame: an object of its outputs.
    ///
    /// # Errors
    ///
    /// As [`EncryptedRecord::to_frame`], naming no field.
    pub fn to_frame(&self) -> Result<OwnedFrame, Error> {
        written(recipher_frame::serde::to_vec(self), |_| None)
    }

    /// The field in `frame`, an object of its outputs.
    ///
    /// # Errors
    ///
    /// As [`EncryptedRecord::from_frame`], naming no field. A frame that is
    /// not an object is [`Reason::OutputsNotMap`].
    pub fn from_frame(frame: Frame<'_>) -> Result<Self, Error> {
        recipher_frame::serde::from_frame(frame)
            .map_err(|error| field_refusal(error.path(), Some(frame)))
    }

    pub(super) fn set_ciphertext(&mut self, ciphertext: Ciphertext) {
        self.c = Some(ciphertext);
    }

    /// Set the term under `key`. `false` for a key that is not a term's.
    pub(super) fn set_term(&mut self, key: &str, term: TermBytes) -> bool {
        let slot = match key {
            "eq" => &mut self.eq,
            "match" => &mut self.match_,
            "ore" => &mut self.ore,
            "ope" => &mut self.ope,
            "ore_block" => &mut self.ore_block,
            _ => return false,
        };
        *slot = Some(term);
        true
    }

    pub(super) fn set_passthrough(&mut self, value: PassthroughFrame) {
        self.passthrough = Some(value);
    }

    pub(super) fn set_target(&mut self, value: Vec<u8>) {
        self.target = Some(value);
    }

    pub(super) fn take_ciphertext(&mut self) -> Option<Ciphertext> {
        self.c.take()
    }

    pub(super) fn take_passthrough(&mut self) -> Option<PassthroughFrame> {
        self.passthrough.take()
    }

    pub(super) fn take_target(&mut self) -> Option<Vec<u8>> {
        self.target.take()
    }
}

impl fmt::Debug for EncryptedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.outputs()).finish()
    }
}

impl fmt::Debug for EncryptedRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.fields.iter().map(|(name, field)| (name, field)))
            .finish()
    }
}

// =============================================================================
// serde
// =============================================================================

impl Serialize for EncryptedRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.fields.len()))?;
        for (name, field) in &self.fields {
            map.serialize_entry(name, field)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for EncryptedRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Fields;

        impl<'de> Visitor<'de> for Fields {
            type Value = EncryptedRecord;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of fields")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<EncryptedRecord, A::Error> {
                let mut fields = Vec::with_capacity(map.size_hint().unwrap_or(0));
                let mut seen = HashSet::new();
                while let Some(name) = map.next_key::<String>()? {
                    if !seen.insert(name.clone()) {
                        return Err(de::Error::duplicate_field("a field"));
                    }
                    let field = map.next_value::<EncryptedField>()?;
                    fields.push((name, field));
                }
                Ok(EncryptedRecord { fields })
            }
        }

        deserializer.deserialize_map(Fields)
    }
}

/// Bytes, read from a bytes node.
struct BytesVisitor<F>(F, &'static str);

impl<'de, T, F: FnOnce(&[u8]) -> Option<T>> Visitor<'de> for BytesVisitor<F> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.1)
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<T, E> {
        (self.0)(bytes).ok_or_else(|| E::invalid_value(de::Unexpected::Other("bytes"), &self.1))
    }
}

/// Bytes written as a bytes node.
struct WireBytes<'a>(&'a [u8]);

impl Serialize for WireBytes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

/// `c`: the sealed value's stable bytes ([`Ciphertext::to_bytes`]).
mod sealed {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        value: &Option<Ciphertext>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let bytes = value.as_ref().map(Ciphertext::to_bytes).unwrap_or_default();
        WireBytes(&bytes).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Ciphertext>, D::Error> {
        deserializer
            .deserialize_bytes(BytesVisitor(
                |bytes: &[u8]| Ciphertext::from_bytes(bytes).ok(),
                "a sealed value's bytes",
            ))
            .map(Some)
    }
}

/// A term: its bytes.
mod term {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        value: &Option<TermBytes>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let bytes = value.as_ref().map(TermBytes::as_bytes).unwrap_or_default();
        WireBytes(bytes).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<TermBytes>, D::Error> {
        deserializer
            .deserialize_bytes(BytesVisitor(
                |bytes: &[u8]| Some(TermBytes::from_bytes(bytes.to_vec())),
                "a term's bytes",
            ))
            .map(Some)
    }
}

/// `target`: the target's bytes.
mod bytes {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        WireBytes(value.as_deref().unwrap_or_default()).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        deserializer
            .deserialize_bytes(BytesVisitor(
                |bytes: &[u8]| Some(bytes.to_vec()),
                "a target's bytes",
            ))
            .map(Some)
    }
}

/// `passthrough`: the value's frame node, as it is
/// ([`recipher_frame::serde::raw`]). A passthrough can be a date, a
/// timestamp, a decimal, or a UUID. serde has no model for those.
mod clear {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        value: &Option<PassthroughFrame>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let node = value
            .as_ref()
            .map(|value| value.0.as_slice())
            .unwrap_or_default();
        recipher_frame::serde::raw::serialize_bytes(node, serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<PassthroughFrame>, D::Error> {
        let node = recipher_frame::serde::raw::deserialize(deserializer)?;
        Ok(Some(PassthroughFrame(node.risky_unwrap())))
    }
}

// =============================================================================
// Errors
// =============================================================================

/// A record or field written as a frame, or the refusal. A refusal is the
/// frame writer's: a passthrough value too deep for where it sits. `name`
/// gives the name of the field at a position of the record.
fn written<'a>(
    result: Result<vitaminc_protected::Buffer, recipher_frame::serde::Error>,
    name: impl Fn(usize) -> Option<&'a str>,
) -> Result<OwnedFrame, Error> {
    use recipher_frame::serde::PathSegment;
    let buffer = result.map_err(|error| {
        let mut path = error.path();
        let row = match path.first() {
            Some(PathSegment::Index(at)) => {
                path = &path[1..];
                Some(*at)
            }
            _ => None,
        };
        let field = match path.first() {
            Some(PathSegment::Entry(at)) => name(*at).map(str::to_owned),
            _ => None,
        };
        let output = match path.get(1) {
            Some(PathSegment::Key(key)) => Some(key.clone()),
            _ => None,
        };
        Error::Record {
            field,
            row,
            reason: Reason::Unframeable,
            found: None,
            output,
        }
    })?;
    OwnedFrame::from_buffer(buffer).map_err(|_| Error::Internal)
}

/// A frame that does not read as a record, or as a batch of records, as a
/// refusal. The refusal names the row, the field, and the output, where the
/// path leads to one. The path names a field by its position, so its name is
/// read from the frame. An unknown output key is never repeated.
fn read(error: &recipher_frame::serde::Error, frame: Frame<'_>) -> Error {
    use recipher_frame::serde::PathSegment;
    let mut path = error.path();
    let mut node = frame;
    let mut row = None;
    if let Some(PathSegment::Index(at)) = path.first() {
        row = Some(*at);
        path = &path[1..];
        if let Some(record) = node.elements().and_then(|mut rows| rows.nth(*at)) {
            node = record;
        }
    }
    let Some(PathSegment::Entry(at)) = path.first() else {
        return Error::Record {
            field: None,
            row,
            reason: Reason::NotAnObject,
            found: Some(Found::of_frame(node)),
            output: None,
        };
    };
    let entry = node.entries().and_then(|mut entries| entries.nth(*at));
    let name = entry.map(|(name, _)| name.to_owned());
    let mut refusal = field_refusal(&path[1..], entry.map(|(_, value)| value));
    if let Error::Record { field, row: at, .. } = &mut refusal {
        *field = name;
        *at = row;
    }
    refusal
}

/// The refusal of one field's frame, `value`, at `path` within it.
fn field_refusal(path: &[recipher_frame::serde::PathSegment], value: Option<Frame<'_>>) -> Error {
    use recipher_frame::serde::PathSegment;
    let (reason, output) = match path.first() {
        Some(PathSegment::Key(key)) if key == "c" => (Reason::NotSealed, Some(key.clone())),
        Some(PathSegment::Key(key)) => (Reason::NotPassthrough, Some(key.clone())),
        // An error about the field's object itself: it is not one, or one
        // of its keys is not an output. The key is not repeated.
        _ if value.is_some_and(|value| value.entries().is_none()) => (Reason::OutputsNotMap, None),
        _ => (Reason::NotAnOutput, None),
    };
    Error::Record {
        field: None,
        row: None,
        reason,
        found: None,
        output,
    }
}

// =============================================================================
// What a record path encrypts to and decrypts from
// =============================================================================

/// What a record encrypts to: the stored tree ([`StackCipherText`]), one
/// [`EncryptedRecord`], or a batch of them (`Vec<EncryptedRecord>`). Sealed:
/// only those three implement it.
pub trait EncryptedForm: form::Form {}

/// What a record decrypts from: the stored tree ([`StackCipherText`]), one
/// [`EncryptedRecord`], or a batch of them (`Vec<EncryptedRecord>`). Sealed:
/// only those three implement it.
pub trait StoredForm: form::Source {}

impl EncryptedForm for StackCipherText {}
impl EncryptedForm for EncryptedRecord {}
impl EncryptedForm for Vec<EncryptedRecord> {}
impl StoredForm for StackCipherText {}
impl StoredForm for EncryptedRecord {}
impl StoredForm for Vec<EncryptedRecord> {}

pub(crate) mod form {
    use super::{EncryptedRecord, StackCipherText};

    /// Which form a record encrypts to.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Shape {
        /// The stored tree: one record or a batch, as the source is.
        Tree,
        /// One typed record.
        Record,
        /// A batch of typed records.
        Records,
    }

    /// A record path's result, in the form it was asked for.
    pub enum Shaped {
        Tree(StackCipherText),
        Record(EncryptedRecord),
        Records(Vec<EncryptedRecord>),
    }

    /// What a record path decrypts from.
    pub enum Stored {
        Tree(StackCipherText),
        Record(EncryptedRecord),
        Records(Vec<EncryptedRecord>),
    }

    /// A form a record encrypts to.
    pub trait Form: Sized + Send + 'static {
        /// Which form.
        const SHAPE: Shape;
        /// The result, if it is this form.
        fn from_shaped(shaped: Shaped) -> Option<Self>;
    }

    /// A form a record decrypts from.
    pub trait Source: Sized + Send + 'static {
        /// The stored record.
        fn into_stored(self) -> Stored;
    }

    impl Form for StackCipherText {
        const SHAPE: Shape = Shape::Tree;
        fn from_shaped(shaped: Shaped) -> Option<Self> {
            match shaped {
                Shaped::Tree(tree) => Some(tree),
                _ => None,
            }
        }
    }

    impl Form for EncryptedRecord {
        const SHAPE: Shape = Shape::Record;
        fn from_shaped(shaped: Shaped) -> Option<Self> {
            match shaped {
                Shaped::Record(record) => Some(record),
                _ => None,
            }
        }
    }

    impl Form for Vec<EncryptedRecord> {
        const SHAPE: Shape = Shape::Records;
        fn from_shaped(shaped: Shaped) -> Option<Self> {
            match shaped {
                Shaped::Records(records) => Some(records),
                _ => None,
            }
        }
    }

    impl Source for StackCipherText {
        fn into_stored(self) -> Stored {
            Stored::Tree(self)
        }
    }

    impl Source for EncryptedRecord {
        fn into_stored(self) -> Stored {
            Stored::Record(self)
        }
    }

    impl Source for Vec<EncryptedRecord> {
        fn into_stored(self) -> Stored {
            Stored::Records(self)
        }
    }
}

/// `error`, as a refusal of the row `at` of a batch.
pub(super) fn in_row(error: Error, at: usize) -> Error {
    match error {
        Error::Record {
            field,
            row: None,
            reason,
            found,
            output,
        } => Error::Record {
            field,
            row: Some(at),
            reason,
            found,
            output,
        },
        Error::Source {
            field,
            row: None,
            reason,
            found,
        } => Error::Source {
            field,
            row: Some(at),
            reason,
            found,
        },
        other => other,
    }
}

#[cfg(test)]
mod tests;
