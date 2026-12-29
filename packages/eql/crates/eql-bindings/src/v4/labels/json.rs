//! The JSON of the value of a label: [`JsonWriter`] writes it, and
//! [`JsonReader`] reads it back.
//!
//! Each value is plain JSON, as `serde_json` writes it, with two rules:
//!
//! - Bytes are text: the bytes in standard base64, the alphabet that `c`
//!   uses. The text has the `=` padding that base64 needs to make its
//!   length a multiple of 4. So the bytes `[1, 2]` are `"AQI="`. The
//!   bytes `[1, 2, 255]` are `"AQL/"`, with no `=`.
//! - An integer of 128 bits is text: its decimal digits. `serde_json` does
//!   not read a number above `u64::MAX` back as an integer.
//!
//! The rules apply at every depth: each value in a list, each key and
//! value in an object, and the value of an enum variant.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::de::value::{BorrowedStrDeserializer, MapDeserializer, SeqDeserializer};
use serde::de::{
    DeserializeSeed, EnumAccess, Error as DeError, Expected, IntoDeserializer, Unexpected,
    VariantAccess, Visitor,
};
use serde::ser::{
    Error as SerError, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
    SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
};
use serde::{Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use std::str::FromStr;

/// The serializer of the value of a label: it returns the JSON of the
/// value.
///
/// The tenant 42 is the JSON number `42`. A `u128` of 42 is the text
/// `"42"`. The bytes `[1, 2, 255]` are the text `"AQL/"`.
/// [`Labels::with_label`](super::Labels::with_label) writes each label
/// with it.
///
/// The writer refuses a value with no JSON:
///
/// - an empty value, such as a `None` or `()`;
/// - a number that is not finite;
/// - a map with a key that is not text.
///
/// No kind of label has such a value.
///
/// The serializer of `serde_json` for a `Value` writes JSON that is not the
/// stored form, in three ways:
///
/// - Bytes are an array of numbers. The stored form is text in base64.
/// - An integer of 128 bits is a number when it fits in 64 bits.
///   `serde_json` refuses a larger one. The stored form is text of the
///   decimal digits of each integer of 128 bits.
/// - A `None` and a `()` are `null`. A label is never `null`, so the
///   writer refuses them.
pub(super) struct JsonWriter;

/// The refusal of an empty value. A stored `null` is not a label.
const EMPTY: &str = "a label has no JSON for an empty value";

impl Serializer for JsonWriter {
    type Ok = Value;
    type Error = serde_json::Error;
    type SerializeSeq = Elements;
    type SerializeTuple = Elements;
    type SerializeTupleStruct = Elements;
    type SerializeTupleVariant = Elements;
    type SerializeMap = Entries;
    type SerializeStruct = Entries;
    type SerializeStructVariant = Entries;

    /// The writer is not human readable. So a value whose form depends on
    /// the format writes its bytes as bytes, and each integer at its width.
    /// The writer has JSON for each of them.
    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_bool(self, value: bool) -> Result<Value, Self::Error> {
        Ok(Value::Bool(value))
    }

    fn serialize_i8(self, value: i8) -> Result<Value, Self::Error> {
        Ok(Value::from(value))
    }

    fn serialize_i16(self, value: i16) -> Result<Value, Self::Error> {
        Ok(Value::from(value))
    }

    fn serialize_i32(self, value: i32) -> Result<Value, Self::Error> {
        Ok(Value::from(value))
    }

    fn serialize_i64(self, value: i64) -> Result<Value, Self::Error> {
        Ok(Value::from(value))
    }

    fn serialize_i128(self, value: i128) -> Result<Value, Self::Error> {
        Ok(Value::String(value.to_string()))
    }

    fn serialize_u8(self, value: u8) -> Result<Value, Self::Error> {
        Ok(Value::from(value))
    }

    fn serialize_u16(self, value: u16) -> Result<Value, Self::Error> {
        Ok(Value::from(value))
    }

    fn serialize_u32(self, value: u32) -> Result<Value, Self::Error> {
        Ok(Value::from(value))
    }

    fn serialize_u64(self, value: u64) -> Result<Value, Self::Error> {
        Ok(Value::from(value))
    }

    fn serialize_u128(self, value: u128) -> Result<Value, Self::Error> {
        Ok(Value::String(value.to_string()))
    }

    fn serialize_f32(self, value: f32) -> Result<Value, Self::Error> {
        self.serialize_f64(f64::from(value))
    }

    fn serialize_f64(self, value: f64) -> Result<Value, Self::Error> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| {
                JsonWriter::refusal("a label has no JSON for a number that is not finite")
            })
    }

    fn serialize_char(self, value: char) -> Result<Value, Self::Error> {
        Ok(Value::String(value.to_string()))
    }

    fn serialize_str(self, value: &str) -> Result<Value, Self::Error> {
        Ok(Value::String(value.to_owned()))
    }

    fn serialize_bytes(self, value: &[u8]) -> Result<Value, Self::Error> {
        Ok(Value::String(STANDARD.encode(value)))
    }

    fn serialize_none(self) -> Result<Value, Self::Error> {
        Err(JsonWriter::refusal(EMPTY))
    }

    fn serialize_some<VALUE: Serialize + ?Sized>(
        self,
        value: &VALUE,
    ) -> Result<Value, Self::Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Value, Self::Error> {
        Err(JsonWriter::refusal(EMPTY))
    }

    fn serialize_unit_struct(self, _: &'static str) -> Result<Value, Self::Error> {
        Err(JsonWriter::refusal(EMPTY))
    }

    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<Value, Self::Error> {
        Ok(Value::String(variant.to_owned()))
    }

    fn serialize_newtype_struct<VALUE: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &VALUE,
    ) -> Result<Value, Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<VALUE: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        value: &VALUE,
    ) -> Result<Value, Self::Error> {
        Ok(Self::in_variant(Some(variant), value.serialize(self)?))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Elements, Self::Error> {
        Ok(Elements::new(None, len.unwrap_or(0)))
    }

    fn serialize_tuple(self, len: usize) -> Result<Elements, Self::Error> {
        Ok(Elements::new(None, len))
    }

    fn serialize_tuple_struct(self, _: &'static str, len: usize) -> Result<Elements, Self::Error> {
        Ok(Elements::new(None, len))
    }

    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Elements, Self::Error> {
        Ok(Elements::new(Some(variant), len))
    }

    fn serialize_map(self, _: Option<usize>) -> Result<Entries, Self::Error> {
        Ok(Entries::new(None))
    }

    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Entries, Self::Error> {
        Ok(Entries::new(None))
    }

    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Entries, Self::Error> {
        Ok(Entries::new(Some(variant)))
    }
}

impl JsonWriter {
    /// The refusal of a value with no JSON. `message` says why.
    fn refusal(message: &'static str) -> serde_json::Error {
        <serde_json::Error as SerError>::custom(message)
    }

    /// `value`, or an object with the one key `variant` and the value
    /// `value`, as `serde_json` writes a variant of an enum.
    fn in_variant(variant: Option<&'static str>, value: Value) -> Value {
        match variant {
            Some(variant) => Value::Object(Map::from_iter([(variant.to_owned(), value)])),
            None => value,
        }
    }
}

/// The values of a list that [`JsonWriter`] writes: a JSON array.
pub(super) struct Elements {
    /// The variant of an enum that the list is in, if any.
    variant: Option<&'static str>,
    /// The JSON of each value so far.
    values: Vec<Value>,
}

impl Elements {
    /// No values yet, with room for `len`.
    fn new(variant: Option<&'static str>, len: usize) -> Self {
        Self {
            variant,
            values: Vec::with_capacity(len),
        }
    }

    /// These values, with the JSON of `value` last.
    fn push<VALUE: Serialize + ?Sized>(&mut self, value: &VALUE) -> Result<(), serde_json::Error> {
        self.values.push(value.serialize(JsonWriter)?);
        Ok(())
    }

    /// The JSON array of the values.
    fn into_json(self) -> Value {
        JsonWriter::in_variant(self.variant, Value::Array(self.values))
    }
}

impl SerializeSeq for Elements {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_element<VALUE: Serialize + ?Sized>(
        &mut self,
        value: &VALUE,
    ) -> Result<(), Self::Error> {
        self.push(value)
    }

    fn end(self) -> Result<Value, Self::Error> {
        Ok(self.into_json())
    }
}

impl SerializeTuple for Elements {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_element<VALUE: Serialize + ?Sized>(
        &mut self,
        value: &VALUE,
    ) -> Result<(), Self::Error> {
        self.push(value)
    }

    fn end(self) -> Result<Value, Self::Error> {
        Ok(self.into_json())
    }
}

impl SerializeTupleStruct for Elements {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<VALUE: Serialize + ?Sized>(
        &mut self,
        value: &VALUE,
    ) -> Result<(), Self::Error> {
        self.push(value)
    }

    fn end(self) -> Result<Value, Self::Error> {
        Ok(self.into_json())
    }
}

impl SerializeTupleVariant for Elements {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<VALUE: Serialize + ?Sized>(
        &mut self,
        value: &VALUE,
    ) -> Result<(), Self::Error> {
        self.push(value)
    }

    fn end(self) -> Result<Value, Self::Error> {
        Ok(self.into_json())
    }
}

/// The entries of a map that [`JsonWriter`] writes: a JSON object.
pub(super) struct Entries {
    /// The variant of an enum that the map is in, if any.
    variant: Option<&'static str>,
    /// The JSON of each entry so far.
    entries: Map<String, Value>,
    /// The key of the entry whose value is next.
    key: Option<String>,
}

impl Entries {
    /// No entries yet.
    fn new(variant: Option<&'static str>) -> Self {
        Self {
            variant,
            entries: Map::new(),
            key: None,
        }
    }

    /// These entries, with the JSON of `value` under `key`.
    fn insert<VALUE: Serialize + ?Sized>(
        &mut self,
        key: String,
        value: &VALUE,
    ) -> Result<(), serde_json::Error> {
        self.entries.insert(key, value.serialize(JsonWriter)?);
        Ok(())
    }

    /// The JSON object of the entries.
    fn into_json(self) -> Value {
        JsonWriter::in_variant(self.variant, Value::Object(self.entries))
    }
}

impl SerializeMap for Entries {
    type Ok = Value;
    type Error = serde_json::Error;

    /// The key must be text.
    fn serialize_key<KEY: Serialize + ?Sized>(&mut self, key: &KEY) -> Result<(), Self::Error> {
        match key.serialize(JsonWriter)? {
            Value::String(key) => {
                self.key = Some(key);
                Ok(())
            }
            _ => Err(JsonWriter::refusal(
                "a label has no JSON for a map with a key that is not text",
            )),
        }
    }

    fn serialize_value<VALUE: Serialize + ?Sized>(
        &mut self,
        value: &VALUE,
    ) -> Result<(), Self::Error> {
        let key = self
            .key
            .take()
            .ok_or_else(|| JsonWriter::refusal("a value of a map came before its key"))?;
        self.insert(key, value)
    }

    fn end(self) -> Result<Value, Self::Error> {
        Ok(self.into_json())
    }
}

impl SerializeStruct for Entries {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<VALUE: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &VALUE,
    ) -> Result<(), Self::Error> {
        self.insert(key.to_owned(), value)
    }

    fn end(self) -> Result<Value, Self::Error> {
        Ok(self.into_json())
    }
}

impl SerializeStructVariant for Entries {
    type Ok = Value;
    type Error = serde_json::Error;

    fn serialize_field<VALUE: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &VALUE,
    ) -> Result<(), Self::Error> {
        self.insert(key.to_owned(), value)
    }

    fn end(self) -> Result<Value, Self::Error> {
        Ok(self.into_json())
    }
}

/// The deserializer of the JSON of the value of a label: the way back of
/// [`JsonWriter`].
///
/// The type of the label asks for the value that it reads, and the reader
/// gives the JSON as that value:
///
/// - An integer of up to 64 bits is read from a JSON number in its range.
///   So a `u32` and a `u64` of 42 are read from the same `42`.
/// - An integer of 128 bits is read only from text of its decimal digits.
/// - Bytes are read only from text in base64.
/// - A unit variant of an enum is read only from text of its name. A
///   variant with a value is read only from an object with one key: the
///   name of the variant.
/// - Any other value is read as `serde_json` reads it.
///
/// The rules apply at every depth: each value in a list, each key and
/// value in an object, and the value of a variant.
///
/// A stored value reads back only in the form that [`JsonWriter`] writes.
/// So `"042"`, `"+42"`, and `"-0"` are refused for an integer of 128 bits.
/// Base64 that lacks the `=` padding it needs is refused for bytes, such as
/// `"AQI"` for `"AQI="`. The text `"AQL/"` needs no padding, and reads
/// back as `[1, 2, 255]`. Base64 with bits set after the last byte is
/// refused too.
///
/// The deserializer of `serde_json` for a `Value` does not read the stored
/// form, in three ways:
///
/// - A type that reads bytes gets text as the bytes of the text, with no
///   base64 decoding. An array of numbers is read as bytes too. The reader
///   refuses that array.
/// - An integer of 128 bits is read only from a JSON number of up to 64
///   bits. Text of its digits is refused.
/// - A unit variant is read from an object with one key and a `null`
///   value, such as `{"Unit":null}`. The reader refuses that object.
///
/// [`Labels::label`](super::Labels::label) reads each label with it. The
/// errors are the errors of `serde_json`.
#[derive(Clone, Copy)]
pub(super) struct JsonReader<'de>(pub(super) &'de Value);

impl<'de> JsonReader<'de> {
    /// The refusal of JSON that is not the form of the type that `visitor`
    /// reads. `what` says what the JSON is, with no value.
    fn refusal(what: &'static str, visitor: &dyn Expected) -> serde_json::Error {
        <serde_json::Error as DeError>::invalid_type(Unexpected::Other(what), visitor)
    }

    /// The reader of the text of the JSON, or the refusal of the visitor
    /// of another type.
    fn text<VISITOR: Visitor<'de>>(
        self,
        visitor: &VISITOR,
    ) -> Result<TextReader<'de>, serde_json::Error> {
        match self.0 {
            Value::String(text) => Ok(TextReader(text)),
            _ => Err(Self::refusal("JSON that is not text", visitor)),
        }
    }
}

impl<'de> Deserializer<'de> for JsonReader<'de> {
    type Error = serde_json::Error;

    /// A list gives each of its values to a reader of their own. An object
    /// gives each key to a [`TextReader`], and each value to a reader of
    /// its own. So the rules apply inside them too.
    fn deserialize_any<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        match self.0 {
            Value::Array(values) => {
                SeqDeserializer::new(values.iter().map(JsonReader)).deserialize_any(visitor)
            }
            Value::Object(entries) => MapDeserializer::new(
                entries
                    .iter()
                    .map(|(key, value)| (TextReader(key), JsonReader(value))),
            )
            .deserialize_any(visitor),
            scalar => scalar.deserialize_any(visitor),
        }
    }

    /// Text of the decimal digits of the integer.
    fn deserialize_i128<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        self.text(&visitor)?.deserialize_i128(visitor)
    }

    /// Text of the decimal digits of the integer.
    fn deserialize_u128<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        self.text(&visitor)?.deserialize_u128(visitor)
    }

    /// Text in base64.
    fn deserialize_bytes<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        self.text(&visitor)?.deserialize_byte_buf(visitor)
    }

    /// Text in base64.
    fn deserialize_byte_buf<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        self.text(&visitor)?.deserialize_byte_buf(visitor)
    }

    fn deserialize_option<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        match self.0 {
            Value::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_newtype_struct<VISITOR: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    /// A unit variant from text of its name. A variant with a value from
    /// an object with one key, the name of the variant. A reader of its
    /// own reads the value under the key.
    ///
    /// An object with no key, or with two keys or more, is refused.
    fn deserialize_enum<VISITOR: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        match self.0 {
            Value::String(variant) => TextReader(variant).deserialize_enum(name, variants, visitor),
            Value::Object(entries) => {
                let mut entries = entries.iter();
                match (entries.next(), entries.next()) {
                    (Some((variant, value)), None) => visitor.visit_enum(VariantReader {
                        name: TextReader(variant),
                        value: JsonReader(value),
                    }),
                    _ => Err(Self::refusal(
                        "an object that does not have one key",
                        &visitor,
                    )),
                }
            }
            _ => Err(Self::refusal(
                "JSON that is not text or an object",
                &visitor,
            )),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string unit
        unit_struct seq tuple tuple_struct map struct identifier ignored_any
    }
}

impl<'de> IntoDeserializer<'de, serde_json::Error> for JsonReader<'de> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

/// The value of a variant of an enum: the value under the one key of its
/// object. [`JsonReader`] reads it by the rules of each value.
impl<'de> VariantAccess<'de> for JsonReader<'de> {
    type Error = serde_json::Error;

    /// [`JsonWriter`] writes a unit variant as text of its name, with no
    /// object. So an object is refused for a unit variant.
    fn unit_variant(self) -> Result<(), Self::Error> {
        Err(Self::refusal(
            "an object",
            &"a unit variant as text of its name",
        ))
    }

    fn newtype_variant_seed<SEED: DeserializeSeed<'de>>(
        self,
        seed: SEED,
    ) -> Result<SEED::Value, Self::Error> {
        seed.deserialize(self)
    }

    fn tuple_variant<VISITOR: Visitor<'de>>(
        self,
        len: usize,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        self.deserialize_tuple(len, visitor)
    }

    fn struct_variant<VISITOR: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        self.deserialize_struct("", fields, visitor)
    }
}

/// A variant of an enum with a value, as an object of one key: the name
/// of the variant, and its value.
struct VariantReader<'de> {
    /// The key: the name of the variant.
    name: TextReader<'de>,
    /// The value under the key.
    value: JsonReader<'de>,
}

impl<'de> EnumAccess<'de> for VariantReader<'de> {
    type Error = serde_json::Error;
    type Variant = JsonReader<'de>;

    fn variant_seed<SEED: DeserializeSeed<'de>>(
        self,
        seed: SEED,
    ) -> Result<(SEED::Value, JsonReader<'de>), Self::Error> {
        Ok((seed.deserialize(self.name)?, self.value))
    }
}

/// The deserializer of text in the JSON of a label: a text value, or a key
/// of an object. [`JsonReader`] reads each text with it.
///
/// - An integer of 128 bits is read only from its decimal digits.
/// - Bytes are read only from base64.
/// - A unit variant of an enum is read from its name.
/// - Any other value is read from the text as it is, such as a `String` or
///   a `char`.
///
/// [`JsonWriter`] writes the key of a map in the same form as a value of
/// text. So a key of 128 bits is its digits, and a key of bytes is base64.
#[derive(Clone, Copy)]
struct TextReader<'de>(&'de str);

impl<'de> TextReader<'de> {
    /// The integer of the text. The text must be the digits that
    /// [`JsonWriter`] writes for the integer, with nothing more. So
    /// `"042"`, `"+42"`, `" 42"`, and `"-0"` are refused as `what`.
    fn integer<INTEGER: FromStr + ToString, VISITOR: Visitor<'de>>(
        self,
        visitor: &VISITOR,
        what: &'static str,
    ) -> Result<INTEGER, serde_json::Error> {
        self.0
            .parse::<INTEGER>()
            .ok()
            .filter(|integer| integer.to_string() == self.0)
            .ok_or_else(|| JsonReader::refusal(what, visitor))
    }
}

impl<'de> Deserializer<'de> for TextReader<'de> {
    type Error = serde_json::Error;

    fn deserialize_any<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        visitor.visit_borrowed_str(self.0)
    }

    /// The decimal digits of the integer.
    fn deserialize_i128<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        let integer = self.integer(&visitor, "text that is not the digits of an i128")?;
        visitor.visit_i128(integer)
    }

    /// The decimal digits of the integer.
    fn deserialize_u128<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        let integer = self.integer(&visitor, "text that is not the digits of a u128")?;
        visitor.visit_u128(integer)
    }

    /// Base64.
    fn deserialize_bytes<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        self.deserialize_byte_buf(visitor)
    }

    /// Standard base64, with the `=` padding it needs. `STANDARD` refuses
    /// text that lacks that padding, such as `"AQI"` for `"AQI="`.
    /// `STANDARD` refuses text with bits set after the last byte too. So only the text
    /// that [`JsonWriter`] writes for the bytes reads back.
    fn deserialize_byte_buf<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        let bytes = STANDARD
            .decode(self.0)
            .map_err(|_| JsonReader::refusal("text that is not base64", &visitor))?;
        visitor.visit_byte_buf(bytes)
    }

    fn deserialize_option<VISITOR: Visitor<'de>>(
        self,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<VISITOR: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    /// A unit variant from its name. A variant with a value is refused.
    fn deserialize_enum<VISITOR: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, Self::Error> {
        visitor.visit_enum(BorrowedStrDeserializer::new(self.0))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string unit
        unit_struct seq tuple tuple_struct map struct identifier ignored_any
    }
}

impl<'de> IntoDeserializer<'de, serde_json::Error> for TextReader<'de> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}
