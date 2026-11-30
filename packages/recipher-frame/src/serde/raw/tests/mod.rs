use quickcheck_macros::quickcheck;
use serde::{Deserialize, Serialize};
use vitaminc_aead::frame::{ARRAY, MAX_DEPTH, OBJECT, PASSTHROUGH};
use vitaminc_aead::plaintext::{Int, Logical, Physical, Raw};
use vitaminc_aead::to_frame;
use vitaminc_protected::{Buffer, Controlled};

use crate::serde::{from_slice, to_vec};

/// A row whose `value` is a raw node.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    name: String,
    #[serde(with = "crate::serde::raw")]
    value: Buffer,
}

fn buffer(bytes: &[u8]) -> Buffer {
    let mut out = Buffer::new();
    out.extend_from_slice(bytes);
    out
}

fn row(value: &[u8]) -> Row {
    Row {
        name: "n".to_owned(),
        value: buffer(value),
    }
}

/// A frame of `depth` nested arrays around a null: `depth` levels below
/// its root.
fn nested(depth: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..depth {
        out.extend([ARRAY, 1, 0, 0, 0]);
    }
    out.extend(to_frame(None::<u32>).expect("a null").risky_ref());
    out
}

/// Frames of nodes that serde has no model for, and of nodes that it has.
fn nodes() -> Vec<Vec<u8>> {
    let frame = |value: Buffer| value.risky_ref().to_vec();
    let date = Raw(Some(Logical::Date), Physical::Int(Int::I32(19_000)));
    let mut passthrough = vec![PASSTHROUGH];
    passthrough.extend(frame(to_frame("clear").expect("text")));
    vec![
        frame(to_frame(date).expect("a date")),
        passthrough,
        frame(to_frame(None::<u32>).expect("a null")),
        frame(to_frame(vec![1u32, 2]).expect("an array")),
        frame(to_frame(std::collections::BTreeMap::from([("k", "v")])).expect("an object")),
        nested(MAX_DEPTH - 1),
    ]
}

#[test]
fn a_node_is_written_as_it_is_and_read_back_as_it_is() {
    for node in nodes() {
        let written = to_vec(&row(&node)).expect("written");
        let mut expected = vec![OBJECT, 2, 0, 0, 0];
        expected.extend(to_vec_fields(&node));
        assert_eq!(written.risky_ref().as_slice(), expected.as_slice());
        let back: Row = from_slice(written.risky_ref()).expect("read");
        assert_eq!(back.value.risky_ref().as_slice(), node.as_slice());
        assert_eq!(back.name, "n");
    }
}

/// The two entries of a [`Row`], as the writer lays them out.
fn to_vec_fields(node: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(4u32.to_le_bytes());
    out.extend(b"name");
    out.extend(to_frame("n").expect("text").risky_ref());
    out.extend(5u32.to_le_bytes());
    out.extend(b"value");
    out.extend(node);
    out
}

#[test]
fn bytes_that_are_not_one_node_are_refused_without_repeating_them() {
    let text = to_frame("forged-secret")
        .expect("text")
        .risky_ref()
        .to_vec();
    let mut two = text.clone();
    two.extend(&text);
    let truncated = &text[..text.len() - 1];
    for bad in [&[][..], truncated, &two, &[0xEE][..]] {
        let error = to_vec(&row(bad)).expect_err("refused");
        let message = error.to_string();
        assert!(message.contains("raw frame node"), "{message}");
        assert!(!message.contains("forged"), "{message}");
        assert_eq!(error.field(), Some("value"));
    }
}

/// A raw node at depth 1 may be at most `MAX_DEPTH - 1` levels deep.
#[test]
fn the_depth_limit_counts_the_node_where_it_is_written() {
    assert!(to_vec(&row(&nested(MAX_DEPTH - 1))).is_ok());
    assert!(to_vec(&row(&nested(MAX_DEPTH))).is_err());
}

#[test]
fn the_storage_profile_refuses_a_raw_node() {
    let node = to_frame(1u32).expect("a number");
    assert!(crate::storage::to_vec(&row(node.risky_ref())).is_err());

    let written = to_vec(&row(node.risky_ref())).expect("written");
    let mut blob = crate::storage::HEADER.to_vec();
    blob.extend(written.risky_ref());
    assert!(crate::storage::from_slice::<Row>(&blob).is_err());
}

#[test]
fn another_format_refuses_a_raw_node() {
    let node = to_frame(1u32).expect("a number");
    let error = serde_json::to_string(&row(node.risky_ref())).expect_err("refused");
    assert!(error.to_string().contains("raw frame node"), "{error}");
    assert!(serde_json::from_str::<Row>(r#"{"name":"n","value":[1]}"#).is_err());
    assert!(serde_json::from_str::<Row>(r#"{"name":"n","value":"AQ=="}"#).is_err());
}

#[quickcheck]
fn any_bytes_are_written_as_one_node_or_refused(bytes: Vec<u8>) -> bool {
    match to_vec(&row(&bytes)) {
        Ok(written) => {
            let back: Row = from_slice(written.risky_ref()).expect("what was written reads");
            back.value.risky_ref().as_slice() == bytes.as_slice()
        }
        Err(_) => vitaminc_aead::Frame::parse(&bytes).is_err(),
    }
}

#[quickcheck]
fn any_frame_reads_as_a_row_or_is_refused(bytes: Vec<u8>) -> bool {
    let _ = from_slice::<Row>(&bytes);
    true
}

/// A value that serde writes through one of its own calls, never as bytes.
#[derive(Clone, Copy, Debug)]
enum NotBytes {
    Bool,
    I8,
    I16,
    I32,
    I64,
    U8,
    U16,
    U32,
    U64,
    F32,
    F64,
    Char,
    Str,
    None,
    Some,
    Unit,
    UnitStruct,
    UnitVariant,
    NewtypeStruct,
    NewtypeVariant,
    Seq,
    Map,
}

impl NotBytes {
    const ALL: [NotBytes; 22] = [
        NotBytes::Bool,
        NotBytes::I8,
        NotBytes::I16,
        NotBytes::I32,
        NotBytes::I64,
        NotBytes::U8,
        NotBytes::U16,
        NotBytes::U32,
        NotBytes::U64,
        NotBytes::F32,
        NotBytes::F64,
        NotBytes::Char,
        NotBytes::Str,
        NotBytes::None,
        NotBytes::Some,
        NotBytes::Unit,
        NotBytes::UnitStruct,
        NotBytes::UnitVariant,
        NotBytes::NewtypeStruct,
        NotBytes::NewtypeVariant,
        NotBytes::Seq,
        NotBytes::Map,
    ];
}

impl Serialize for NotBytes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            NotBytes::Bool => s.serialize_bool(true),
            NotBytes::I8 => s.serialize_i8(1),
            NotBytes::I16 => s.serialize_i16(1),
            NotBytes::I32 => s.serialize_i32(1),
            NotBytes::I64 => s.serialize_i64(1),
            NotBytes::U8 => s.serialize_u8(1),
            NotBytes::U16 => s.serialize_u16(1),
            NotBytes::U32 => s.serialize_u32(1),
            NotBytes::U64 => s.serialize_u64(1),
            NotBytes::F32 => s.serialize_f32(1.0),
            NotBytes::F64 => s.serialize_f64(1.0),
            NotBytes::Char => s.serialize_char('x'),
            NotBytes::Str => s.serialize_str("x"),
            NotBytes::None => s.serialize_none(),
            NotBytes::Some => s.serialize_some(&1u8),
            NotBytes::Unit => s.serialize_unit(),
            NotBytes::UnitStruct => s.serialize_unit_struct("U"),
            NotBytes::UnitVariant => s.serialize_unit_variant("E", 0, "V"),
            NotBytes::NewtypeStruct => s.serialize_newtype_struct("N", &1u8),
            NotBytes::NewtypeVariant => s.serialize_newtype_variant("E", 0, "V", &1u8),
            NotBytes::Seq => s.serialize_seq(Some(0))?.end(),
            NotBytes::Map => s.serialize_map(Some(0))?.end(),
        }
    }
}

/// Writes `NotBytes` where a raw node's bytes go.
struct RawOf(NotBytes);

impl Serialize for RawOf {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct(crate::serde::raw::TOKEN, &self.0)
    }
}

#[test]
fn a_raw_node_takes_bytes_and_nothing_else() {
    for value in NotBytes::ALL {
        let error = to_vec(&RawOf(value)).expect_err("refused");
        let message = error.to_string();
        assert!(
            message.contains("holds its bytes and nothing else"),
            "{value:?}: {message}"
        );
    }
}

#[test]
fn another_format_still_refuses_a_raw_node_after_one_is_written() {
    let node = to_frame(1u32).expect("a number");
    to_vec(&row(node.risky_ref())).expect("written");
    let error = serde_json::to_string(&row(node.risky_ref())).expect_err("refused");
    assert!(error.to_string().contains("raw frame node"), "{error}");
}

#[test]
fn another_format_says_it_expected_a_frame_node() {
    let Err(error) = serde_json::from_str::<Row>(r#"{"name":"n","value":[1]}"#) else {
        panic!("a raw node read from JSON");
    };
    assert!(error.to_string().contains("a frame node"), "{error}");
}
