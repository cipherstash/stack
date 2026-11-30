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
