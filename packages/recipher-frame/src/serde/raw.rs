//! One frame node, written and read as it is.
//!
//! serde has no data model for some frame nodes: a date, a timestamp, a
//! decimal, a UUID, or a passthrough. To keep such a node as frame bytes,
//! put `#[serde(with = "recipher_frame::serde::raw")]` on a field whose
//! type is [`Buffer`]. Or call [`serialize`] and [`deserialize`] from a
//! `with` module of your own. The node crosses as its bytes,
//! and serde never reads inside it.
//!
//! - Writing, the bytes must be exactly one well-formed frame node. The
//!   node's own depth counts towards the frame's depth limit
//!   ([`MAX_DEPTH`](vitaminc_aead::frame::MAX_DEPTH)), from where it is
//!   written.
//! - Reading takes the next node of the frame, whatever it is, as its bytes.
//!   The frame was checked when it was parsed, so the node is well formed.
//! - Only this crate's transport format writes or reads a raw node. Another
//!   serde format, and the storage profile, refuse it, so a raw node never
//!   becomes some other value by mistake.
//! - An error never repeats the node's bytes.
//!
//! ```
//! use serde::{Deserialize, Serialize};
//! use vitaminc_protected::{Buffer, Controlled};
//!
//! #[derive(Serialize, Deserialize)]
//! struct Row {
//!     name: String,
//!     #[serde(with = "recipher_frame::serde::raw")]
//!     value: Buffer,
//! }
//!
//! // A date, which serde has no model for, as a frame node.
//! let date = recipher_frame::to_frame(vitaminc_aead::plaintext::Raw(
//!     Some(vitaminc_aead::plaintext::Logical::Date),
//!     vitaminc_aead::plaintext::Physical::Int(vitaminc_aead::plaintext::Int::I32(19_000)),
//! ))?;
//! let row = Row { name: "dob".into(), value: date };
//! let bytes = recipher_frame::serde::to_vec(&row)?;
//! let back: Row = recipher_frame::serde::from_slice(bytes.risky_ref())?;
//! assert_eq!(back.value.risky_ref(), row.value.risky_ref());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::cell::Cell;
use std::fmt;

use ::serde::de::{self, Deserializer, Visitor};
use ::serde::ser::{self, Serialize, Serializer};
use vitaminc_aead::Frame;
use vitaminc_protected::{Buffer, Controlled};

/// The name a raw node is written and read under. Only this crate's
/// reader and writer know it.
pub(crate) const TOKEN: &str = "$recipher_frame::serde::raw";

thread_local! {
    /// Set while this crate's writer takes a raw node's bytes, or its reader
    /// hands them over. A raw node refuses to be written or read when it is
    /// not set, so another serde format never sees one as plain bytes.
    static HANDING_OVER: Cell<bool> = const { Cell::new(false) };
}

/// Run `f` while a raw node is being handed over.
pub(crate) fn handing_over<T>(f: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            HANDING_OVER.with(|flag| flag.set(self.0));
        }
    }
    let _reset = Reset(HANDING_OVER.with(|flag| flag.replace(true)));
    f()
}

fn is_handing_over() -> bool {
    HANDING_OVER.with(Cell::get)
}

/// The message of a raw node that another format was asked to write or
/// read.
const ONLY_HERE: &str = "a raw frame node is written and read only by recipher_frame::serde";

/// Write `node`, the bytes of one frame node, as it is.
///
/// # Errors
///
/// Through `serializer`'s error, in these cases:
///
/// - The bytes are not exactly one well-formed node.
/// - The node would nest deeper than a frame allows where it is written.
/// - The serializer is the storage profile's, or another format's.
pub fn serialize<S: Serializer>(node: &Buffer, serializer: S) -> Result<S::Ok, S::Error> {
    serialize_bytes(node.risky_ref(), serializer)
}

/// [`serialize`] for a node held in a slice.
///
/// # Errors
///
/// As [`serialize`].
pub fn serialize_bytes<S: Serializer>(node: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_newtype_struct(TOKEN, &Node(node))
}

/// Read the next node as it is, into a [`Buffer`] that is wiped when it is
/// dropped.
///
/// # Errors
///
/// Through `deserializer`'s error: the deserializer is the storage
/// profile's, or another format's.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Buffer, D::Error> {
    deserializer.deserialize_newtype_struct(TOKEN, NodeVisitor)
}

/// A raw node's bytes. Only this crate's writer takes them.
struct Node<'a>(&'a [u8]);

impl Serialize for Node<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !is_handing_over() {
            return Err(<S::Error as ser::Error>::custom(ONLY_HERE));
        }
        serializer.serialize_bytes(self.0)
    }
}

/// Takes a raw node's bytes from this crate's reader.
struct NodeVisitor;

impl<'de> Visitor<'de> for NodeVisitor {
    type Value = Buffer;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a frame node")
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Buffer, E> {
        if !is_handing_over() {
            return Err(E::custom(ONLY_HERE));
        }
        // The reader hands over a node of a frame it has parsed, so this
        // holds; it is checked again so the value is one node whatever
        // handed it over.
        Frame::parse(bytes).map_err(|_| E::custom("not one frame node"))?;
        let mut node = Buffer::with_capacity(bytes.len());
        node.extend_from_slice(bytes);
        Ok(node)
    }
}

#[cfg(test)]
mod tests;
