//! Transport-only binary encoding for ciphertext trees crossing an FFI
//! boundary (e.g. the Go/WASI binding's wasm linear-memory copy). The
//! value side of the transport is the frame ([`Frame`],
//! [`FrameWriter`](recipher_aead::FrameWriter)),
//! which lives in `recipher-aead` next to the leaf codec it shares.
//!
//! This is a **transport encoding, not a storage format**: it exists so a
//! host language and a guest can hand each other a tree in one linear-memory
//! copy. This encoding has no stability guarantee. For versioned value blobs,
//! use the storage profile (`storage`, enabled by the `serde` feature).
//! The sealed leaf payload (`[tag] ++ payload`, see
//! [`tags`](recipher_aead::tags)) is also a stable format; it lives inside
//! the AEAD envelope and is separate from this codec.
//!
//! A ciphertext node is one byte of kind, then its payload: a sealed leaf
//! as `u32` length and bytes, a container as `u32` count and children, a
//! map entry as `u32` key length, key bytes and child, a passthrough as
//! `u32` length and the frame of its subtree, a term as `u32` length and
//! bytes, and a label as `u32` length and the frame of its value. The
//! length before a frame lets a reader skip the node without reading the
//! frame. The kinds use `0x01`–`0x09`;
//! `0x02` was the retired `CT_NONE` absence marker. It is never written and
//! is rejected when read; `None` is encoded as a null leaf.
//!
//! The codec reads and writes a term node wherever the tree has one. Where
//! a term may be is a rule of the tree, not of this encoding:
//! [`walk`](recipher_aead::walk()) takes a term only as an entry of a map.
//! The same holds for a label node.
//!
//! All lengths and counts are `u32` little-endian. Map keys are UTF-8.
//!
//! Both directions are attacker-reachable input, and both enforce the same
//! rules: the encoder refuses what the decoder would refuse (a tree deeper
//! than [`MAX_DEPTH`], a duplicate map key, a passthrough payload that is
//! not exactly one frame node, a length that does not fit a `u32`, the
//! retired marker), so anything it writes
//! decodes, and it writes nothing for a refused tree.
//!
//! A leaf is any type with [`EncodeLeaf`]: a byte string, or a type that
//! writes its own fields. So a tree of sealed values is written with no
//! second tree of byte strings. [`encoded_ciphertext_len`] gives the length
//! the encoder writes, so a caller can reserve exactly that much first.
//!
//! On the way back, [`decode_ciphertext_with`] reads each leaf with a
//! function the caller gives. Its error, [`DecodeError`], keeps a malformed
//! tree apart from a leaf that function refused.
//!
//! [`write_nodes`] and [`TransportNode`] write and read the same bytes one
//! node at a time, with no [`CipherText`] tree.

use std::collections::HashSet;

use recipher_aead::{CipherText, Frame, Node, PassthroughFrame, Term};
use vitaminc_protected::OpaqueDebug;

mod nodes;

pub use nodes::{write_nodes, MapWriter, NodeWriter, SequenceWriter, TransportNode, WrittenNode};

// The framing tags and the depth bound live with the frame in
// `recipher_aead::frame`, so this codec and the frame cannot drift apart.
pub use recipher_aead::frame::{ARRAY, MAX_DEPTH, OBJECT, PASSTHROUGH};

/// A single sealed leaf.
pub const CT_SINGLE: u8 = 0x01;
/// A sequence of child nodes.
pub const CT_SEQ: u8 = 0x03;
/// A map of key → child node.
pub const CT_MAP: u8 = 0x04;
/// A passthrough node: the length and frame of an unencrypted subtree.
pub const CT_PASSTHROUGH: u8 = 0x05;
/// An authenticated empty-sequence marker.
pub const CT_EMPTY_SEQ: u8 = 0x06;
/// An authenticated empty-map marker.
pub const CT_EMPTY_MAP: u8 = 0x07;
/// A search term: its length and its bytes.
pub const CT_TERM: u8 = 0x08;
/// A label: the length and frame of a part of a context.
pub const CT_LABEL: u8 = 0x09;

/// The retired absence marker. Kept out of the public table so nothing can
/// write it; the decoder refuses it like any unknown kind. Named here only
/// so the tests can say which byte they are refusing.
#[cfg(test)]
const CT_NONE_RETIRED: u8 = 0x02;

/// A passthrough payload is a [`PassthroughFrame`], already one value node,
/// so it crosses the transport as its length and its own bytes. The field
/// is public, so a hand-built payload could hold no node, two, or a
/// truncated one; the encoder validates it as one frame at the
/// ciphertext's depth, with nothing left over, before writing, as the
/// decoder reads it.
fn encode_passthrough(
    payload: &PassthroughFrame,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), CodecError> {
    one_frame(&payload.0, depth)?;
    write_bytes(out, &payload.0)
}

/// Read a passthrough's length, and then exactly one frame node of that
/// length, at the ciphertext's depth.
fn decode_passthrough(
    reader: &mut Reader<'_>,
    depth: usize,
) -> Result<PassthroughFrame, CodecError> {
    let len = reader.count()?;
    let bytes = reader.take(len)?;
    one_frame(bytes, depth)?;
    Ok(PassthroughFrame(bytes.to_vec()))
}

/// `bytes` as a frame. Refuse them unless they are exactly one frame node
/// at `depth`.
fn one_frame(bytes: &[u8], depth: usize) -> Result<Frame<'_>, CodecError> {
    let (frame, rest) = Frame::parse_nested(bytes, depth).map_err(|_| CodecError)?;
    if !rest.is_empty() {
        return Err(CodecError);
    }
    Ok(frame)
}

/// Opaque codec error. Like the trait-layer `Unspecified`, it carries no
/// detail: malformed transport bytes on the decrypt path are
/// attacker-reachable input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecError;

impl core::fmt::Display for CodecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Fixed, so the message carries no detail about the bytes.
        f.write_str("malformed ciphertext transport")
    }
}

impl std::error::Error for CodecError {}

/// Why [`decode_ciphertext_with`] refused its bytes.
///
/// The two cases keep a tree that is not in the transport codec apart from
/// a tree whose leaf the caller's function refused:
///
/// - [`Malformed`](Self::Malformed): the bytes are not one ciphertext tree.
///   This takes precedence. A tree with a fault anywhere is `Malformed`,
///   even when the function refused a leaf before the fault.
/// - [`RefusedLeaf`](Self::RefusedLeaf): the tree is well formed, and the
///   function refused a leaf. It contains the function's error for the
///   first leaf it refused.
///
/// Like [`CodecError`], the error contains no bytes from the input. The
/// `RefusedLeaf` case contains only what the caller's function returned,
/// and its message does not repeat that error's message: read it through
/// [`source`](std::error::Error::source).
///
/// ```
/// use recipher_frame::{decode_ciphertext_with, encode_ciphertext, DecodeError};
/// use recipher_aead::{CipherText, Node};
///
/// #[derive(Debug, PartialEq)]
/// struct Empty;
///
/// let tree: Node<Vec<u8>> = CipherText::Single(Vec::new());
/// let mut bytes = Vec::new();
/// encode_ciphertext(&tree, &mut bytes)?;
///
/// // A function that refuses an empty leaf.
/// let read = |leaf: &[u8]| if leaf.is_empty() { Err(Empty) } else { Ok(leaf.to_vec()) };
/// assert_eq!(decode_ciphertext_with(&bytes, read).err(), Some(DecodeError::RefusedLeaf(Empty)));
///
/// // Bytes that are not a tree are malformed, whatever the function does.
/// assert_eq!(decode_ciphertext_with(&bytes[..2], read).err(), Some(DecodeError::Malformed));
/// # Ok::<(), recipher_frame::CodecError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError<E> {
    /// The bytes are not one ciphertext tree in the transport codec.
    Malformed,
    /// The tree is well formed, and the caller's function refused a leaf.
    /// This is that function's error for the first leaf it refused.
    RefusedLeaf(E),
}

impl<E> From<CodecError> for DecodeError<E> {
    fn from(_: CodecError) -> Self {
        Self::Malformed
    }
}

impl<E> core::fmt::Display for DecodeError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Fixed, so the message carries no detail about the bytes. The
        // caller's error is the source, not part of this message.
        match self {
            Self::Malformed => core::fmt::Display::fmt(&CodecError, f),
            Self::RefusedLeaf(_) => {
                f.write_str("the ciphertext transport holds a leaf that its reader refused")
            }
        }
    }
}

impl<E> std::error::Error for DecodeError<E>
where
    E: std::error::Error + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Malformed => None,
            Self::RefusedLeaf(error) => Some(error),
        }
    }
}

/// A leaf that [`encode_ciphertext`] can write.
///
/// The codec writes a leaf as its length, a `u32`, and then its bytes.
/// [`leaf_len`](Self::leaf_len) gives that length, and
/// [`write_leaf`](Self::write_leaf) writes the bytes. A leaf made of
/// several fields implements it to write those fields straight into the
/// output, with no byte string built first.
///
/// `write_leaf` must write exactly `leaf_len` bytes. The [`LeafWriter`]
/// takes at most `leaf_len` bytes: a write past that adds nothing, and the
/// encoder refuses the whole tree. The encoder also refuses a leaf that
/// writes fewer bytes. So the output never grows past
/// [`encoded_ciphertext_len`]. The writer can only add bytes, so a leaf
/// cannot change what the encoder wrote before it.
///
/// Every type that is `AsRef<[u8]>` has this trait through one blanket
/// impl, and writes its bytes as they are. So such a type cannot have an
/// impl of its own: Rust refuses the second impl as a conflict (E0119). A
/// type that writes itself, for example with a header before its bytes,
/// must not implement `AsRef<[u8]>`.
///
/// ```
/// use recipher_frame::{encode_ciphertext, encoded_ciphertext_len, EncodeLeaf, LeafWriter};
/// use recipher_aead::{CipherText, Node};
///
/// /// A leaf stored as a version byte and then its sealed bytes.
/// struct Sealed {
///     version: u8,
///     bytes: Vec<u8>,
/// }
///
/// impl EncodeLeaf for Sealed {
///     fn leaf_len(&self) -> usize {
///         1 + self.bytes.len()
///     }
///
///     fn write_leaf(&self, out: &mut LeafWriter<'_>) {
///         out.write(&[self.version]);
///         out.write(&self.bytes);
///     }
/// }
///
/// let tree: Node<Sealed> = CipherText::Single(Sealed { version: 1, bytes: vec![0xAB; 4] });
/// let mut out = Vec::new();
/// encode_ciphertext(&tree, &mut out)?;
/// assert_eq!(encoded_ciphertext_len(&tree), Ok(out.len()));
///
/// // The same bytes as a leaf that is one byte string.
/// let bytes: Node<Vec<u8>> = CipherText::Single(vec![1, 0xAB, 0xAB, 0xAB, 0xAB]);
/// let mut expected = Vec::new();
/// encode_ciphertext(&bytes, &mut expected)?;
/// assert_eq!(out, expected);
/// # Ok::<(), recipher_frame::CodecError>(())
/// ```
pub trait EncodeLeaf {
    /// How many bytes [`write_leaf`](Self::write_leaf) writes.
    fn leaf_len(&self) -> usize;

    /// Write the leaf's bytes.
    fn write_leaf(&self, out: &mut LeafWriter<'_>);
}

impl<T> EncodeLeaf for T
where
    T: AsRef<[u8]> + ?Sized,
{
    fn leaf_len(&self) -> usize {
        self.as_ref().len()
    }

    fn write_leaf(&self, out: &mut LeafWriter<'_>) {
        out.write(self.as_ref());
    }
}

/// Where an [`EncodeLeaf`] writes its bytes. It can only add bytes to the
/// end of the encoder's output, and at most the leaf's
/// [`leaf_len`](EncodeLeaf::leaf_len) bytes in all.
///
/// Its `Debug` output masks the bytes written so far, because they can hold
/// a passthrough's plaintext.
#[derive(OpaqueDebug)]
pub struct LeafWriter<'a> {
    out: &'a mut Vec<u8>,
    /// How many more bytes the leaf may write.
    #[non_sensitive]
    remaining: usize,
    /// Set by a write past the leaf's length. The encoder then refuses the
    /// tree.
    #[non_sensitive]
    overrun: bool,
}

impl LeafWriter<'_> {
    /// Add `bytes` to the end of the output.
    ///
    /// A write that would take the leaf past its
    /// [`leaf_len`](EncodeLeaf::leaf_len) adds nothing, and the encoder
    /// refuses the tree. So do the writes after it.
    pub fn write(&mut self, bytes: &[u8]) {
        if self.overrun || bytes.len() > self.remaining {
            self.overrun = true;
            return;
        }
        self.remaining -= bytes.len();
        self.out.extend_from_slice(bytes);
    }
}

/// Cursor over a transport buffer.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    fn byte(&mut self) -> Result<u8, CodecError> {
        let b = *self.buf.get(self.pos).ok_or(CodecError)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(len).ok_or(CodecError)?;
        let slice = self.buf.get(self.pos..end).ok_or(CodecError)?;
        self.pos = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, CodecError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().map_err(|_| CodecError)?;
        Ok(u32::from_le_bytes(bytes))
    }

    /// The bytes not yet consumed.
    fn remaining(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    /// A count of items (or a byte length) still to be decoded can never
    /// exceed the bytes remaining — every item costs at least one byte, and a
    /// byte length costs exactly itself. Rejecting early keeps a hostile count
    /// from driving a huge preallocation.
    ///
    /// Phrased against the remaining slice's length rather than
    /// `len - pos`: arithmetic on the two cursors admits an off-by-one that no
    /// input can distinguish (a too-large count that slips past the guard
    /// still fails when the reader runs dry, so only the transient allocation
    /// differs), whereas this form is exercised by every decode.
    fn count(&mut self) -> Result<usize, CodecError> {
        let n = self.u32()? as usize;
        if n > self.remaining().len() {
            return Err(CodecError);
        }
        Ok(n)
    }

    fn finished(&self) -> bool {
        self.pos == self.buf.len()
    }
}

/// Clamp for the *eager* part of a count-driven preallocation.
///
/// [`Reader::count`] already rejects counts exceeding the bytes remaining,
/// but that guard bounds a single reservation, not the *sum* of live
/// reservations: a container nesting level costs 5–9 wire bytes while a
/// reserved element slot costs ~28, and up to [`MAX_DEPTH`] ancestor
/// reservations are live at once — so ~1 MB of hostile bytes could otherwise
/// pin gigabytes of reservations and abort the allocator (uncatchable in the
/// wasm guest). Same hazard and clamp as `aead-napi`'s `MAX_EAGER_CAPACITY`.
/// Vectors still grow past the clamp on push; only the up-front reservation
/// is bounded.
const MAX_EAGER_CAPACITY: usize = 1024;

fn eager_capacity(count: usize) -> usize {
    count.min(MAX_EAGER_CAPACITY)
}

fn write_len(out: &mut Vec<u8>, len: usize) -> Result<(), CodecError> {
    let len: u32 = len.try_into().map_err(|_| CodecError)?;
    out.extend_from_slice(&len.to_le_bytes());
    Ok(())
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CodecError> {
    write_len(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

/// Write a leaf as its length and its bytes. The leaf is refused when it
/// tries to write past the length it gave, or writes fewer bytes.
fn write_leaf<Leaf>(out: &mut Vec<u8>, leaf: &Leaf) -> Result<(), CodecError>
where
    Leaf: EncodeLeaf + ?Sized,
{
    let len = leaf.leaf_len();
    write_len(out, len)?;
    let mut writer = LeafWriter {
        out,
        remaining: len,
        overrun: false,
    };
    leaf.write_leaf(&mut writer);
    if writer.overrun || writer.remaining != 0 {
        return Err(CodecError);
    }
    Ok(())
}

fn decode_key(reader: &mut Reader<'_>) -> Result<String, CodecError> {
    let len = reader.count()?;
    let bytes = reader.take(len)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| CodecError)
}

/// The number of bytes [`encode_ciphertext`] writes for `ct`.
///
/// When the encoder accepts `ct`, it writes exactly this many bytes, so a
/// caller can reserve the output first and the encoder never grows it. This
/// matters when the output must be wiped. A buffer that grows can leave a
/// copy of its bytes in the block it moved out of. A passthrough can contain
/// plaintext.
///
/// This refuses a tree nested deeper than [`MAX_DEPTH`] and a length that
/// does not fit the codec's `u32` prefix, as the encoder does. It does not
/// look for a repeated map key or read a passthrough's frame: the encoder
/// refuses those when it writes.
///
/// ```
/// use recipher_frame::{encode_ciphertext, encoded_ciphertext_len};
/// use recipher_aead::{CipherText, Node};
///
/// let tree: Node<Vec<u8>> = CipherText::Map(vec![
///     ("a".into(), CipherText::Single(vec![0xAB; 16])),
/// ]);
/// let mut out = Vec::with_capacity(encoded_ciphertext_len(&tree)?);
/// let capacity = out.capacity();
/// encode_ciphertext(&tree, &mut out)?;
/// assert_eq!(out.len(), encoded_ciphertext_len(&tree)?);
/// assert_eq!(out.capacity(), capacity);
/// # Ok::<(), recipher_frame::CodecError>(())
/// ```
pub fn encoded_ciphertext_len<Leaf>(ct: &Node<Leaf>) -> Result<usize, CodecError>
where
    Leaf: EncodeLeaf,
{
    encoded_len_inner(ct, 0)
}

/// A kind byte and a `u32` length or count.
const NODE_HEADER: usize = 1 + 4;

/// `len` bytes after a `u32` prefix, or refused when `len` does not fit
/// the prefix.
fn prefixed(len: usize) -> Result<usize, CodecError> {
    u32::try_from(len).map_err(|_| CodecError)?;
    len.checked_add(4).ok_or(CodecError)
}

fn encoded_len_inner<Leaf>(ct: &Node<Leaf>, depth: usize) -> Result<usize, CodecError>
where
    Leaf: EncodeLeaf,
{
    if depth > MAX_DEPTH {
        return Err(CodecError);
    }
    let add = |total: usize, more: usize| total.checked_add(more).ok_or(CodecError);
    match ct {
        CipherText::Single(leaf) | CipherText::EmptySequence(leaf) | CipherText::EmptyMap(leaf) => {
            add(1, prefixed(leaf.leaf_len())?)
        }
        CipherText::Sequence(items) => {
            prefixed(items.len())?;
            items.iter().try_fold(NODE_HEADER, |total, item| {
                add(total, encoded_len_inner(item, depth + 1)?)
            })
        }
        CipherText::Map(entries) => {
            prefixed(entries.len())?;
            entries.iter().try_fold(NODE_HEADER, |total, (key, value)| {
                let total = add(total, prefixed(key.len())?)?;
                add(total, encoded_len_inner(value, depth + 1)?)
            })
        }
        CipherText::Passthrough(payload) | CipherText::Label(payload) => {
            add(1, prefixed(payload.0.len())?)
        }
        CipherText::Term(term) => add(1, prefixed(term.as_bytes().len())?),
    }
}

/// Encode a ciphertext tree. A `Passthrough` node carries its payload as one
/// embedded frame, after its length, and a `Term` node its bytes, after
/// their length. The tree is held to the decoder's rules, so what is
/// written always decodes: a tree nested deeper than [`MAX_DEPTH`], a map
/// with a duplicate key and a passthrough payload that is not one frame
/// node are refused, and `out` is left as it was. The retired `None`
/// marker has no node to be written from: a `None` is a null leaf.
///
/// A leaf is any type with [`EncodeLeaf`]. A leaf that writes a number of
/// bytes other than its [`leaf_len`](EncodeLeaf::leaf_len) is refused too.
/// [`encoded_ciphertext_len`] gives the number of bytes this writes.
pub fn encode_ciphertext<Leaf>(ct: &Node<Leaf>, out: &mut Vec<u8>) -> Result<(), CodecError>
where
    Leaf: EncodeLeaf,
{
    let start = out.len();
    encode_ciphertext_inner(ct, out, 0).inspect_err(|_| out.truncate(start))
}

fn encode_ciphertext_inner<Leaf>(
    ct: &Node<Leaf>,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), CodecError>
where
    Leaf: EncodeLeaf,
{
    if depth > MAX_DEPTH {
        return Err(CodecError);
    }
    match ct {
        CipherText::Single(leaf) => {
            out.push(CT_SINGLE);
            write_leaf(out, leaf)?;
        }
        CipherText::EmptySequence(leaf) => {
            out.push(CT_EMPTY_SEQ);
            write_leaf(out, leaf)?;
        }
        CipherText::EmptyMap(leaf) => {
            out.push(CT_EMPTY_MAP);
            write_leaf(out, leaf)?;
        }
        CipherText::Sequence(items) => {
            out.push(CT_SEQ);
            write_len(out, items.len())?;
            for item in items {
                encode_ciphertext_inner(item, out, depth + 1)?;
            }
        }
        CipherText::Map(entries) => {
            out.push(CT_MAP);
            write_len(out, entries.len())?;
            let mut seen: HashSet<&str> = HashSet::with_capacity(eager_capacity(entries.len()));
            for (key, value) in entries {
                // Mirror of the decoder's duplicate-key rejection.
                if !seen.insert(key.as_str()) {
                    return Err(CodecError);
                }
                write_bytes(out, key.as_bytes())?;
                encode_ciphertext_inner(value, out, depth + 1)?;
            }
        }
        CipherText::Passthrough(payload) => {
            out.push(CT_PASSTHROUGH);
            // One level deeper, as the decoder reads it.
            encode_passthrough(payload, out, depth + 1)?;
        }
        CipherText::Term(term) => {
            out.push(CT_TERM);
            write_bytes(out, term.as_bytes())?;
        }
        CipherText::Label(payload) => {
            out.push(CT_LABEL);
            // A label's value is one frame, checked as a passthrough's is.
            encode_passthrough(payload, out, depth + 1)?;
        }
    }
    Ok(())
}

/// Decode a ciphertext tree. The tree must use every byte: trailing bytes
/// are refused.
///
/// Each leaf is its bytes, as a `Leaf` made `From` a `Vec<u8>`. To read a
/// leaf into a type that can refuse its bytes, use
/// [`decode_ciphertext_with`].
pub fn decode_ciphertext<Leaf>(bytes: &[u8]) -> Result<Node<Leaf>, CodecError>
where
    Leaf: From<Vec<u8>>,
{
    decode_ciphertext_with(bytes, |leaf| {
        Ok::<_, core::convert::Infallible>(Leaf::from(leaf.to_vec()))
    })
    .map_err(|_| CodecError)
}

/// Decode a ciphertext tree, reading each leaf with `read_leaf`.
///
/// `read_leaf` is given each leaf's bytes, in the order they are written,
/// and returns the leaf or refuses it. The bytes are held to every rule
/// [`decode_ciphertext`] holds them to. The result is:
///
/// - the tree, when the bytes are one well-formed tree and `read_leaf`
///   took every leaf;
/// - [`DecodeError::Malformed`], when the bytes are not one well-formed
///   tree. A leaf refused before the fault does not change this. The
///   decoder reads to the end of the bytes, and stops calling `read_leaf`
///   after the first refusal;
/// - [`DecodeError::RefusedLeaf`], with `read_leaf`'s error for the first leaf it
///   refused, when the tree is well formed.
///
/// ```
/// use recipher_frame::{decode_ciphertext_with, encode_ciphertext, DecodeError};
/// use recipher_aead::{CipherText, Node};
///
/// /// A leaf that must start with version 1.
/// #[derive(Debug, PartialEq)]
/// struct Versioned(Vec<u8>);
///
/// #[derive(Debug, PartialEq)]
/// struct UnknownVersion;
///
/// fn read(leaf: &[u8]) -> Result<Versioned, UnknownVersion> {
///     match leaf.split_first() {
///         Some((1, rest)) => Ok(Versioned(rest.to_vec())),
///         _ => Err(UnknownVersion),
///     }
/// }
///
/// let tree: Node<Vec<u8>> = CipherText::Sequence(vec![
///     CipherText::Single(vec![1, 0xAB]),
///     CipherText::Single(vec![9, 0xCD]),
/// ]);
/// let mut bytes = Vec::new();
/// encode_ciphertext(&tree, &mut bytes)?;
/// assert_eq!(
///     decode_ciphertext_with(&bytes, read).err(),
///     Some(DecodeError::RefusedLeaf(UnknownVersion)),
/// );
/// # Ok::<(), recipher_frame::CodecError>(())
/// ```
pub fn decode_ciphertext_with<Leaf, E>(
    bytes: &[u8],
    mut read_leaf: impl FnMut(&[u8]) -> Result<Leaf, E>,
) -> Result<Node<Leaf>, DecodeError<E>> {
    let mut leaves = Leaves {
        read: &mut read_leaf,
        refused: None,
    };
    let mut reader = Reader::new(bytes);
    let ct = decode_ciphertext_inner(&mut reader, 0, &mut leaves)?;
    if !reader.finished() {
        return Err(DecodeError::Malformed);
    }
    if let Some(error) = leaves.refused {
        return Err(DecodeError::RefusedLeaf(error));
    }
    // A node is missing only below a refused leaf.
    ct.ok_or(DecodeError::Malformed)
}

/// The caller's leaf function, and the first error it returned.
struct Leaves<'f, Leaf, E> {
    read: &'f mut dyn FnMut(&[u8]) -> Result<Leaf, E>,
    refused: Option<E>,
}

impl<Leaf, E> Leaves<'_, Leaf, E> {
    /// Read one leaf, or `None` once a leaf has been refused. The function
    /// is not called after its first refusal.
    fn read(&mut self, bytes: &[u8]) -> Option<Leaf> {
        if self.refused.is_some() {
            return None;
        }
        match (self.read)(bytes) {
            Ok(leaf) => Some(leaf),
            Err(error) => {
                self.refused = Some(error);
                None
            }
        }
    }
}

/// Decode one node. `None` is a node with a refused leaf in it. The bytes
/// below it are still read and checked, so a fault after a refused leaf is
/// still found. No tree is built for them.
fn decode_ciphertext_inner<Leaf, E>(
    reader: &mut Reader<'_>,
    depth: usize,
    leaves: &mut Leaves<'_, Leaf, E>,
) -> Result<Option<Node<Leaf>>, CodecError> {
    if depth > MAX_DEPTH {
        return Err(CodecError);
    }
    match reader.byte()? {
        CT_SEQ => {
            let count = reader.count()?;
            let mut items = Some(Vec::with_capacity(eager_capacity(count)));
            for _ in 0..count {
                let item = decode_ciphertext_inner(reader, depth + 1, leaves)?;
                items = items.zip(item).map(|(mut items, item)| {
                    items.push(item);
                    items
                });
            }
            Ok(items.map(CipherText::Sequence))
        }
        CT_MAP => {
            let count = reader.count()?;
            let mut entries = Some(Vec::with_capacity(eager_capacity(count)));
            let mut seen: HashSet<String> = HashSet::with_capacity(eager_capacity(count));
            for _ in 0..count {
                let key = decode_key(reader)?;
                // Mirror of the frame's duplicate-key rejection.
                if !seen.insert(key.clone()) {
                    return Err(CodecError);
                }
                let value = decode_ciphertext_inner(reader, depth + 1, leaves)?;
                entries = entries.zip(value).map(|(mut entries, value)| {
                    entries.push((key, value));
                    entries
                });
            }
            Ok(entries.map(CipherText::Map))
        }
        CT_PASSTHROUGH => {
            // The payload is one frame, decoded one level deeper so a
            // hostile nesting through passthrough stays bounded.
            Ok(Some(CipherText::Passthrough(decode_passthrough(
                reader,
                depth + 1,
            )?)))
        }
        CT_TERM => {
            let len = reader.count()?;
            Ok(Some(CipherText::Term(Term::new(
                reader.take(len)?.to_vec(),
            ))))
        }
        // A label's value is one frame, read as a passthrough's is.
        CT_LABEL => Ok(Some(CipherText::Label(decode_passthrough(
            reader,
            depth + 1,
        )?))),
        tag => decode_ciphertext_leaf(tag, reader, leaves),
    }
}

/// Decode a leaf-shaped ciphertext node — the three variants that carry one
/// sealed byte string and no children. Split out of
/// [`decode_ciphertext_inner`] so neither function carries every branch.
fn decode_ciphertext_leaf<Leaf, E>(
    tag: u8,
    reader: &mut Reader<'_>,
    leaves: &mut Leaves<'_, Leaf, E>,
) -> Result<Option<Node<Leaf>>, CodecError> {
    // Every leaf variant is framed identically; only the variant differs.
    let wrap: fn(Leaf) -> Node<Leaf> = match tag {
        CT_SINGLE => CipherText::Single,
        CT_EMPTY_SEQ => CipherText::EmptySequence,
        CT_EMPTY_MAP => CipherText::EmptyMap,
        // Unknown kinds, including the retired absence marker `0x02`
        // (`CT_NONE`): a `None` is a null leaf now.
        _ => return Err(CodecError),
    };
    let len = reader.count()?;
    let bytes = reader.take(len)?;
    Ok(leaves.read(bytes).map(wrap))
}

#[cfg(test)]
mod tests {
    use super::*;
    use quickcheck::{Arbitrary, Gen};
    use quickcheck_macros::quickcheck;
    use recipher_aead::tags;

    type Ct = Node<Vec<u8>>;

    fn leaf(byte: u8, len: usize) -> Vec<u8> {
        vec![byte; len]
    }

    /// A frame of `n` arrays around null.
    fn frame(n: usize) -> PassthroughFrame {
        let mut bytes = Vec::new();
        for _ in 0..n {
            bytes.push(ARRAY);
            bytes.extend_from_slice(&1u32.to_le_bytes());
        }
        bytes.push(tags::NULL);
        PassthroughFrame(bytes)
    }

    /// A passthrough node of `frame` as the codec writes it: the kind, the
    /// frame's length and the frame.
    fn passthrough_node(frame: &[u8]) -> Vec<u8> {
        let mut bytes = vec![CT_PASSTHROUGH];
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(frame);
        bytes
    }

    /// A term node of `bytes`: the kind, the length and the bytes.
    fn term_node(bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![CT_TERM];
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
        out
    }

    fn term(bytes: &[u8]) -> Ct {
        CipherText::Term(Term::new(bytes.to_vec()))
    }

    fn encode(ct: &Ct) -> Vec<u8> {
        let mut out = Vec::new();
        encode_ciphertext(ct, &mut out).expect("codec");
        out
    }

    fn decode(bytes: &[u8]) -> Result<Ct, CodecError> {
        decode_ciphertext(bytes)
    }

    /// Round-trip a ciphertext tree and return the decoded tree, asserting
    /// the encoding is stable across the trip.
    fn round_trip(ct: Ct) -> Ct {
        let out = encode(&ct);
        let decoded = decode(&out).expect("codec");
        assert_eq!(encode(&decoded), out, "re-encode must be byte-stable");
        decode(&out).expect("codec")
    }

    #[test]
    fn a_tree_round_trips() {
        let ct: Ct = CipherText::Map(vec![
            ("a".into(), CipherText::Single(leaf(9, 40))),
            (
                "b".into(),
                CipherText::Sequence(vec![
                    CipherText::Single(leaf(1, 3)),
                    CipherText::Passthrough(frame(1)),
                    CipherText::EmptyMap(leaf(2, 3)),
                ]),
            ),
            ("eq".into(), term(&[5; 32])),
        ]);
        let back = round_trip(ct);
        let CipherText::Map(entries) = back else {
            panic!("a map decodes as a map");
        };
        assert_eq!(entries.len(), 3);
        assert!(matches!(&entries[1].1, CipherText::Sequence(items) if items.len() == 3));
        assert!(matches!(&entries[2].1, CipherText::Term(t) if t.as_bytes() == [5; 32]));
    }

    #[test]
    fn every_leaf_variant_round_trips_as_itself() {
        // The leaf-shaped nodes are framed identically, so only the tag
        // distinguishes them: a dropped or swapped arm would decode one as
        // another. Check each lands on its own variant with its bytes.
        let bytes = leaf(7, 40);
        match round_trip(CipherText::Single(bytes.clone())) {
            CipherText::Single(l) => assert_eq!(l, bytes),
            other => panic!("expected Single, got {other:?}"),
        }
        match round_trip(CipherText::EmptySequence(bytes.clone())) {
            CipherText::EmptySequence(l) => assert_eq!(l, bytes),
            other => panic!("expected EmptySequence, got {other:?}"),
        }
        match round_trip(CipherText::EmptyMap(bytes.clone())) {
            CipherText::EmptyMap(l) => assert_eq!(l, bytes),
            other => panic!("expected EmptyMap, got {other:?}"),
        }
        // A term is framed as a leaf is, under a kind of its own.
        match round_trip(term(&bytes)) {
            CipherText::Term(t) => assert_eq!(t.as_bytes(), bytes),
            other => panic!("expected Term, got {other:?}"),
        }
    }

    #[test]
    fn a_term_in_a_sequence_or_at_the_root_round_trips() {
        // Where a term may be is the walk's rule, not the codec's: the
        // codec reads and writes a term node wherever the tree has one.
        let ct: Ct = CipherText::Sequence(vec![CipherText::Single(leaf(1, 2)), term(&[3; 4])]);
        let CipherText::Sequence(items) = round_trip(ct) else {
            panic!("a sequence decodes as a sequence");
        };
        assert!(matches!(&items[1], CipherText::Term(t) if t.as_bytes() == [3; 4]));
        assert!(matches!(round_trip(term(&[])), CipherText::Term(t) if t.as_bytes().is_empty()));
    }

    #[test]
    fn a_refused_tree_leaves_the_output_untouched() {
        // Nested below a sibling that was already written, the output is
        // put back as it was, including what the caller had in it.
        let mut out = vec![0xEE];
        let nested: Ct = CipherText::Sequence(vec![
            CipherText::Single(leaf(1, 2)),
            CipherText::Map(vec![
                ("k".into(), CipherText::Single(leaf(1, 1))),
                ("k".into(), CipherText::Single(leaf(2, 1))),
            ]),
        ]);
        assert_eq!(encode_ciphertext(&nested, &mut out), Err(CodecError));
        assert_eq!(out, [0xEE], "a refused tree leaves the output untouched");
    }

    #[test]
    fn the_retired_none_marker_is_refused_when_read() {
        let mut bytes = vec![CT_NONE_RETIRED];
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&[1; 4]);
        assert!(decode(&bytes).is_err());
        // Inside a container too, and the kinds around it still decode.
        let mut seq = vec![CT_SEQ, 1, 0, 0, 0];
        seq.extend_from_slice(&bytes);
        assert!(decode(&seq).is_err());
        let ok = encode(&CipherText::Sequence(vec![CipherText::Single(leaf(1, 4))]));
        assert!(decode(&ok).is_ok());
    }

    #[test]
    fn the_kinds_are_pinned() {
        assert_eq!(
            encode(&CipherText::Single(leaf(0xAB, 1))),
            [CT_SINGLE, 1, 0, 0, 0, 0xAB]
        );
        assert_eq!(
            encode(&CipherText::EmptySequence(leaf(0xAB, 1))),
            [CT_EMPTY_SEQ, 1, 0, 0, 0, 0xAB]
        );
        assert_eq!(
            encode(&CipherText::EmptyMap(leaf(0xAB, 1))),
            [CT_EMPTY_MAP, 1, 0, 0, 0, 0xAB]
        );
        assert_eq!(
            encode(&CipherText::Sequence(vec![CipherText::Single(leaf(
                0xAB, 1
            ))])),
            [CT_SEQ, 1, 0, 0, 0, CT_SINGLE, 1, 0, 0, 0, 0xAB]
        );
        assert_eq!(
            encode(&CipherText::Map(vec![(
                "k".into(),
                CipherText::Single(leaf(0xAB, 1))
            )])),
            [CT_MAP, 1, 0, 0, 0, 1, 0, 0, 0, b'k', CT_SINGLE, 1, 0, 0, 0, 0xAB]
        );
        // A passthrough is the kind byte, the frame's length, then the
        // frame, as the frame is.
        assert_eq!(
            encode(&CipherText::Passthrough(frame(0))),
            [CT_PASSTHROUGH, 1, 0, 0, 0, tags::NULL]
        );
        // A term is the kind byte, its length, then its bytes.
        assert_eq!(encode(&term(&[0xAB])), [CT_TERM, 1, 0, 0, 0, 0xAB]);
        assert_eq!(
            [
                CT_SINGLE,
                CT_SEQ,
                CT_MAP,
                CT_PASSTHROUGH,
                CT_EMPTY_SEQ,
                CT_EMPTY_MAP,
                CT_TERM,
                CT_LABEL
            ],
            [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]
        );
        // A label is the kind byte, the frame's length, then the frame.
        assert_eq!(
            encode(&CipherText::Label(frame(0))),
            [CT_LABEL, 1, 0, 0, 0, tags::NULL]
        );
    }

    #[test]
    fn duplicate_map_keys_are_refused() {
        fn ct_map(keys: [&str; 2]) -> Vec<u8> {
            let mut bytes = vec![CT_MAP, 2, 0, 0, 0];
            for key in keys {
                bytes.extend_from_slice(&(key.len() as u32).to_le_bytes());
                bytes.extend_from_slice(key.as_bytes());
                bytes.push(CT_SINGLE);
                bytes.extend_from_slice(&1u32.to_le_bytes());
                bytes.push(0xAB);
            }
            bytes
        }
        assert!(decode(&ct_map(["k", "k"])).is_err());
        assert!(decode(&ct_map(["k", "l"])).is_ok());
    }

    #[test]
    fn map_keys_are_read_per_entry() {
        // Differently-sized keys in one map: an arithmetic slip in the key
        // framing desynchronises the reader.
        let ct: Ct = CipherText::Map(vec![
            ("a".into(), CipherText::Single(leaf(1, 4))),
            ("bcd".into(), CipherText::Single(leaf(2, 4))),
        ]);
        match round_trip(ct) {
            CipherText::Map(entries) => {
                let keys: Vec<_> = entries.iter().map(|(k, _)| k.as_str()).collect();
                assert_eq!(keys, vec!["a", "bcd"]);
            }
            other => panic!("expected Map, got {other:?}"),
        }
        // A key that is not UTF-8 is refused.
        let bytes = [
            CT_MAP, 1, 0, 0, 0, 1, 0, 0, 0, 0xFF, CT_SINGLE, 1, 0, 0, 0, 0xAB,
        ];
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn counts_are_bounded_by_the_bytes_remaining() {
        // A count that would fit in the whole buffer but not in the
        // remainder is refused before anything is reserved.
        let bytes = [CT_SEQ, 3, 0, 0, 0, CT_SINGLE, 0, 0, 0, 0];
        assert!(decode(&bytes).is_err());
        let ok = [CT_SEQ, 1, 0, 0, 0, CT_SINGLE, 0, 0, 0, 0];
        assert!(decode(&ok).is_ok());
        // A leaf length past the end, and trailing bytes, are refused too.
        assert!(decode(&[CT_SINGLE, 2, 0, 0, 0, 0xAB]).is_err());
        // So are a term's and a passthrough's.
        assert!(decode(&[CT_TERM, 2, 0, 0, 0, 0xAB]).is_err());
        assert!(decode(&[CT_TERM, 1, 0, 0, 0, 0xAB, 0xCD]).is_err());
        assert!(decode(&[CT_PASSTHROUGH, 2, 0, 0, 0, tags::NULL]).is_err());
        assert!(decode(&[CT_SINGLE, 1, 0, 0, 0, 0xAB, 0xCD]).is_err());
        assert!(decode(&[]).is_err());
        assert_eq!(eager_capacity(MAX_EAGER_CAPACITY + 1), MAX_EAGER_CAPACITY);
        assert_eq!(eager_capacity(3), 3);
    }

    /// Wrap a leaf in `n` nested single-element sequences.
    fn nested_seq(n: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        for _ in 0..n {
            bytes.push(CT_SEQ);
            bytes.extend_from_slice(&1u32.to_le_bytes());
        }
        bytes.extend_from_slice(&[CT_SINGLE, 1, 0, 0, 0, 0xAB]);
        bytes
    }

    /// Wrap a leaf in `n` nested single-entry maps.
    fn nested_map(n: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        for _ in 0..n {
            bytes.push(CT_MAP);
            bytes.extend_from_slice(&1u32.to_le_bytes());
            bytes.extend_from_slice(&1u32.to_le_bytes());
            bytes.push(b'k');
        }
        bytes.extend_from_slice(&[CT_SINGLE, 1, 0, 0, 0, 0xAB]);
        bytes
    }

    #[test]
    fn depth_is_bounded_for_every_container() {
        assert!(decode(&nested_seq(MAX_DEPTH)).is_ok());
        assert!(decode(&nested_seq(MAX_DEPTH + 1)).is_err());
        assert!(decode(&nested_map(MAX_DEPTH)).is_ok());
        assert!(decode(&nested_map(MAX_DEPTH + 1)).is_err());
    }

    /// A leaf under `n` nested single-child containers, as a tree: a
    /// sequence or a map at each level.
    fn nested_tree(n: usize, map: bool) -> Ct {
        let mut ct: Ct = CipherText::Single(leaf(0xAB, 1));
        for _ in 0..n {
            ct = if map {
                CipherText::Map(vec![("k".into(), ct)])
            } else {
                CipherText::Sequence(vec![ct])
            };
        }
        ct
    }

    #[test]
    fn the_encoder_refuses_what_the_decoder_would() {
        // Depth: the bound counts the same way in both directions, for
        // every container kind.
        for map in [false, true] {
            let mut out = Vec::new();
            assert!(encode_ciphertext(&nested_tree(MAX_DEPTH, map), &mut out).is_ok());
            assert!(decode(&out).is_ok());
            let mut out = Vec::new();
            assert_eq!(
                encode_ciphertext(&nested_tree(MAX_DEPTH + 1, map), &mut out),
                Err(CodecError)
            );
            assert!(out.is_empty());
        }
        // A passthrough payload shares the budget on the way in too.
        let mut out = Vec::new();
        let ok: Ct = CipherText::Passthrough(frame(MAX_DEPTH - 1));
        assert!(encode_ciphertext(&ok, &mut out).is_ok());
        assert!(decode(&out).is_ok());
        let mut out = Vec::new();
        let too_deep: Ct = CipherText::Passthrough(frame(MAX_DEPTH));
        assert_eq!(encode_ciphertext(&too_deep, &mut out), Err(CodecError));
        assert!(out.is_empty());
        // Duplicate map keys.
        let dup: Ct = CipherText::Map(vec![
            ("k".into(), CipherText::Single(leaf(1, 1))),
            ("k".into(), CipherText::Single(leaf(2, 1))),
        ]);
        let mut out = Vec::new();
        assert_eq!(encode_ciphertext(&dup, &mut out), Err(CodecError));
        assert!(out.is_empty());
    }

    #[test]
    fn the_encoder_counts_the_containers_above_a_passthrough() {
        // Mirror of the decoder check in
        // `a_frame_payload_shares_the_depth_budget`: below 60 sequences,
        // the payload has `MAX_DEPTH - 61` levels left.
        let below_60 = |payload: PassthroughFrame| -> Ct {
            let mut ct: Ct = CipherText::Passthrough(payload);
            for _ in 0..60 {
                ct = CipherText::Sequence(vec![ct]);
            }
            ct
        };
        let mut out = Vec::new();
        assert!(encode_ciphertext(&below_60(frame(MAX_DEPTH - 61)), &mut out).is_ok());
        assert!(decode(&out).is_ok());
        let mut out = Vec::new();
        assert_eq!(
            encode_ciphertext(&below_60(frame(MAX_DEPTH - 60)), &mut out),
            Err(CodecError)
        );
        assert!(out.is_empty());
    }

    #[test]
    fn a_hand_built_frame_payload_is_validated_before_it_is_written() {
        // The field is public, so a caller can build a payload that is not
        // one node: empty, two nodes, or truncated. Each would misframe the
        // sibling after it (a sealed leaf read as another kind, with other
        // bytes), so the encoder refuses it instead of writing it.
        let two = vec![tags::NULL, tags::NULL];
        let mut truncated = frame(1).0;
        truncated.pop();
        for payload in [Vec::new(), two, truncated] {
            let ct: Ct = CipherText::Sequence(vec![
                CipherText::Passthrough(PassthroughFrame(payload)),
                CipherText::Single(leaf(9, 40)),
            ]);
            let mut out = Vec::new();
            assert_eq!(
                encode_ciphertext(&ct, &mut out),
                Err(CodecError),
                "a payload that is not one frame must not reach the wire"
            );
            assert!(out.is_empty());
        }
    }

    #[test]
    fn a_frame_payload_shares_the_depth_budget() {
        // The passthrough payload is parsed one level deeper, so the frame
        // nesting behind it shares the ciphertext tree's budget rather than
        // restarting it.
        assert!(decode(&passthrough_node(&frame(MAX_DEPTH - 1).0)).is_ok());
        assert!(decode(&passthrough_node(&frame(MAX_DEPTH).0)).is_err());
        // And below `n` sequences, the payload has `MAX_DEPTH - n - 1` left.
        let mut bytes = nested_seq(0);
        bytes.clear();
        for _ in 0..60 {
            bytes.push(CT_SEQ);
            bytes.extend_from_slice(&1u32.to_le_bytes());
        }
        let mut ok = bytes.clone();
        ok.extend_from_slice(&passthrough_node(&frame(MAX_DEPTH - 61).0));
        assert!(decode(&ok).is_ok());
        bytes.extend_from_slice(&passthrough_node(&frame(MAX_DEPTH - 60).0));
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn a_frame_payload_round_trips_as_its_own_bytes() {
        let payload = frame(2);
        let ct: Ct = CipherText::Map(vec![
            ("id".into(), CipherText::Passthrough(payload.clone())),
            ("email".into(), CipherText::Single(leaf(9, 40))),
        ]);
        let out = encode(&ct);
        let decoded = decode(&out).expect("codec");
        let CipherText::Map(entries) = &decoded else {
            panic!("a map decodes as a map");
        };
        assert!(matches!(&entries[0].1, CipherText::Passthrough(frame) if frame.0 == payload.0));
        assert_eq!(encode(&decoded), out);
    }

    #[test]
    fn a_malformed_frame_payload_is_refused() {
        // A truncated array inside the passthrough.
        assert!(decode(&passthrough_node(&[ARRAY, 2, 0, 0, 0, tags::NULL])).is_err());
        // Trailing bytes after the one node the passthrough carries, inside
        // its length.
        assert!(decode(&passthrough_node(&[tags::NULL, tags::NULL])).is_err());
        // A length of nothing.
        assert!(decode(&passthrough_node(&[])).is_err());
        // A passthrough with nothing behind it, and one whose length is cut.
        assert!(decode(&[CT_PASSTHROUGH]).is_err());
        assert!(decode(&[CT_PASSTHROUGH, 1, 0]).is_err());
        // The frame with no length before it, as the codec once wrote it.
        assert!(decode(&[CT_PASSTHROUGH, tags::NULL]).is_err());
    }

    #[test]
    fn a_passthrough_length_shorter_than_its_frame_is_refused() {
        // The length covers one byte of a five-byte frame: the rest would be
        // read as the next node, so the frame is refused at its length.
        let mut bytes = vec![CT_SEQ, 2, 0, 0, 0, CT_PASSTHROUGH, 1, 0, 0, 0];
        bytes.extend_from_slice(&frame(1).0);
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn a_malformed_term_is_refused() {
        // A term with nothing behind it, a length cut short, and a length
        // past the end.
        assert!(decode(&[CT_TERM]).is_err());
        assert!(decode(&[CT_TERM, 1, 0, 0]).is_err());
        assert!(decode(&[CT_TERM, 5, 0, 0, 0, 1, 2]).is_err());
        // In a map, and the bytes after it still have to be one tree.
        let mut map = vec![CT_MAP, 1, 0, 0, 0, 2, 0, 0, 0, b'e', b'q'];
        map.extend_from_slice(&term_node(&[9; 3]));
        assert!(decode(&map).is_ok());
        map.push(0x00);
        assert!(decode(&map).is_err());
    }

    #[test]
    fn a_label_round_trips_as_an_entry_of_a_map() {
        let ct: Ct = CipherText::Map(vec![
            ("path".into(), CipherText::Label(frame(2))),
            ("c".into(), CipherText::Single(leaf(1, 2))),
        ]);
        let CipherText::Map(entries) = round_trip(ct) else {
            panic!("a map")
        };
        assert!(
            matches!(&entries[0].1, CipherText::Label(value) if value.0 == frame(2).0),
            "the label keeps its frame"
        );
        assert!(matches!(&entries[1].1, CipherText::Single(_)), "the leaf");
    }

    #[test]
    fn a_malformed_label_is_refused() {
        // A label with nothing behind it, a length cut short, a length past
        // the end, and a frame with bytes left over.
        assert!(decode(&[CT_LABEL]).is_err());
        assert!(decode(&[CT_LABEL, 1, 0]).is_err());
        assert!(decode(&[CT_LABEL, 5, 0, 0, 0, tags::NULL]).is_err());
        assert!(decode(&[CT_LABEL, 2, 0, 0, 0, tags::NULL, tags::NULL]).is_err());
        // A label with no length before its frame.
        assert!(decode(&[CT_LABEL, tags::NULL]).is_err());
        // The encoder refuses a value that is not one frame.
        let mut out = Vec::new();
        let not_a_frame: Ct = CipherText::Label(PassthroughFrame(vec![0xEF]));
        assert!(encode_ciphertext(&not_a_frame, &mut out).is_err());
    }

    #[test]
    fn an_unknown_kind_is_refused() {
        for kind in [0x00u8, 0x0A, 0x7F, 0xF0, 0xFF] {
            assert!(decode(&[kind, 1, 0, 0, 0, 0xAB]).is_err(), "{kind:#04x}");
        }
    }

    #[test]
    fn a_length_that_does_not_fit_the_prefix_is_refused() {
        assert!(write_len(&mut Vec::new(), usize::MAX).is_err());
        let mut out = Vec::new();
        assert!(write_len(&mut out, u32::MAX as usize).is_ok());
        assert_eq!(out, [0xFF; 4]);
    }

    #[test]
    fn the_error_message_is_fixed() {
        assert_eq!(CodecError.to_string(), "malformed ciphertext transport");
        let boxed: Box<dyn std::error::Error> = Box::new(CodecError);
        assert!(boxed.source().is_none());
    }

    /// A leaf written as several parts, as a leaf with fields is.
    #[derive(Debug, Clone, PartialEq)]
    struct Parts(Vec<Vec<u8>>);

    impl EncodeLeaf for Parts {
        fn leaf_len(&self) -> usize {
            self.0.iter().map(Vec::len).sum()
        }

        fn write_leaf(&self, out: &mut LeafWriter<'_>) {
            for part in &self.0 {
                out.write(part);
            }
        }
    }

    /// A leaf whose length is not the number of bytes it writes.
    struct Lying {
        len: usize,
        writes: Vec<u8>,
    }

    impl EncodeLeaf for Lying {
        fn leaf_len(&self) -> usize {
            self.len
        }

        fn write_leaf(&self, out: &mut LeafWriter<'_>) {
            out.write(&self.writes);
        }
    }

    /// The same tree with each leaf mapped by `leaf`.
    fn map_tree<A, B>(ct: &Node<A>, leaf: &impl Fn(&A) -> B) -> Node<B> {
        match ct {
            CipherText::Single(l) => CipherText::Single(leaf(l)),
            CipherText::EmptySequence(l) => CipherText::EmptySequence(leaf(l)),
            CipherText::EmptyMap(l) => CipherText::EmptyMap(leaf(l)),
            CipherText::Sequence(items) => {
                CipherText::Sequence(items.iter().map(|item| map_tree(item, leaf)).collect())
            }
            CipherText::Map(entries) => CipherText::Map(
                entries
                    .iter()
                    .map(|(key, value)| (key.clone(), map_tree(value, leaf)))
                    .collect(),
            ),
            CipherText::Passthrough(payload) => CipherText::Passthrough(payload.clone()),
            CipherText::Term(term) => CipherText::Term(term.clone()),
            CipherText::Label(payload) => CipherText::Label(payload.clone()),
        }
    }

    /// A tree of every node kind, at most `depth` containers deep. Map keys
    /// come from a small alphabet, so some maps repeat a key and the encoder
    /// refuses them.
    fn arbitrary_tree(g: &mut Gen, depth: usize) -> Node<Parts> {
        let choices = if depth == 0 { 6 } else { 8 };
        match u8::arbitrary(g) % choices {
            0 => CipherText::Single(arbitrary_parts(g)),
            1 => CipherText::EmptySequence(arbitrary_parts(g)),
            2 => CipherText::EmptyMap(arbitrary_parts(g)),
            3 => CipherText::Passthrough(frame(usize::arbitrary(g) % 3)),
            4 => CipherText::Term(Term::new(arbitrary_parts(g).0.concat())),
            5 => CipherText::Label(frame(usize::arbitrary(g) % 3)),
            6 => CipherText::Sequence(
                (0..small(g))
                    .map(|_| arbitrary_tree(g, depth - 1))
                    .collect(),
            ),
            _ => CipherText::Map(
                (0..small(g))
                    .map(|_| {
                        let key = g.choose(&["", "a", "b", "c", "ab", "ca"]).copied();
                        (
                            key.unwrap_or_default().to_owned(),
                            arbitrary_tree(g, depth - 1),
                        )
                    })
                    .collect(),
            ),
        }
    }

    /// A count from 0 to 3, for the parts of a leaf and the children of a
    /// container.
    fn small(g: &mut Gen) -> usize {
        usize::arbitrary(g) % 4
    }

    /// Up to three parts of up to five bytes each.
    fn arbitrary_parts(g: &mut Gen) -> Parts {
        Parts(
            (0..small(g))
                .map(|_| {
                    (0..usize::arbitrary(g) % 6)
                        .map(|_| u8::arbitrary(g))
                        .collect()
                })
                .collect(),
        )
    }

    /// A generated tree for the property tests.
    #[derive(Debug)]
    struct AnyTree(Node<Parts>);

    // `CipherText` has no `Clone`, and quickcheck needs one.
    impl Clone for AnyTree {
        fn clone(&self) -> Self {
            AnyTree(map_tree(&self.0, &Parts::clone))
        }
    }

    impl Arbitrary for AnyTree {
        fn arbitrary(g: &mut Gen) -> Self {
            AnyTree(arbitrary_tree(g, 4))
        }
    }

    /// A leaf that writes its parts is written as the byte string of those
    /// parts would be. The exported length is the length written.
    #[quickcheck]
    fn a_leaf_is_written_as_its_bytes_and_the_length_is_exact(AnyTree(ct): AnyTree) {
        let as_bytes = map_tree(&ct, &|parts: &Parts| parts.0.concat());
        let mut out = Vec::new();
        let written = encode_ciphertext(&ct, &mut out);
        let mut expected = Vec::new();
        assert_eq!(written, encode_ciphertext(&as_bytes, &mut expected));
        assert_eq!(out, expected);
        if written.is_ok() {
            assert_eq!(encoded_ciphertext_len(&ct), Ok(out.len()));
            assert_eq!(encoded_ciphertext_len(&as_bytes), Ok(out.len()));
        } else {
            assert!(out.is_empty());
        }
    }

    /// Reading with a function that takes every leaf gives the tree
    /// `decode_ciphertext` gives.
    #[quickcheck]
    fn a_leaf_function_that_takes_every_leaf_reads_the_same_tree(AnyTree(ct): AnyTree) {
        let as_bytes = map_tree(&ct, &|parts: &Parts| parts.0.concat());
        let mut out = Vec::new();
        if encode_ciphertext(&as_bytes, &mut out).is_ok() {
            let with: Ct = decode_ciphertext_with(&out, |leaf| {
                Ok::<_, core::convert::Infallible>(leaf.to_vec())
            })
            .expect("decodes");
            // The tree has no `PartialEq`, so compare what each writes.
            assert_eq!(encode(&with), encode(&decode(&out).expect("codec")));
            assert_eq!(encode(&with), out);
        }
    }

    #[test]
    fn a_leaf_that_writes_other_than_its_length_is_refused() {
        for (len, writes) in [(3, vec![1, 2]), (1, vec![1, 2]), (0, vec![1])] {
            let ct = CipherText::Sequence(vec![
                CipherText::Single(Lying {
                    len: 2,
                    writes: vec![7, 7],
                }),
                CipherText::Single(Lying { len, writes }),
            ]);
            let mut out = vec![0xEE];
            assert_eq!(encode_ciphertext(&ct, &mut out), Err(CodecError));
            assert_eq!(out, [0xEE], "a refused tree leaves the output untouched");
        }
    }

    /// A leaf that writes past its length in several writes.
    struct Overrunning {
        len: usize,
        writes: Vec<Vec<u8>>,
    }

    impl EncodeLeaf for Overrunning {
        fn leaf_len(&self) -> usize {
            self.len
        }

        fn write_leaf(&self, out: &mut LeafWriter<'_>) {
            for bytes in &self.writes {
                out.write(bytes);
            }
        }
    }

    #[test]
    fn a_leaf_that_writes_past_its_length_never_grows_the_reserved_output() {
        // The leaf is last, after a passthrough, so any byte it wrote past
        // its length would land beyond what the caller reserved.
        let overruns = [
            vec![vec![1; 64]],
            vec![vec![1, 2], vec![3; 64]],
            vec![vec![1, 2], Vec::new(), vec![3]],
        ];
        for writes in overruns {
            let ct = CipherText::Sequence(vec![
                CipherText::Passthrough(frame(1)),
                CipherText::Single(Overrunning { len: 2, writes }),
            ]);
            let len = encoded_ciphertext_len(&ct).expect("a length");
            let mut out = Vec::with_capacity(len);
            let capacity = out.capacity();
            assert_eq!(encode_ciphertext(&ct, &mut out), Err(CodecError));
            assert!(out.is_empty(), "a refused tree leaves the output untouched");
            assert_eq!(out.capacity(), capacity, "the output never grew");
        }
        // Within its length, a leaf may write in as many pieces as it likes.
        let ct = CipherText::Single(Overrunning {
            len: 3,
            writes: vec![vec![1], Vec::new(), vec![2, 3]],
        });
        let mut out = Vec::new();
        assert_eq!(encode_ciphertext(&ct, &mut out), Ok(()));
        assert_eq!(out, [CT_SINGLE, 3, 0, 0, 0, 1, 2, 3]);
    }

    #[test]
    fn the_encoded_length_refuses_a_tree_the_encoder_refuses_for_depth() {
        for map in [false, true] {
            let ok = nested_tree(MAX_DEPTH, map);
            let mut out = Vec::new();
            encode_ciphertext(&ok, &mut out).expect("codec");
            assert_eq!(encoded_ciphertext_len(&ok), Ok(out.len()));
            assert_eq!(
                encoded_ciphertext_len(&nested_tree(MAX_DEPTH + 1, map)),
                Err(CodecError)
            );
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn the_encoded_length_refuses_a_leaf_too_long_for_the_prefix() {
        let at = |len: usize| -> Node<Lying> {
            CipherText::Sequence(vec![CipherText::Single(Lying {
                len,
                writes: Vec::new(),
            })])
        };
        assert_eq!(
            encoded_ciphertext_len(&at(u32::MAX as usize)),
            Ok(1 + 4 + 1 + 4 + u32::MAX as usize)
        );
        assert_eq!(
            encoded_ciphertext_len(&at(u32::MAX as usize + 1)),
            Err(CodecError)
        );
    }

    #[test]
    fn the_encoded_length_counts_each_node_as_the_encoder_writes_it() {
        // Pinned by hand, so a slip in one kind's arithmetic does not hide
        // behind the property test's generator.
        let cases: [(Ct, usize); 8] = [
            (CipherText::Single(leaf(1, 3)), 1 + 4 + 3),
            (CipherText::EmptySequence(leaf(1, 2)), 1 + 4 + 2),
            (CipherText::EmptyMap(Vec::new()), 1 + 4),
            (CipherText::Sequence(Vec::new()), 1 + 4),
            (
                CipherText::Map(vec![("abc".into(), CipherText::Single(leaf(1, 1)))]),
                1 + 4 + 4 + 3 + 1 + 4 + 1,
            ),
            (CipherText::Passthrough(frame(1)), 1 + 4 + 1 + 4 + 1),
            (term(&[1; 5]), 1 + 4 + 5),
            (term(&[]), 1 + 4),
        ];
        for (ct, len) in cases {
            assert_eq!(encoded_ciphertext_len(&ct), Ok(len), "{ct:?}");
            assert_eq!(encode(&ct).len(), len, "{ct:?}");
        }
    }

    /// A caller's error for a leaf it will not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct NotALeaf(u8);

    impl core::fmt::Display for NotALeaf {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("not a leaf")
        }
    }

    impl std::error::Error for NotALeaf {}

    /// Reads a leaf whose first byte is not `0xBA`, and refuses the rest
    /// with that byte. Counts the calls.
    fn refusing(calls: &mut usize) -> impl FnMut(&[u8]) -> Result<Vec<u8>, NotALeaf> + '_ {
        move |leaf| {
            *calls += 1;
            match leaf.first() {
                Some(&0xBA) => Err(NotALeaf(leaf.get(1).copied().unwrap_or(0))),
                _ => Ok(leaf.to_vec()),
            }
        }
    }

    #[test]
    fn a_refused_leaf_is_the_leaf_case_with_the_callers_error() {
        let bytes = encode(&CipherText::Map(vec![
            ("a".into(), CipherText::Single(vec![1, 2])),
            ("b".into(), CipherText::EmptyMap(vec![0xBA, 1])),
            ("c".into(), CipherText::Single(vec![0xBA, 2])),
        ]));
        let mut calls = 0;
        assert_eq!(
            decode_ciphertext_with(&bytes, refusing(&mut calls)).err(),
            Some(DecodeError::RefusedLeaf(NotALeaf(1))),
            "the first leaf refused is the one reported"
        );
        assert_eq!(calls, 2, "no leaf is read after the first refusal");
        // `decode_ciphertext` has no leaf function to refuse, so the same
        // bytes decode.
        assert!(decode(&bytes).is_ok());
    }

    /// Byte strings the decoder refuses, one for each of its rules.
    fn malformed() -> Vec<(&'static str, Vec<u8>)> {
        let leaf = |byte: u8| [CT_SINGLE, 2, 0, 0, 0, 0xBA, byte];
        let mut repeated_key = vec![CT_MAP, 2, 0, 0, 0];
        for _ in 0..2 {
            repeated_key.extend_from_slice(&[1, 0, 0, 0, b'k']);
            repeated_key.extend_from_slice(&leaf(1));
        }
        let mut trailing = leaf(1).to_vec();
        trailing.push(0);
        let mut retired = vec![CT_SEQ, 2, 0, 0, 0];
        retired.extend_from_slice(&leaf(1));
        retired.extend_from_slice(&[CT_NONE_RETIRED, 1, 0, 0, 0, 0xAB]);
        let mut unknown = vec![CT_SEQ, 2, 0, 0, 0];
        unknown.extend_from_slice(&leaf(1));
        unknown.extend_from_slice(&[0x09, 1, 0, 0, 0, 0xAB]);
        let mut truncated_count = vec![CT_SEQ, 3, 0, 0, 0];
        truncated_count.extend_from_slice(&leaf(1));
        let mut truncated_leaf = vec![CT_SEQ, 2, 0, 0, 0];
        truncated_leaf.extend_from_slice(&leaf(1));
        truncated_leaf.extend_from_slice(&[CT_SINGLE, 9, 0, 0, 0, 0xAB]);
        let mut not_utf8 = vec![CT_MAP, 2, 0, 0, 0, 1, 0, 0, 0, b'a'];
        not_utf8.extend_from_slice(&leaf(1));
        not_utf8.extend_from_slice(&[1, 0, 0, 0, 0xFF]);
        not_utf8.extend_from_slice(&leaf(2));
        let mut bad_passthrough = vec![CT_SEQ, 2, 0, 0, 0];
        bad_passthrough.extend_from_slice(&leaf(1));
        bad_passthrough.extend_from_slice(&passthrough_node(&[ARRAY, 2, 0, 0, 0, tags::NULL]));
        let mut short_passthrough = vec![CT_SEQ, 2, 0, 0, 0];
        short_passthrough.extend_from_slice(&leaf(1));
        short_passthrough.extend_from_slice(&[CT_PASSTHROUGH, 1, 0, 0, 0]);
        short_passthrough.extend_from_slice(&frame(1).0);
        let mut truncated_term = vec![CT_SEQ, 2, 0, 0, 0];
        truncated_term.extend_from_slice(&leaf(1));
        truncated_term.extend_from_slice(&[CT_TERM, 9, 0, 0, 0, 0xAB]);
        let mut too_deep = Vec::new();
        for _ in 0..=MAX_DEPTH {
            too_deep.extend_from_slice(&[CT_SEQ, 1, 0, 0, 0]);
        }
        too_deep.extend_from_slice(&leaf(1));
        let mut deep_after_leaf = vec![CT_SEQ, 2, 0, 0, 0];
        deep_after_leaf.extend_from_slice(&leaf(1));
        for _ in 0..MAX_DEPTH {
            deep_after_leaf.extend_from_slice(&[CT_SEQ, 1, 0, 0, 0]);
        }
        deep_after_leaf.extend_from_slice(&leaf(2));
        vec![
            ("empty", Vec::new()),
            ("repeated key", repeated_key),
            ("trailing byte", trailing),
            ("retired marker", retired),
            ("unknown kind", unknown),
            ("count past the end", truncated_count),
            ("leaf past the end", truncated_leaf),
            ("key not UTF-8", not_utf8),
            ("malformed passthrough", bad_passthrough),
            ("passthrough length short of its frame", short_passthrough),
            ("term past the end", truncated_term),
            ("too deep", too_deep),
            ("too deep after a leaf", deep_after_leaf),
        ]
    }

    #[test]
    fn malformed_bytes_are_the_malformed_case_even_after_a_refused_leaf() {
        // Each tree's first leaf is one the function refuses, and the fault
        // comes after it. The tree is malformed, so that is the error,
        // whatever the function said of a leaf.
        for (name, bytes) in malformed() {
            let mut calls = 0;
            assert_eq!(
                decode_ciphertext_with(&bytes, refusing(&mut calls)).err(),
                Some(DecodeError::Malformed),
                "{name}"
            );
            assert!(calls <= 1, "{name}: no leaf is read after a refusal");
            let accepting = |leaf: &[u8]| Ok::<_, NotALeaf>(leaf.to_vec());
            assert_eq!(
                decode_ciphertext_with(&bytes, accepting).err(),
                Some(DecodeError::Malformed),
                "{name}"
            );
            assert_eq!(decode(&bytes).err(), Some(CodecError), "{name}");
        }
    }

    #[test]
    fn the_decode_error_says_which_case_and_holds_no_bytes() {
        let malformed: DecodeError<NotALeaf> = DecodeError::Malformed;
        assert_eq!(malformed.to_string(), "malformed ciphertext transport");
        assert!(std::error::Error::source(&malformed).is_none());
        let refused = DecodeError::RefusedLeaf(NotALeaf(7));
        assert_eq!(
            refused.to_string(),
            "the ciphertext transport holds a leaf that its reader refused"
        );
        let source = std::error::Error::source(&refused).expect("the caller's error");
        assert_eq!(source.to_string(), "not a leaf");
        assert_eq!(
            DecodeError::<NotALeaf>::from(CodecError),
            DecodeError::Malformed
        );
    }

    #[test]
    fn the_leaf_writer_shows_no_bytes() {
        let mut out = b"secret".to_vec();
        let writer = LeafWriter {
            out: &mut out,
            remaining: 0,
            overrun: false,
        };
        let shown = format!("{writer:?}");
        assert!(
            !shown.contains("secret") && !shown.contains("115"),
            "the written bytes must not be shown: {shown}"
        );
        assert!(
            shown.contains("remaining: 0") && shown.contains("overrun: false"),
            "the counts are shown: {shown}"
        );
    }

    /// Refused, or decoded and written back as the same bytes. `encode`
    /// panics if the encoder refuses a tree the decoder accepted.
    fn refused_or_canonical(bytes: &[u8]) -> bool {
        match decode(bytes) {
            Ok(ct) => encode(&ct) == bytes,
            Err(_) => true,
        }
    }

    #[quickcheck]
    fn accepted_bytes_re_encode_exactly(bytes: Vec<u8>) -> bool {
        refused_or_canonical(&bytes)
    }

    /// Random bytes rarely get past the first kind byte, so start from a
    /// valid encoding of every node kind and overwrite one byte.
    #[quickcheck]
    fn a_corrupted_encoding_is_refused_or_canonical(at: usize, byte: u8) -> bool {
        let mut bytes = encode(&CipherText::Map(vec![
            ("id".into(), CipherText::Passthrough(frame(2))),
            ("eq".into(), term(&[4; 3])),
            (
                "b".into(),
                CipherText::Sequence(vec![
                    CipherText::Single(leaf(9, 4)),
                    CipherText::EmptySequence(leaf(1, 2)),
                    CipherText::EmptyMap(leaf(2, 3)),
                ]),
            ),
        ]));
        let at = at % bytes.len();
        bytes[at] = byte;
        refused_or_canonical(&bytes)
    }
}
