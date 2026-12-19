//! Scalars on the wire: in a sealed leaf, and in a transport frame.
//!
//! Today's tag table ([`tags`]) is read as **shorthand** for a physical kind
//! plus a logical type: `UINT32` is a plain int, `DATE` is `Logical::Date`
//! over an int, and so on. Every existing leaf and frame is therefore still
//! valid, byte for byte.
//!
//! A logical type with no tag of its own travels in the **generic
//! envelope**: [`tags::LOGICAL`], the logical id, the one-byte parameter,
//! then the plain physical scalar. A reader that does not know the id still
//! reads the physical value and keeps the annotation as
//! [`Logical::Unknown`]. There is exactly one encoding per value: an
//! envelope is refused where a shorthand tag exists.
//!
//! The two forms differ in one way: a frame gives text and bytes a `u32`
//! little-endian length, because other nodes follow; a leaf does not,
//! because the sealed plaintext ends where the payload does. The functions
//! here take the [`Form`] so the transport frame and the leaf share one
//! codec and cannot drift.
//!
//! The codec has no dependency on jiff or `rust_decimal`: the `DATE`,
//! `TIMESTAMP` and `DECIMAL` payloads are written from, and read into, the
//! int they are logical types over.
//!
//! Two encodings accepted by `vitaminc-aead-value` 0.5 have no
//! physical-plus-logical form, so this codec does not round-trip them:
//!
//! - A `TIMESTAMP` with nanoseconds of 1,000,000,000 or more is a leap
//!   second, as chrono wrote one. It has no count in any unit and is
//!   refused.
//! - A `DECIMAL` with the sign bit set on a zero mantissa reads as zero,
//!   and zero is always written without the sign.
//!
//! An absent value of a fixed-width type is a **typed null**
//! ([`tags::TYPED_NULL`]), padded to the length of a value of the type so
//! the two cannot be told apart by length once sealed. It is not a scalar:
//! [`write_typed_null`] writes one, [`read_item`] and [`read_leaf_item`]
//! read one, and [`read`] and [`read_leaf`] refuse one, so a reader that
//! does not know about typed nulls fails closed.

pub mod tags;

use crate::plaintext::kinds::{
    timestamp_nanos, FixedType, Float, Int, Logical, Physical, TimeUnit, Width, MAX_DECIMAL_SCALE,
};
use vitaminc_protected::Buffer;

/// Which wire form a scalar is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// A node in a transport frame: text and bytes carry a `u32` length.
    Frame,
    /// A sealed leaf: text and bytes run to the end.
    Leaf,
}

/// Why a scalar could not be written or read.
///
/// `#[non_exhaustive]`, so a reason can be added (for example when
/// [`tags::LOGICAL_LONG`] gets a meaning) without breaking a caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ScalarError {
    /// The value is not a valid value of its logical type.
    #[error("value is not valid for its logical type")]
    Invalid,
    /// Text or bytes longer than a `u32` length (frame form only).
    #[error("text or bytes too long for a u32 length")]
    TooLong,
    /// The bytes are not a well-formed scalar: an unknown tag, a short
    /// payload, invalid UTF-8, trailing bytes in a leaf, or an envelope
    /// where a shorthand tag exists.
    #[error("malformed scalar")]
    Malformed,
}

/// Days from 0001-01-01 (counted as day 1, the "days from CE" of the
/// proleptic Gregorian calendar) to 1970-01-01.
const EPOCH_DAYS_FROM_CE: i32 = 719_163;
const NANOS_PER_SECOND: i128 = 1_000_000_000;
/// rust_decimal's flag word: the sign bit and the scale byte are the only
/// bits that may be set.
const DECIMAL_SIGN: u32 = 1 << 31;
const DECIMAL_SCALE_SHIFT: u32 = 16;
const DECIMAL_SCALE_MASK: u32 = 0xFF << DECIMAL_SCALE_SHIFT;
/// Every flag bit that is neither the sign nor the scale. Written out
/// rather than derived, so it reads as the wire constant it is; a test
/// pins it to the two masks.
const DECIMAL_RESERVED: u32 = 0x7F00_FFFF;

/// Where [`write()`] puts a scalar's bytes: a `Vec<u8>` for a sealed leaf's
/// plaintext, sized up front with [`max_len`] so it never grows, or a
/// [`Buffer`] for a frame, which grows without leaving copies behind.
///
/// It is sealed: a scalar is written only into these two, so the trait is
/// not a way to add a third, and can change without breaking anyone.
pub trait ByteSink: sealed::Sealed {
    /// Append one byte.
    fn push(&mut self, byte: u8);
    /// Append `bytes`.
    fn extend_from_slice(&mut self, bytes: &[u8]);
}

mod sealed {
    use vitaminc_protected::Buffer;

    /// Implemented only here, so [`ByteSink`](super::ByteSink) cannot be
    /// implemented outside this crate.
    pub trait Sealed {}

    impl Sealed for Vec<u8> {}
    impl Sealed for Buffer {}
}

/// A `Vec<u8>` is a sink for one sealed leaf's plaintext. Size it with
/// [`max_len`] before writing, so it never grows, and hold it in a wrapper
/// that wipes it, such as
/// [`Protected`](vitaminc_protected::Protected). A `Vec` that grows frees
/// its old allocation without wiping it, and a `Vec` on its own is not
/// wiped when it is dropped. A debug build checks that every write fits in
/// the room the `Vec` has left.
impl ByteSink for Vec<u8> {
    fn push(&mut self, byte: u8) {
        debug_assert!(
            self.capacity() > self.len(),
            "a Vec sink must be sized with max_len before it is written"
        );
        Vec::push(self, byte);
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        debug_assert!(
            self.capacity() - self.len() >= bytes.len(),
            "a Vec sink must be sized with max_len before it is written"
        );
        Vec::extend_from_slice(self, bytes);
    }
}

impl ByteSink for Buffer {
    fn push(&mut self, byte: u8) {
        Buffer::push(self, byte);
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        Buffer::extend_from_slice(self, bytes);
    }
}

/// Write one scalar in `form` onto `out`. Fails if the value is not valid
/// for its logical type, or (in a frame) too long.
///
/// Compiled once for each `O` and called, never inlined: the frame writers
/// that call it for every scalar measured 10% to 15% slower with its body
/// inlined into them than with a call.
///
/// # Panics
///
/// In a debug build, panics if `out` is a `Vec<u8>` without room for every
/// byte the scalar takes. Size it with [`max_len`] first. A release build
/// does not check, and lets the `Vec` grow, which frees its old allocation
/// without wiping it. A [`Buffer`] needs no sizing: it wipes as it grows.
#[inline(never)]
pub fn write<O: ByteSink>(
    ty: Option<Logical>,
    v: Physical<'_>,
    form: Form,
    out: &mut O,
) -> Result<(), ScalarError> {
    // Check everything that can fail before writing anything, so an error
    // never leaves a dangling tag in `out`.
    if let Physical::Text(s) = v {
        length_prefix(form, s.len())?;
    }
    if let Physical::Bytes(b) = v {
        length_prefix(form, b.len())?;
    }
    let Some(ty) = ty else {
        return write_physical(v, form, out);
    };
    if !ty.admits(&v) {
        return Err(ScalarError::Invalid);
    }
    match (ty, v) {
        (Logical::Undefined, _) => out.push(tags::UNDEFINED),
        (Logical::Date, Physical::Int(days)) => {
            // `admits` checked the range, which is inside i32 with room for
            // the epoch offset.
            let days = i32::try_from(days.to_i128().ok_or(ScalarError::Invalid)?)
                .map_err(|_| ScalarError::Invalid)?;
            let from_ce = days
                .checked_add(EPOCH_DAYS_FROM_CE)
                .ok_or(ScalarError::Invalid)?;
            out.push(tags::DATE);
            out.extend_from_slice(&from_ce.to_le_bytes());
        }
        (Logical::Timestamp(TimeUnit::Nanos), Physical::Int(count)) => {
            let nanos = count.to_i128().ok_or(ScalarError::Invalid)?;
            let seconds = i64::try_from(nanos.div_euclid(NANOS_PER_SECOND))
                .map_err(|_| ScalarError::Invalid)?;
            let sub = nanos.rem_euclid(NANOS_PER_SECOND) as u32;
            out.push(tags::TIMESTAMP);
            out.extend_from_slice(&seconds.to_le_bytes());
            out.extend_from_slice(&sub.to_le_bytes());
        }
        (Logical::Decimal { scale }, Physical::Int(mantissa)) => {
            let mantissa = mantissa.to_i128().ok_or(ScalarError::Invalid)?;
            let mut flags = u32::from(scale) << DECIMAL_SCALE_SHIFT;
            if mantissa < 0 {
                flags |= DECIMAL_SIGN;
            }
            let magnitude = mantissa.unsigned_abs();
            out.push(tags::DECIMAL);
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&(magnitude as u32).to_le_bytes());
            out.extend_from_slice(&((magnitude >> 32) as u32).to_le_bytes());
            out.extend_from_slice(&((magnitude >> 64) as u32).to_le_bytes());
        }
        (ty, v) => {
            let (id, param) = ty.to_wire();
            out.extend_from_slice(&[tags::LOGICAL, id, param]);
            write_physical(v, form, out)?;
        }
    }
    Ok(())
}

/// Write one sealed leaf's plaintext.
///
/// A timestamp is sealed in nanoseconds. A timestamp in any other unit is
/// converted to the same instant in nanoseconds and written under the
/// `TIMESTAMP` tag, so an instant has one leaf whatever unit it arrives in.
/// One outside the range of [`timestamp_nanos`] is refused with
/// [`ScalarError::Invalid`]. A leaf sealed in another unit still reads.
///
/// [`timestamp_nanos`]: crate::plaintext::kinds::timestamp_nanos
///
/// # Examples
///
/// A date, 11,017 days after 1970-01-01, under today's `DATE` tag. The
/// payload is the day count from the common era (0001-01-01 is day 1),
/// little-endian.
///
/// The plaintext goes into a `Vec` sized with [`max_len`], so it never
/// grows and leaves a copy behind, held in a `Protected` so it is wiped
/// when dropped.
///
/// ```
/// use recipher_aead::leaf::{max_len, read_leaf, write_leaf, ScalarError};
/// use recipher_aead::plaintext::{Int, Logical, Physical};
/// use vitaminc_protected::{Controlled, Protected};
///
/// let date = (Some(Logical::Date), Physical::Int(Int::I32(11_017)));
/// let mut out = Protected::new(Vec::with_capacity(max_len(&date.1)));
/// write_leaf(date.0, date.1, out.risky_inner_mut())?;
/// assert_eq!(out.risky_ref(), &[0x12, 0x44, 0x24, 0x0B, 0x00]);
/// assert_eq!(read_leaf(out.risky_ref())?, date);
/// # Ok::<(), ScalarError>(())
/// ```
///
/// # Panics
///
/// In a debug build, panics if `out` has no room for every byte the
/// plaintext takes. Size it with [`max_len`] first. A release build does
/// not check, and lets the `Vec` grow, which frees its old allocation
/// without wiping it.
pub fn write_leaf(
    ty: Option<Logical>,
    v: Physical<'_>,
    out: &mut Vec<u8>,
) -> Result<(), ScalarError> {
    let (ty, v) = sealed_scalar(ty, v)?;
    write(ty, v, Form::Leaf, out)
}

/// A scalar as it is sealed: a timestamp in any unit as the same instant in
/// nanoseconds, every other scalar as it is.
fn sealed_scalar(
    ty: Option<Logical>,
    v: Physical<'_>,
) -> Result<(Option<Logical>, Physical<'_>), ScalarError> {
    match (ty, v) {
        (Some(Logical::Timestamp(unit)), Physical::Int(count)) => {
            let nanos = timestamp_nanos(unit, count).ok_or(ScalarError::Invalid)?;
            Ok((
                Some(Logical::Timestamp(TimeUnit::Nanos)),
                Physical::Int(Int::I128(nanos)),
            ))
        }
        other => Ok(other),
    }
}

/// The type a typed null of `ty` is sealed as: a timestamp in any unit as a
/// nanosecond timestamp, so its null is as long as the leaf a value of it
/// seals to ([`write_leaf`]); every other type as it is.
pub fn sealed_null_type(ty: FixedType) -> FixedType {
    match ty.logical() {
        Some(Logical::Timestamp(_)) => {
            FixedType::new(Some(Logical::Timestamp(TimeUnit::Nanos)), Width::I128).unwrap_or(ty)
        }
        _ => ty,
    }
}

/// Write a typed null of `ty`: [`tags::TYPED_NULL`], the header a value of
/// `ty` starts with, then zeros, to the length a value of `ty` takes. The
/// same bytes in either form, since a fixed-width scalar has no length
/// prefix. Cannot fail: a [`FixedType`] is valid by construction.
///
/// # Examples
///
/// A null date is as long as a date.
///
/// ```
/// use recipher_aead::leaf::{
///     read_leaf_item, typed_null_len, write_typed_null, Item, ScalarError,
/// };
/// use recipher_aead::plaintext::{FixedType, Logical, Width};
/// use recipher_aead::leaf::tags;
/// use vitaminc_protected::{Controlled, Protected};
///
/// let date = FixedType::new(Some(Logical::Date), Width::I32).expect("fixed");
/// let mut out = Protected::new(Vec::with_capacity(typed_null_len(date)));
/// write_typed_null(date, out.risky_inner_mut());
/// assert_eq!(out.risky_ref(), &[tags::TYPED_NULL, tags::DATE, 0, 0, 0]);
/// assert_eq!(read_leaf_item(out.risky_ref())?, Item::TypedNull(date));
/// # Ok::<(), ScalarError>(())
/// ```
pub fn write_typed_null(ty: FixedType, out: &mut Vec<u8>) {
    let (zero, header) = zero_leaf(ty);
    out.push(tags::TYPED_NULL);
    out.extend_from_slice(&zero[..header]);
    // One byte of the value's length went to `TYPED_NULL`. Every payload
    // here is at least one byte, so nothing is lost to the saturation.
    out.resize(out.len() + zero.len().saturating_sub(header + 1), 0);
}

/// The leaf of a zero of `ty`, and how many of its bytes are the header:
/// the tag, or the envelope's `LOGICAL, id, param, tag`. Written by the
/// codec every value goes through, so a typed null cannot drift from the
/// value it stands in for.
fn zero_leaf(ty: FixedType) -> (Vec<u8>, usize) {
    let zero = ty.width().zero();
    let mut leaf = Vec::with_capacity(max_len(&zero));
    // A `FixedType` admits its own zero (a test pins every kind), so this
    // cannot fail.
    let written = write(ty.logical(), zero, Form::Leaf, &mut leaf);
    debug_assert!(written.is_ok(), "{ty:?} refuses its zero");
    let header = if leaf.first() == Some(&tags::LOGICAL) {
        4
    } else {
        1
    };
    let header = header.min(leaf.len());
    (leaf, header)
}

/// The width a plain tag is written for, or `None` for a tag no
/// [`FixedType`] is written with. Bytes are sixteen wide only under a
/// uuid, which [`FixedType::new`] checks.
fn tag_width(tag: u8) -> Option<Width> {
    Some(match tag {
        tags::INT8 => Width::I8,
        tags::INT16 => Width::I16,
        tags::INT32 => Width::I32,
        tags::INT64 => Width::I64,
        tags::INT128 => Width::I128,
        tags::UINT8 => Width::U8,
        tags::UINT16 => Width::U16,
        tags::UINT32 => Width::U32,
        tags::UINT64 => Width::U64,
        tags::UINT128 => Width::U128,
        tags::FLOAT32 => Width::F32,
        tags::FLOAT64 => Width::F64,
        tags::BYTES => Width::Bytes16,
        _ => return None,
    })
}

/// The length of a typed null of `ty`, which is the length of a leaf
/// holding a value of `ty`.
pub fn typed_null_len(ty: FixedType) -> usize {
    zero_leaf(ty).0.len()
}

/// An upper bound on the bytes [`write()`] appends for `v` in either form:
/// an envelope, a tag, a length and the payload. Lets a caller size a
/// `Protected` buffer once rather than let it regrow, since a regrowing
/// `Vec` frees its old allocation without wiping it.
pub fn max_len(v: &Physical<'_>) -> usize {
    const HEADER: usize = 3 + 1 + 4;
    let payload = match v {
        Physical::Text(s) => s.len(),
        Physical::Bytes(b) => b.len(),
        _ => 16,
    };
    HEADER.saturating_add(payload)
}

/// Whether `ty` is written with one of today's tags rather than the
/// envelope.
fn has_shorthand(ty: Logical) -> bool {
    matches!(
        ty,
        Logical::Undefined
            | Logical::Date
            | Logical::Timestamp(TimeUnit::Nanos)
            | Logical::Decimal { .. }
    )
}

/// The `u32` length prefix a text or bytes payload of `len` carries in
/// `form`. A leaf has none: its payload runs to the end of the plaintext.
fn length_prefix(form: Form, len: usize) -> Result<Option<u32>, ScalarError> {
    match form {
        Form::Frame => u32::try_from(len)
            .map(Some)
            .map_err(|_| ScalarError::TooLong),
        Form::Leaf => Ok(None),
    }
}

fn write_physical<O: ByteSink>(
    v: Physical<'_>,
    form: Form,
    out: &mut O,
) -> Result<(), ScalarError> {
    let mut variable = |tag, bytes: &[u8]| {
        out.push(tag);
        if let Some(len) = length_prefix(form, bytes.len())? {
            out.extend_from_slice(&len.to_le_bytes());
        }
        out.extend_from_slice(bytes);
        Ok(())
    };
    match v {
        Physical::Null => out.push(tags::NULL),
        Physical::Bool(false) => out.push(tags::BOOL_FALSE),
        Physical::Bool(true) => out.push(tags::BOOL_TRUE),
        Physical::Int(i) => write_int(i, out),
        Physical::Float(Float::F32(f)) => {
            out.push(tags::FLOAT32);
            out.extend_from_slice(&f.to_bits().to_le_bytes());
        }
        Physical::Float(Float::F64(f)) => {
            out.push(tags::FLOAT64);
            out.extend_from_slice(&f.to_bits().to_le_bytes());
        }
        Physical::Text(s) => variable(tags::STRING, s.as_bytes())?,
        Physical::Bytes(b) => variable(tags::BYTES, b)?,
    }
    Ok(())
}

fn write_int<O: ByteSink>(i: Int, out: &mut O) {
    macro_rules! le {
        ($tag:ident, $v:expr) => {{
            out.push(tags::$tag);
            out.extend_from_slice(&$v.to_le_bytes());
        }};
    }
    match i {
        Int::I8(v) => le!(INT8, v),
        Int::I16(v) => le!(INT16, v),
        Int::I32(v) => le!(INT32, v),
        Int::I64(v) => le!(INT64, v),
        Int::I128(v) => le!(INT128, v),
        Int::U8(v) => le!(UINT8, v),
        Int::U16(v) => le!(UINT16, v),
        Int::U32(v) => le!(UINT32, v),
        Int::U64(v) => le!(UINT64, v),
        Int::U128(v) => le!(UINT128, v),
    }
}

/// One scalar as read from the wire.
pub type Scalar<'a> = (Option<Logical>, Physical<'a>);

/// One leaf or frame scalar node as read from the wire: a scalar, or a
/// typed null.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Item<'a> {
    /// A value, or the plain null.
    Scalar(Option<Logical>, Physical<'a>),
    /// An absent value of a fixed-width type.
    TypedNull(FixedType),
}

/// Read one scalar in `form` from the front of `bytes`, validating it.
/// Returns the scalar and how many bytes it occupied. A typed null is not
/// a scalar and is refused; [`read_item`] reads either.
///
/// # Examples
///
/// In a frame, text carries a length, so the reader stops where the next
/// node starts.
///
/// ```
/// use recipher_aead::leaf::{read, write, Form, ScalarError};
/// use recipher_aead::plaintext::Physical;
/// use recipher_aead::tags;
/// use vitaminc_protected::{Buffer, Controlled};
///
/// let mut frame = Buffer::new();
/// write(None, Physical::Text("hi"), Form::Frame, &mut frame)?;
/// let written = frame.len();
/// frame.push(tags::NULL); // the next node
/// let ((ty, value), used) = read(frame.risky_ref(), Form::Frame)?;
/// assert_eq!((ty, value, used), (None, Physical::Text("hi"), written));
/// # Ok::<(), ScalarError>(())
/// ```
pub fn read(bytes: &[u8], form: Form) -> Result<(Scalar<'_>, usize), ScalarError> {
    let mut c = Cursor { buf: bytes, pos: 0 };
    let scalar = read_at(&mut c, form)?;
    Ok((scalar, c.pos))
}

/// Read one sealed leaf's plaintext, which must be exactly one scalar. A
/// typed null is refused; [`read_leaf_item`] reads either.
pub fn read_leaf(bytes: &[u8]) -> Result<Scalar<'_>, ScalarError> {
    let (scalar, used) = read(bytes, Form::Leaf)?;
    if used != bytes.len() {
        return Err(ScalarError::Malformed);
    }
    Ok(scalar)
}

/// Read one scalar or typed null in `form` from the front of `bytes`,
/// validating it. Returns it and how many bytes it occupied.
pub fn read_item(bytes: &[u8], form: Form) -> Result<(Item<'_>, usize), ScalarError> {
    if bytes.first() == Some(&tags::TYPED_NULL) {
        let mut c = Cursor { buf: bytes, pos: 1 };
        let ty = read_typed_null(&mut c)?;
        return Ok((Item::TypedNull(ty), c.pos));
    }
    let ((ty, v), used) = read(bytes, form)?;
    Ok((Item::Scalar(ty, v), used))
}

/// Read one sealed leaf's plaintext, which must be exactly one scalar or
/// typed null.
pub fn read_leaf_item(bytes: &[u8]) -> Result<Item<'_>, ScalarError> {
    let (item, used) = read_item(bytes, Form::Leaf)?;
    if used != bytes.len() {
        return Err(ScalarError::Malformed);
    }
    Ok(item)
}

/// A typed null after its `TYPED_NULL` tag. Strict, so that every absence
/// has one encoding: the header names a [`FixedType`], and the whole typed
/// null, header and padding, must be byte for byte what
/// [`write_typed_null`] writes for it.
fn read_typed_null(c: &mut Cursor<'_>) -> Result<FixedType, ScalarError> {
    let start = c.pos - 1;
    let (ty, width) = match c.byte()? {
        tags::DATE => (Some(Logical::Date), Width::I32),
        tags::TIMESTAMP => (Some(Logical::Timestamp(TimeUnit::Nanos)), Width::I128),
        tags::DECIMAL => (Some(Logical::Decimal { scale: 0 }), Width::I128),
        tags::LOGICAL => {
            let ty = Logical::from_wire(c.byte()?, c.byte()?).ok_or(ScalarError::Malformed)?;
            let width = tag_width(c.byte()?).ok_or(ScalarError::Malformed)?;
            (Some(ty), width)
        }
        tag => (None, tag_width(tag).ok_or(ScalarError::Malformed)?),
    };
    // A logical type over a physical type it cannot ride on (a uuid over
    // an int, a timestamp over a float) has no typed null.
    let fixed = FixedType::new(ty, width).ok_or(ScalarError::Malformed)?;
    // An envelope where a shorthand tag exists, or padding that is not
    // zero, is not what the writer writes.
    let mut expected = Vec::new();
    write_typed_null(fixed, &mut expected);
    c.pos = start;
    if c.take(expected.len())? != expected {
        return Err(ScalarError::Malformed);
    }
    Ok(fixed)
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Result<u8, ScalarError> {
        let b = *self.buf.get(self.pos).ok_or(ScalarError::Malformed)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ScalarError> {
        let end = self.pos.checked_add(n).ok_or(ScalarError::Malformed)?;
        let s = self.buf.get(self.pos..end).ok_or(ScalarError::Malformed)?;
        self.pos = end;
        Ok(s)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ScalarError> {
        self.take(N)?.try_into().map_err(|_| ScalarError::Malformed)
    }

    fn rest(&mut self) -> &'a [u8] {
        let rest = &self.buf[self.pos..];
        self.pos = self.buf.len();
        rest
    }

    fn variable(&mut self, form: Form) -> Result<&'a [u8], ScalarError> {
        match form {
            Form::Frame => {
                // On a 16-bit target a length above `usize::MAX` cannot
                // fit in any buffer, so it is malformed, not truncated.
                let n = usize::try_from(u32::from_le_bytes(self.fixed()?))
                    .map_err(|_| ScalarError::Malformed)?;
                self.take(n)
            }
            Form::Leaf => Ok(self.rest()),
        }
    }
}

fn read_at<'a>(c: &mut Cursor<'a>, form: Form) -> Result<Scalar<'a>, ScalarError> {
    let tag = c.byte()?;
    if tag == tags::LOGICAL {
        return read_envelope(c, form);
    }
    if let Some(v) = read_physical(tag, c, form)? {
        return Ok((None, v));
    }
    match tag {
        tags::UNDEFINED => Ok((Some(Logical::Undefined), Physical::Null)),
        tags::DATE => read_date(c),
        tags::TIMESTAMP => read_timestamp(c),
        tags::DECIMAL => read_decimal(c),
        _ => Err(ScalarError::Malformed),
    }
}

/// The `0xF3` envelope: a logical type with no shorthand tag, over a
/// physical scalar.
fn read_envelope<'a>(c: &mut Cursor<'a>, form: Form) -> Result<Scalar<'a>, ScalarError> {
    let ty = Logical::from_wire(c.byte()?, c.byte()?).ok_or(ScalarError::Malformed)?;
    let tag = c.byte()?;
    let v = read_physical(tag, c, form)?.ok_or(ScalarError::Malformed)?;
    if has_shorthand(ty) {
        return Err(ScalarError::Malformed);
    }
    if !ty.admits(&v) {
        return Err(ScalarError::Invalid);
    }
    Ok((Some(ty), v))
}

fn read_date<'a>(c: &mut Cursor<'a>) -> Result<Scalar<'a>, ScalarError> {
    let from_ce = i32::from_le_bytes(c.fixed()?);
    let days = from_ce
        .checked_sub(EPOCH_DAYS_FROM_CE)
        .ok_or(ScalarError::Invalid)?;
    let v = Physical::Int(Int::I32(days));
    if !Logical::Date.admits(&v) {
        return Err(ScalarError::Invalid);
    }
    Ok((Some(Logical::Date), v))
}

fn read_timestamp<'a>(c: &mut Cursor<'a>) -> Result<Scalar<'a>, ScalarError> {
    let seconds = i64::from_le_bytes(c.fixed()?);
    let sub = u32::from_le_bytes(c.fixed()?);
    // A leap second (nanos past 999,999,999) has no count.
    if i128::from(sub) >= NANOS_PER_SECOND {
        return Err(ScalarError::Invalid);
    }
    let v = Physical::Int(Int::I128(
        i128::from(seconds) * NANOS_PER_SECOND + i128::from(sub),
    ));
    if !Logical::Timestamp(TimeUnit::Nanos).admits(&v) {
        return Err(ScalarError::Invalid);
    }
    Ok((Some(Logical::Timestamp(TimeUnit::Nanos)), v))
}

fn read_decimal<'a>(c: &mut Cursor<'a>) -> Result<Scalar<'a>, ScalarError> {
    let flags = u32::from_le_bytes(c.fixed()?);
    // The 96-bit magnitude, little-endian `lo`, `mid`, `hi`, widened.
    let mut word = [0u8; 16];
    word[..12].copy_from_slice(&c.fixed::<12>()?);
    let magnitude = i128::from_le_bytes(word);
    if flags & DECIMAL_RESERVED != 0 {
        return Err(ScalarError::Malformed);
    }
    let scale = ((flags & DECIMAL_SCALE_MASK) >> DECIMAL_SCALE_SHIFT) as u8;
    if scale > MAX_DECIMAL_SCALE {
        return Err(ScalarError::Invalid);
    }
    // A negative zero reads as zero: the sign is meaningless and
    // `(scale, mantissa)` has no way to carry it.
    let mantissa = if flags & DECIMAL_SIGN != 0 {
        -magnitude
    } else {
        magnitude
    };
    Ok((
        Some(Logical::Decimal { scale }),
        Physical::Int(Int::I128(mantissa)),
    ))
}

/// `None` for a tag that is not a plain physical scalar.
fn read_physical<'a>(
    tag: u8,
    c: &mut Cursor<'a>,
    form: Form,
) -> Result<Option<Physical<'a>>, ScalarError> {
    if let Some(i) = read_int(tag, c)? {
        return Ok(Some(Physical::Int(i)));
    }
    Ok(Some(match tag {
        tags::NULL => Physical::Null,
        tags::BOOL_FALSE => Physical::Bool(false),
        tags::BOOL_TRUE => Physical::Bool(true),
        // Raw bit patterns, so signalling NaNs survive.
        tags::FLOAT32 => {
            Physical::Float(Float::F32(f32::from_bits(u32::from_le_bytes(c.fixed()?))))
        }
        tags::FLOAT64 => {
            Physical::Float(Float::F64(f64::from_bits(u64::from_le_bytes(c.fixed()?))))
        }
        tags::STRING => Physical::Text(
            core::str::from_utf8(c.variable(form)?).map_err(|_| ScalarError::Malformed)?,
        ),
        tags::BYTES => Physical::Bytes(c.variable(form)?),
        _ => return Ok(None),
    }))
}

/// `None` for a tag that is not an int.
fn read_int(tag: u8, c: &mut Cursor<'_>) -> Result<Option<Int>, ScalarError> {
    Ok(Some(match tag {
        tags::INT8 => Int::I8(i8::from_le_bytes(c.fixed()?)),
        tags::INT16 => Int::I16(i16::from_le_bytes(c.fixed()?)),
        tags::INT32 => Int::I32(i32::from_le_bytes(c.fixed()?)),
        tags::INT64 => Int::I64(i64::from_le_bytes(c.fixed()?)),
        tags::INT128 => Int::I128(i128::from_le_bytes(c.fixed()?)),
        tags::UINT8 => Int::U8(u8::from_le_bytes(c.fixed()?)),
        tags::UINT16 => Int::U16(u16::from_le_bytes(c.fixed()?)),
        tags::UINT32 => Int::U32(u32::from_le_bytes(c.fixed()?)),
        tags::UINT64 => Int::U64(u64::from_le_bytes(c.fixed()?)),
        tags::UINT128 => Int::U128(u128::from_le_bytes(c.fixed()?)),
        _ => return Ok(None),
    }))
}

#[cfg(test)]
mod tests;
