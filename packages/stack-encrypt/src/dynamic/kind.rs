//! What a plan's declared field type means to the engine.
//!
//! A typed host knows what `34` is: a Rust `u32`, a Go `int64`. A dynamically
//! typed host (JavaScript, PHP, Ruby) does not, and index semantics depend on
//! it: an ORE term of the integer `34` and of the float `34.0` differ, a
//! JavaScript number is a float, and match is defined over text alone. So a
//! plan field may say what its values are, in its `"type"` key.
//!
//! The vocabulary is vitaminc's [`ValueKind`], whose
//! [`name`](ValueKind::name)s (`"uint64"`, `"string"`, …, `"array"`,
//! `"object"`) are frozen wire format;
//! [`Frame::kind`](recipher_aead::frame::Frame::kind) says which kind a
//! value is. Beside it, this module adds two rules:
//!
//! - [`admits`]: which indexes a kind is defined for, so a plan asking for
//!   match on an integer or equality on a boolean is refused when it is
//!   built;
//! - [`read`]: how a value is read as a field's kind, converting a number
//!   only when the conversion is exact.
//!
//! The engine then uses a declared kind three times:
//!
//! - **encrypt** admits only the indexes the kind is defined for (when the
//!   plan is built), and reads each value as the kind (when it runs): a
//!   number of another width or kind is converted when the conversion is
//!   exact, and anything else is refused. So the sealed bytes and the term
//!   bytes are the declared kind's, and no binding is trusted to have tagged
//!   the value right, or has to know the field's type;
//! - **query** reads the query value *as* the field's kind ([`read`]): `34`
//!   against a `uint64` field is the `u64` term, whatever number type the
//!   host handed over, by the same rules as a write;
//! - **decrypt** refuses an opened value of any other kind, so a host with no
//!   types of its own can rely on the declaration for what it gets back (an
//!   integer, not a float; bytes, not a string).
//!
//! Every field with a term output declares its kind; a plan whose indexed
//! field has none is refused when it is built
//! ([`Error::UntypedIndex`], naming the field). A field that only seals, or
//! only carries its value through, may leave it out: no term derives from it.
use recipher_aead::plaintext::{Float, Int, Logical, Physical, Raw, ValueKind};
use recipher_aead::Encrypt;
use zeroize::Zeroize;

use super::term::{OneScalar, Refused};
use recipher_aead::frame::{Frame, OwnedFrame};

use super::{Error, Reason};
use crate::target::IndexSpec;

/// Whether the scheme defines an `index` term for values of `kind`.
///
/// The table [`IndexSpec::defines`] reads for a value, stated over kinds
/// instead, so a plan can be refused when it is built rather than when its
/// first value arrives. The kind is asked through a value of it
/// ([`ValueKind::zero`]): every value of a kind is treated alike by these
/// rules. Equality is vitaminc's: every kind `recipher-normalize` gives an
/// equality domain, which is every integer of every width, both floats, a
/// decimal, a date, a timestamp, text, bytes and a UUID, and not a boolean.
/// The rest are this crate's: match over text alone, and ORE, OPE and block
/// ORE over the integers of 16 bits and wider, both floats, text, a decimal,
/// a date and a timestamp. A
/// boolean and an 8-bit integer have no order term: over so small a domain
/// it would reveal which rows are `true`, or each row's rank among 256
/// values. A composite (`array`, `object`) has no term. Only the index's
/// kind matters: a match index's options do not change what it applies to.
///
/// Bytes and a UUID have no order term: no ordering operator compares
/// them, so no query could use a stored term, and anyone who reads the rows
/// could still compare the terms. So a plan refuses an order index on
/// either, as [`IndexSpec::defines`] gives neither an order term.
///
/// A plan therefore accepts an index on a kind only if one of the
/// index's operators accepts that kind. The typed interface has the same
/// rule: an order index needs [`Orderable`](crate::Orderable), which does
/// not cover bytes or a UUID.
///
/// ```
/// use stack_encrypt::dynamic::{admits, ValueKind};
/// use stack_encrypt::target::IndexSpec;
///
/// assert!(admits(ValueKind::UInt64, &IndexSpec::Equality));
/// assert!(admits(ValueKind::Int16, &IndexSpec::Ore));
/// assert!(admits(ValueKind::Int8, &IndexSpec::Equality));
/// assert!(!admits(ValueKind::Int8, &IndexSpec::Ore));
/// assert!(admits(ValueKind::Date, &IndexSpec::Equality));
/// assert!(admits(ValueKind::Date, &IndexSpec::Ore));
/// assert!(!admits(ValueKind::Bool, &IndexSpec::Equality));
/// assert!(!admits(ValueKind::Bool, &IndexSpec::Ore));
/// assert!(!admits(ValueKind::Object, &IndexSpec::Ore));
/// assert!(admits(ValueKind::Bytes, &IndexSpec::Equality));
/// assert!(!admits(ValueKind::Bytes, &IndexSpec::Ore));
/// assert!(admits(ValueKind::Uuid, &IndexSpec::Equality));
/// assert!(!admits(ValueKind::Uuid, &IndexSpec::Ore));
/// ```
pub fn admits(kind: ValueKind, index: &IndexSpec) -> bool {
    kind.zero()
        .is_some_and(|(ty, scalar)| index.takes(ty, &scalar))
}

/// Why `kind` does not admit `index`, or `None` when it does: the reason a
/// plan that declares the pair is refused with,
/// [`Reason::IndexNotAdmitted`] for every pair [`admits`] refuses.
///
/// ```
/// use stack_encrypt::dynamic::{not_admitted, Reason, ValueKind};
/// use stack_encrypt::target::IndexSpec;
///
/// assert_eq!(not_admitted(ValueKind::Bool, &IndexSpec::Ore), Some(Reason::IndexNotAdmitted));
/// assert_eq!(not_admitted(ValueKind::Timestamp, &IndexSpec::Ope), None);
/// ```
pub fn not_admitted(kind: ValueKind, index: &IndexSpec) -> Option<Reason> {
    if admits(kind, index) {
        return None;
    }
    Some(if matches!(index, IndexSpec::Json(_)) {
        Reason::JsonIndexPending
    } else {
        Reason::IndexNotAdmitted
    })
}

/// Read a value as `kind`: the one conversion a write and a query share.
///
/// A value already of this kind is returned as it is. A number of another
/// width or kind is converted when the conversion is exact: an integer in
/// range, or a float with no fractional part in range, for an integer kind
/// of any width (a JavaScript `34` arrives as a float); an integer or float
/// the target float kind represents exactly, for a float kind; an integer
/// whose magnitude fits 96 bits, for a decimal (at scale 0, so `34` reads as
/// the decimal `34`, which equals `34.00`). A NaN is never converted, in
/// either float direction: it equals nothing, so no conversion of it is
/// exact. A float is never read as a decimal, since most floats have no
/// short decimal form, and nothing converts to or from a date, a timestamp
/// or a UUID. Nothing else converts: a string is never parsed as a number,
/// and a number never becomes a string.
///
/// The value is read as a whole. A scalar is converted to a scalar kind; a
/// container is never converted, and nothing inside one is: an `array`
/// or `object` field takes a container, and its elements are kept as they
/// are, since the field declares no type for them. A `json` field takes
/// its document's text or bytes as they are.
///
/// A converted value is the value the host would have sent at the declared
/// width, so it seals to the same bytes and derives the same terms.
///
/// JavaScript's `undefined` is refused with [`Reason::Undefined`]: a field
/// that declares a type takes a value or a null, and `undefined` is most
/// often a property name spelt wrong. Inside a container it is kept, as
/// any element is.
///
/// The value is any source ([`Encrypt`]): a transport frame a binding was
/// handed, walked in place. What comes back is the value as the field's kind,
/// written into an [`OwnedFrame`] in the engine's value model.
///
/// A record's write runs this conversion on each typed field's value
/// ([`record::encrypt`](super::record::encrypt), [`check_source`](super::record::check_source),
/// [`Planned`](super::Planned)), and a query named by operator runs it on its
/// input ([`query_term`](super::query_term)).
///
/// **[`term`](super::term()) does not call this.** It takes a value and an
/// [`IndexSpec`] and never sees the field's declared kind, so a binding
/// deriving a query term with it for a typed field must call `read` first,
/// with [`FieldPlan::field_type`](super::FieldPlan::field_type). One that
/// skips it hands `Float64(34.0)` to a `uint64` field, derives a float term
/// where the stored one is the `u64` term, and matches nothing, with no
/// error. [`query_term`](super::query_term) does call it, for a non-null
/// input to any operator but a document's: a query named by operator reads
/// its input as the field's kind.
///
/// ```
/// use stack_encrypt::dynamic::{read, frame::OwnedFrame, ValueKind};
///
/// // A JavaScript number is a float; against a `uint64` field it is 34.
/// let value = read(ValueKind::UInt64, 34.0f64)?;
/// assert_eq!(value.frame().kind(), Some(ValueKind::UInt64));
/// assert_eq!(value.frame(), OwnedFrame::of(34u64)?.frame());
/// assert!(read(ValueKind::UInt64, 34.5f64).is_err());
/// // A float past 2^53 - 1 may not be the integer that was written.
/// assert!(read(ValueKind::UInt64, 9_007_199_254_740_992.0f64).is_err());
/// // Against an `int8` field, 34 is the 8-bit integer; 300 does not fit.
/// assert_eq!(read(ValueKind::Int8, 34i64)?.frame().kind(), Some(ValueKind::Int8));
/// assert!(read(ValueKind::Int8, 300i64).is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # A float as an integer
///
/// A float is read as an integer kind only when it is whole and no further
/// from zero than 2^53 - 1. A float holds every integer in that range
/// exactly. Past it, a float holds only some integers, and an integer
/// written as a float is rounded to one of them without an error. In
/// JavaScript, `9007199254740993` is the `number` `9007199254740992`. So a
/// float past the range is refused, whatever the integer kind. Pass such an
/// integer as an integer: a `bigint` in JavaScript.
///
/// # Errors
///
/// [`Error::Source`] with [`Reason::FieldType`] if the value cannot be read
/// as `kind` exactly, or is not in the engine's value model, and with
/// [`Reason::Undefined`] for `undefined`. It names no field: the caller that
/// knows the field names it ([`Error::in_field`]).
pub fn read(kind: ValueKind, value: impl Encrypt) -> Result<OwnedFrame, Error> {
    let value = OwnedFrame::of(value).map_err(|_| Error::bad_source(Reason::FieldType))?;
    Ok(convert(kind, value.frame())?.unwrap_or(value))
}

/// [`read`] over a value already in a frame: `None` when it is of `kind`
/// already, so a caller that owns it keeps it with no copy, or the value
/// converted to `kind`.
///
/// # Errors
///
/// As [`read`].
pub(super) fn convert(kind: ValueKind, value: Frame<'_>) -> Result<Option<OwnedFrame>, Error> {
    if kind.holds(value.kind()) {
        return Ok(None);
    }
    let refused = || Error::bad_source(Reason::FieldType);
    let mut number = value
        .visit(OneScalar::new(
            |ty: Option<Logical>, value: Physical<'_>| match (ty, value) {
                (Some(Logical::Undefined), _) => Err(Some(Error::bad_source(Reason::Undefined))),
                (ty, value) => Number::of(ty, value).ok_or(None),
            },
        ))
        .map_err(|Refused(error)| error.unwrap_or_else(refused))?;
    let int = |int: Int| Raw(None, Physical::Int(int));
    let signed = || number.integer();
    let read = match kind {
        ValueKind::Int8 => signed()
            .and_then(|i| i8::try_from(i).ok())
            .map(|v| int(Int::I8(v))),
        ValueKind::Int16 => signed()
            .and_then(|i| i16::try_from(i).ok())
            .map(|v| int(Int::I16(v))),
        ValueKind::Int32 => signed()
            .and_then(|i| i32::try_from(i).ok())
            .map(|v| int(Int::I32(v))),
        ValueKind::Int64 => signed()
            .and_then(|i| i64::try_from(i).ok())
            .map(|v| int(Int::I64(v))),
        ValueKind::Int128 => signed().map(|v| int(Int::I128(v))),
        ValueKind::UInt8 => signed()
            .and_then(|i| u8::try_from(i).ok())
            .map(|v| int(Int::U8(v))),
        ValueKind::UInt16 => signed()
            .and_then(|i| u16::try_from(i).ok())
            .map(|v| int(Int::U16(v))),
        ValueKind::UInt32 => signed()
            .and_then(|i| u32::try_from(i).ok())
            .map(|v| int(Int::U32(v))),
        ValueKind::UInt64 => signed()
            .and_then(|i| u64::try_from(i).ok())
            .map(|v| int(Int::U64(v))),
        ValueKind::UInt128 => number.unsigned().map(|v| int(Int::U128(v))),
        ValueKind::Float64 => number
            .exact_f64()
            .map(|f| Raw(None, Physical::Float(Float::F64(f)))),
        ValueKind::Float32 => number
            .exact_f32()
            .map(|f| Raw(None, Physical::Float(Float::F32(f)))),
        ValueKind::Decimal => number.whole().map(|i| {
            Raw(
                Some(Logical::Decimal { scale: 0 }),
                Physical::Int(Int::I128(i)),
            )
        }),
        _ => None,
    };
    // The number is plaintext in a `Copy` value. Wipe the copy held here on
    // every path out; the converted value now lives in a wiped frame.
    number.zeroize();
    OwnedFrame::of(read.ok_or_else(refused)?)
        .map(Some)
        .map_err(|_| refused())
}

/// 2^53 - 1: the largest magnitude at which a float holds every integer
/// exactly. JavaScript calls it `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
/// 2^127 as an `f64`, exactly: the first float past `i128::MAX`.
const TWO_127: f64 = 170_141_183_460_469_231_731_687_303_715_884_105_728.0;
/// 2^128 as an `f64`, exactly: the first float past `u128::MAX`.
const TWO_128: f64 = 340_282_366_920_938_463_463_374_607_431_768_211_456.0;

/// A numeric leaf, widened without loss: every integer but a `u128` above
/// `i128::MAX` fits an `i128`, which is `Unsigned`; an `f32` widens to an
/// `f64` exactly.
#[derive(Clone, Copy, Zeroize)]
enum Number {
    Integer(i128),
    Unsigned(u128),
    Float(f64),
}

impl Number {
    /// The number a scalar of the value model is, or `None` for anything
    /// that is not a number. A decimal, date or timestamp is not one.
    fn of(ty: Option<Logical>, value: Physical<'_>) -> Option<Self> {
        Some(match (ty, value) {
            (None, Physical::Int(int)) => match int.to_i128() {
                Some(v) => Number::Integer(v),
                None => Number::Unsigned(int.to_u128()?),
            },
            (None, Physical::Float(Float::F32(v))) => Number::Float(v.into()),
            (None, Physical::Float(Float::F64(v))) => Number::Float(v),
            _ => return None,
        })
    }

    /// The integer this number is exactly, if it is one that fits an
    /// `i128`. A float is one only when it is whole and no further from
    /// zero than [`MAX_SAFE_INTEGER`]: past that, the float may be another
    /// integer, rounded.
    fn integer(self) -> Option<i128> {
        match self {
            Number::Integer(i) => Some(i),
            Number::Unsigned(_) => None,
            Number::Float(f) => safe_integer(f).then_some(f as i128),
        }
    }

    /// The integer this number is exactly, if it is a non-negative one
    /// that fits a `u128`. A float is held to the rule of
    /// [`integer`](Self::integer).
    fn unsigned(self) -> Option<u128> {
        match self {
            Number::Integer(i) => u128::try_from(i).ok(),
            Number::Unsigned(u) => Some(u),
            Number::Float(f) => (safe_integer(f) && f >= 0.0).then_some(f as u128),
        }
    }

    /// The integer this number is, if it is an integer and not a float: a
    /// decimal is read from an integer alone.
    fn whole(self) -> Option<i128> {
        match self {
            Number::Integer(i) => Some(i),
            Number::Unsigned(_) | Number::Float(_) => None,
        }
    }

    /// The `f64` this number is exactly, if it is one: an integer whose
    /// conversion does not round, or a float that is not a NaN. A NaN is
    /// never exact, because it does not equal itself.
    fn exact_f64(self) -> Option<f64> {
        match self {
            Number::Float(f) => (!f.is_nan()).then_some(f),
            Number::Integer(i) => {
                let f = i as f64;
                // `i128::MAX` rounds up to 2^127, which casts back to
                // `i128::MAX` by saturation: the range check refuses it.
                (f < TWO_127 && f as i128 == i).then_some(f)
            }
            Number::Unsigned(u) => {
                let f = u as f64;
                (f < TWO_128 && f as u128 == u).then_some(f)
            }
        }
    }

    /// The `f32` this number is exactly, if it is one. A NaN is refused by
    /// `exact_f64` before it gets here.
    fn exact_f32(self) -> Option<f32> {
        let f = self.exact_f64()?;
        let narrowed = f as f32;
        (f64::from(narrowed) == f).then_some(narrowed)
    }
}

/// Whether `f` is whole and no further from zero than
/// [`MAX_SAFE_INTEGER`]. A NaN and an infinity are not.
fn safe_integer(f: f64) -> bool {
    f.fract() == 0.0 && f.abs() <= MAX_SAFE_INTEGER
}

#[cfg(test)]
mod tests;
