//! Finds the kind of a value for an input error, without copying the value.
//!
//! An input error names the kind of value that the caller passed, as a
//! [`Found`]. This module reads that kind from three places:
//!
//! - A scalar, as a record source describes it ([`Found::scalar`]).
//! - A frame ([`Found::of_frame`]). A frame is the binary encoding of one
//!   value.
//! - One entry of a frame that is an object ([`Found::of_entry`]).
//!
//! The module also lists the keys of a frame that is an object
//! ([`object_keys`]).
//!
//! The code reads each value through the [`Sink`] trait. A value describes
//! itself by calling the methods of a `Sink`. This module has three sinks,
//! and each one reads a fact for an error:
//!
//! - [`FoundReader`] reads the kind of a value.
//! - [`FoundKeysReader`] reads the keys of an object.
//! - [`FoundFieldReader`] reads the kind of one field of an object.
//!
//! None of the three copies any part of a value.

use std::cell::{Cell, RefCell};

use recipher_aead::decrypt::Either;
use recipher_aead::frame::{Frame, FrameWriteError};
use recipher_aead::plaintext::{
    Discard, Encrypt as _, FixedType, Logical, MapSink, Physical, Sink, TakesMap, TakesNull,
    TakesPassthrough, TakesScalar, TakesSeq, ValueKind,
};

use crate::error::refusal::Found;

impl Found {
    /// The kind of a scalar, from the logical type and the physical value
    /// that the scalar reports.
    ///
    /// The result is the scalar's [`ValueKind`], [`Found::Undefined`], or
    /// [`Found::Unknown`] for a logical type that this build does not
    /// define. A logical type can come with a physical value that the type
    /// does not allow, such as a date with a string value. The result is
    /// then the kind of the physical value, such as a null, a string, or an
    /// int32.
    pub(crate) fn scalar(logical: Option<Logical>, value: &Physical<'_>) -> Self {
        if let Some(kind) = ValueKind::of(logical, value) {
            return Self::Kind(kind);
        }
        match logical {
            Some(Logical::Undefined) => Self::Undefined,
            Some(Logical::Unknown(_)) => Self::Unknown,
            _ => ValueKind::of(None, value).map_or(Self::Null, Self::Kind),
        }
    }

    /// The kind of the value in a frame. Reads only the first node of the
    /// frame.
    pub(crate) fn of_frame(frame: Frame<'_>) -> Self {
        if let Some(kind) = frame.kind() {
            return Self::Kind(kind);
        }
        if frame.is_null() {
            return Self::Null;
        }
        // The frame is a passthrough, `undefined`, or a scalar of a logical
        // type that this build does not define. `FoundReader` records the
        // kind of the first node. For a passthrough, the frame also walks
        // the subtree, into a sink that stores nothing. A frame that is an
        // object returned above, so the list of keys stays empty here.
        let found = Cell::new(None);
        let keys = RefCell::new(Vec::new());
        let _ = frame.visit(FoundReader {
            found: &found,
            keys: &keys,
        });
        found.get().unwrap_or(Self::Unknown)
    }

    /// The kind of the value under `key` in a frame that is an object.
    ///
    /// When that value is an object too, the result also lists its keys, in
    /// order. For a value of any other kind, the list of keys is empty.
    ///
    /// Returns `None` when the frame is not an object, or has no entry
    /// under `key`.
    pub(crate) fn of_entry(frame: Frame<'_>, key: &str) -> Option<(Self, Vec<String>)> {
        let found = Cell::new(None);
        let keys = RefCell::new(Vec::new());
        let _ = frame.visit(FoundFieldReader {
            key,
            found: &found,
            keys: &keys,
        });
        found.get().map(|found| (found, keys.into_inner()))
    }
}

/// The keys of a frame that is an object, in order. Returns `None` when
/// the frame is not an object.
///
/// The function reads the frame with [`FoundReader`], and not with the
/// serde frame reader. The serde frame reader returns an error at a value
/// that it does not read. An example is a typed null: a null that records a
/// type. `FoundReader` reads every value, so the function returns every key.
pub(crate) fn object_keys(frame: Frame<'_>) -> Option<Vec<String>> {
    let found = Cell::new(None);
    let keys = RefCell::new(Vec::new());
    let _ = frame.visit(FoundReader {
        found: &found,
        keys: &keys,
    });
    (found.get() == Some(Found::Kind(ValueKind::Object))).then(|| keys.into_inner())
}

/// Reads the kind of a value, for an error.
///
/// A value describes itself by calling the methods of a [`Sink`]. This
/// reader is the sink that the value calls. The reader stores two facts
/// and copies no part of the value:
///
/// - the kind of the value, in `found`;
/// - the keys of the value, in `keys`, when the value is an object.
///
/// The value still describes every node inside a list, an object, or a
/// passthrough. The reader stores nothing about a node there.
struct FoundReader<'c> {
    found: &'c Cell<Option<Found>>,
    keys: &'c RefCell<Vec<String>>,
}

impl FoundReader<'_> {
    fn record(&self, found: Found) {
        self.found.set(Some(found));
    }
}

impl Sink for FoundReader<'_> {
    type Ok = ();
    type Error = FrameWriteError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl TakesScalar for FoundReader<'_> {
    fn scalar(self, logical: Option<Logical>, value: Physical<'_>) -> Result<(), FrameWriteError> {
        self.record(Found::scalar(logical, &value));
        Ok(())
    }
}

impl TakesNull for FoundReader<'_> {
    fn null(self) -> Result<(), FrameWriteError> {
        self.scalar(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<(), FrameWriteError> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<(), FrameWriteError> {
        self.record(Found::Null);
        Ok(())
    }
}

impl TakesSeq for FoundReader<'_> {
    type Seq = Discard<FrameWriteError>;

    fn seq(self, _: Option<usize>) -> Result<Self::Seq, FrameWriteError> {
        self.record(Found::Kind(ValueKind::Array));
        Ok(Discard::new())
    }
}

impl<'c> TakesMap for FoundReader<'c> {
    type Map = FoundKeysReader<'c>;

    fn map(self, _: Option<usize>) -> Result<FoundKeysReader<'c>, FrameWriteError> {
        self.record(Found::Kind(ValueKind::Object));
        Ok(FoundKeysReader { keys: self.keys })
    }
}

impl TakesPassthrough for FoundReader<'_> {
    type Passthrough = Discard<FrameWriteError>;

    fn passthrough(self) -> Result<Self::Passthrough, FrameWriteError> {
        self.record(Found::Passthrough);
        Ok(Discard::new())
    }
}

/// Reads the keys of an object, for an error.
///
/// The reader adds each key to `keys`, in order. The value of each entry
/// goes to a [`Discard`]. A `Discard` stores nothing.
struct FoundKeysReader<'c> {
    keys: &'c RefCell<Vec<String>>,
}

impl MapSink for FoundKeysReader<'_> {
    type Ok = ();
    type Error = FrameWriteError;
    type Entry<'e>
        = Discard<FrameWriteError>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, FrameWriteError> {
        self.keys.borrow_mut().push(key.to_owned());
        Ok(Discard::new())
    }

    fn end(self) -> Result<(), FrameWriteError> {
        Ok(())
    }
}

/// Reads the kind of one field of an object, for an error. The field is
/// the entry under `key`.
///
/// The reader stores the kind of that field's value in `found`. When that
/// value is an object, the reader stores its keys in `keys`. Every other
/// entry goes to a [`Discard`]. A `Discard` stores nothing.
///
/// A value that is not an object has no field, so the reader stores
/// nothing for it.
struct FoundFieldReader<'k, 'c> {
    key: &'k str,
    found: &'c Cell<Option<Found>>,
    keys: &'c RefCell<Vec<String>>,
}

impl Sink for FoundFieldReader<'_, '_> {
    type Ok = ();
    type Error = FrameWriteError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl TakesScalar for FoundFieldReader<'_, '_> {
    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), FrameWriteError> {
        Ok(())
    }
}

impl TakesNull for FoundFieldReader<'_, '_> {
    fn null(self) -> Result<(), FrameWriteError> {
        self.scalar(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<(), FrameWriteError> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<(), FrameWriteError> {
        Ok(())
    }
}

impl TakesSeq for FoundFieldReader<'_, '_> {
    type Seq = Discard<FrameWriteError>;

    fn seq(self, _: Option<usize>) -> Result<Self::Seq, FrameWriteError> {
        Ok(Discard::new())
    }
}

impl<'k, 'c> TakesMap for FoundFieldReader<'k, 'c> {
    type Map = FoundFieldReader<'k, 'c>;

    fn map(self, _: Option<usize>) -> Result<Self, FrameWriteError> {
        Ok(self)
    }
}

impl TakesPassthrough for FoundFieldReader<'_, '_> {
    type Passthrough = Discard<FrameWriteError>;

    fn passthrough(self) -> Result<Self::Passthrough, FrameWriteError> {
        Ok(Discard::new())
    }
}

impl<'c> MapSink for FoundFieldReader<'_, 'c> {
    type Ok = ();
    type Error = FrameWriteError;
    type Entry<'e>
        = Either<FoundReader<'c>, Discard<FrameWriteError>>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, FrameWriteError> {
        if key == self.key {
            Ok(Either::Left(FoundReader {
                found: self.found,
                keys: self.keys,
            }))
        } else {
            Ok(Either::Right(Discard::new()))
        }
    }

    fn end(self) -> Result<(), FrameWriteError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use recipher_aead::plaintext::Int;

    /// [`Found::scalar`] returns the kind of a scalar, `Undefined`, or
    /// `Unknown` for a logical type that this build does not define. For a
    /// known logical type with a physical value that the type does not
    /// allow, the result is the kind of the physical value. The result is
    /// never `Unknown`.
    #[test]
    fn a_scalar_is_named_by_what_it_is() {
        let unknown = Logical::from_wire(200, 0).expect("an unknown logical type");
        for (logical, value, want) in [
            (None, Physical::Null, Found::Null),
            (None, Physical::Text("x"), Found::Kind(ValueKind::String)),
            (
                Some(Logical::Date),
                Physical::Int(Int::I32(1)),
                Found::Kind(ValueKind::Date),
            ),
            (Some(Logical::Undefined), Physical::Null, Found::Undefined),
            (Some(unknown), Physical::Int(Int::U32(1)), Found::Unknown),
            (Some(Logical::Date), Physical::Null, Found::Null),
            (
                Some(Logical::Date),
                Physical::Text("x"),
                Found::Kind(ValueKind::String),
            ),
            (
                Some(Logical::Uuid),
                Physical::Int(Int::I64(1)),
                Found::Kind(ValueKind::Int64),
            ),
        ] {
            assert_eq!(
                Found::scalar(logical, &value),
                want,
                "{logical:?} over {value:?}"
            );
        }
    }
}
