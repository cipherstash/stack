//! A context read from a binding's frame. See [`context`](context()).

use std::borrow::Cow;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, SeqAccess, Unexpected, Visitor};
use serde::Deserialize;

use recipher_aead::frame::{Frame, OwnedFrame};
use recipher_aead::plaintext::{Encrypt, Logical, Physical};

use super::label::IntoLabel;
use super::term::OneScalar;
use super::{Error, Reason};
use crate::{ContextPiece, Label, LabelError, NonEmpty};

/// A context arrives from a binding as a frame and becomes a
/// [`ContextPiece`] tree: vitaminc's runtime form of a context, and the
/// *identity* of one. vitaminc's law (pinned there by quickcheck over every
/// built-in context type) is that a context's two derivations each equal the
/// same derivation of its parts view:
///
/// ```text
/// x.into_aad()         == x.into_context().into_aad()
/// x.into_prf_context() == x.into_context().into_prf_context()
/// ```
///
/// So a `#[derive(EncryptTarget)]` row sealed with
/// `encrypt_into_with_context(row, 7u64)`, which binds each field under
/// `(("users", "age"), 7u64)` — the inferred pair, extended — and a binding
/// that spells the same context as `[["users", "age"], 7u64]` agree byte for
/// byte on
/// the AAD (the ciphertext binding and the ZeroKMS descriptor rendered from
/// its parts) *and* on the PRF context (the index terms' domain separation).
/// Nothing is re-derived here: the tree is handed to vitaminc's own impls.
///
/// # Shape
///
/// ```text
/// context := <string> | <bytes> | <i32> | <i64> | <u32> | <u64> | [ context, ... ]
/// ```
///
/// A bare string is one text part. An array is a list, and may nest as deep
/// as the transport frame allows
/// ([`MAX_DEPTH`](recipher_aead::frame::MAX_DEPTH) levels, counted
/// from the root of the frame); a deeper frame is refused before it is
/// read. Text and bytes with the same content are distinct contexts (UTF-8
/// versus bytes typed leaves) — the same distinction the Rust types make.
/// An integer's width is part of its identity, so it is read at the width
/// the frame carries, and only the four widths above are contexts.
/// Booleans, floats, null, objects, other integer widths, a scalar with a
/// logical type and passthroughs are not contexts.
///
/// # Which Rust contexts a list spells
///
/// * `["users", "age"]` is `nonempty!("users").with("age")`: a two-element
///   list is the pair. That is how a table and a column are spelled: two
///   parts, rendered `users/age` in the descriptor, never a joined string.
/// * `NonEmpty::with` nests to the **left**: `nonempty!("a").with(7u64)
///   .with("eu")` is `(("a", 7u64), "eu")`, spelled `[["a", 7u64], "eu"]`.
///   A flat three-element list is a different context (a three-part PAE)
///   that no `.with()` chain produces.
/// * `[x]` is `Some(x)` and `[]` is `None`, on both derivations. A
///   one-element list is *not* the bare part: it is PAE-framed, the bare
///   part is not.
///
/// # Emptiness
///
/// [`context`](context()) returns a [`NonEmpty`], proven once here by
/// vitaminc's own rule for the tree: an empty string or byte string is
/// empty, an integer never is, and a list is empty when every part is (so
/// `[]` and `[""]` are, `["", 7]` is not) — the rule its `Option` and tuple
/// impls follow.
///
/// # Examples
///
/// The list a binding spells and the tuple a Rust caller writes are one
/// context:
///
/// ```
/// use stack_encrypt::dynamic::context;
/// use stack_encrypt::{nonempty, AsProtectedRef, IntoAad};
///
/// // `[["users", "age"], 7u64]`, as a binding writes it.
/// let frame = recipher_frame::serde::to_vec(&(("users", "age"), 7u64))?;
/// let parsed = context(frame.as_protected_ref())?;
/// let typed = nonempty!("users").with("age").with(7u64);
/// assert_eq!(
///     parsed.into_inner().into_aad().as_bytes(),
///     typed.into_aad().as_bytes()
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// [`Error::Context`] for anything outside the shape above
/// ([`Reason::ContextKind`]), including bytes that are not one frame, and
/// for a context that renders empty ([`Reason::EmptyContext`]). It names no
/// field: the caller that knows the field names it ([`Error::in_field`]).
pub fn context(
    frame: vitaminc_protected::ProtectedRef<'_, [u8]>,
) -> Result<NonEmpty<ContextPiece<'static>>, Error> {
    let Context(piece) = recipher_frame::serde::from_slice(frame.risky_ref())
        .map_err(|_| Error::bad_context(Reason::ContextKind))?;
    non_empty(piece)
}

/// A context tree, proven non-empty by vitaminc's rule.
pub(super) fn non_empty(
    piece: ContextPiece<'static>,
) -> Result<NonEmpty<ContextPiece<'static>>, Error> {
    NonEmpty::new(piece).map_err(|_| Error::bad_context(Reason::EmptyContext))
}

/// One context as serde reads it from a frame (see [`context`](context())).
/// A visitor rather than a derive: an untagged enum would buffer the value
/// through serde's own content type, which lets a text variant take bytes,
/// and would read an integer at whichever variant's width it fits first.
///
/// The reader takes an integer of 32 or 64 bits only. The data form of a
/// declaration reads every width with [`ContextReader`] and
/// [`Widths::Every`].
pub(super) struct Context(pub(super) ContextPiece<'static>);

impl<'de> Deserialize<'de> for Context {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        ContextReader(Widths::ThirtyTwoAndSixtyFour)
            .deserialize(d)
            .map(Context)
    }
}

/// The widths of an integer that a [`ContextReader`] takes.
#[derive(Clone, Copy)]
pub(super) enum Widths {
    /// 32 and 64 bits. The context of a dynamic call and the older plan
    /// take these widths.
    ThirtyTwoAndSixtyFour,
    /// 8, 16, 32, 64, and 128 bits. The value of a partition or a bind in
    /// the data form of a declaration takes these widths.
    Every,
}

/// Reads one context, and each context in a list, with the integers of
/// its [`Widths`].
#[derive(Clone, Copy)]
pub(super) struct ContextReader(pub(super) Widths);

impl ContextReader {
    /// Whether this reader takes an integer of 8, 16, or 128 bits.
    fn takes_every_width(self) -> bool {
        matches!(self.0, Widths::Every)
    }
}

impl<'de> DeserializeSeed<'de> for ContextReader {
    type Value = ContextPiece<'static>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ContextReader {
    type Value = ContextPiece<'static>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Widths::ThirtyTwoAndSixtyFour => f.write_str(
                "a context: a string, bytes, an i32, i64, u32 or u64, or a list of contexts",
            ),
            Widths::Every => f.write_str(
                "a context: a string, bytes, an integer of 8, 16, 32, 64, or 128 bits, \
                 or a list of contexts",
            ),
        }
    }

    fn visit_str<E>(self, text: &str) -> Result<Self::Value, E> {
        Ok(ContextPiece::Text(Cow::Owned(text.to_owned())))
    }

    fn visit_bytes<E>(self, bytes: &[u8]) -> Result<Self::Value, E> {
        Ok(ContextPiece::Bytes(Cow::Owned(bytes.to_vec())))
    }

    fn visit_i32<E>(self, v: i32) -> Result<Self::Value, E> {
        Ok(ContextPiece::I32(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(ContextPiece::I64(v))
    }

    fn visit_u32<E>(self, v: u32) -> Result<Self::Value, E> {
        Ok(ContextPiece::U32(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(ContextPiece::U64(v))
    }

    // serde forwards the narrow widths to the 64-bit methods by default,
    // which would read a `u8` as a `u64` context: a different identity.
    // So each narrow width is read at its own width, or refused.
    fn visit_i8<E: de::Error>(self, v: i8) -> Result<Self::Value, E> {
        if self.takes_every_width() {
            return Ok(ContextPiece::I8(v));
        }
        Err(E::invalid_type(Unexpected::Signed(v.into()), &self))
    }

    fn visit_i16<E: de::Error>(self, v: i16) -> Result<Self::Value, E> {
        if self.takes_every_width() {
            return Ok(ContextPiece::I16(v));
        }
        Err(E::invalid_type(Unexpected::Signed(v.into()), &self))
    }

    fn visit_u8<E: de::Error>(self, v: u8) -> Result<Self::Value, E> {
        if self.takes_every_width() {
            return Ok(ContextPiece::U8(v));
        }
        Err(E::invalid_type(Unexpected::Unsigned(v.into()), &self))
    }

    fn visit_u16<E: de::Error>(self, v: u16) -> Result<Self::Value, E> {
        if self.takes_every_width() {
            return Ok(ContextPiece::U16(v));
        }
        Err(E::invalid_type(Unexpected::Unsigned(v.into()), &self))
    }

    // serde refuses 128 bits by default. The older reader gives the
    // message of serde.
    fn visit_i128<E: de::Error>(self, v: i128) -> Result<Self::Value, E> {
        if self.takes_every_width() {
            return Ok(ContextPiece::I128(v));
        }
        let found = format!("integer `{v}` as i128");
        Err(E::invalid_type(Unexpected::Other(&found), &self))
    }

    fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
        if self.takes_every_width() {
            return Ok(ContextPiece::U128(v));
        }
        let found = format!("integer `{v}` as u128");
        Err(E::invalid_type(Unexpected::Other(&found), &self))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut parts = Vec::with_capacity(reserved(seq.size_hint()));
        while let Some(part) = seq.next_element_seed(self)? {
            parts.push(part);
        }
        Ok(ContextPiece::List(parts))
    }
}

/// How many elements to reserve room for before reading a list or an
/// object a control frame declares `hint` of. The hint is the count the frame
/// declares, which nothing has checked against the bytes that follow: a few
/// bytes can declare four billion elements, which would abort the guest on
/// allocation. So at most [`RESERVED`] are reserved, and a longer list grows as
/// it is read.
pub(super) fn reserved(hint: Option<usize>) -> usize {
    hint.unwrap_or(0).min(RESERVED)
}

/// The most elements [`reserved`] reserves room for: more than a context or
/// a plan holds in practice.
const RESERVED: usize = 64;

/// A view of a context tree that borrows its text and bytes, so a context
/// parsed and proven once can be handed to every output of every row without
/// copying the payloads. Integers are copied (they are the payload); the
/// list spine is rebuilt, which is the cost of a tree of `Cow`s rather than
/// a tree of references.
///
/// [`ContextPiece`] is `#[non_exhaustive]`, so a variant this crate does not
/// know is cloned whole rather than refused: the view must be the same
/// context, and a clone is.
pub fn borrowed<'b>(piece: &'b ContextPiece<'_>) -> ContextPiece<'b> {
    match piece {
        ContextPiece::Text(text) => ContextPiece::Text(Cow::Borrowed(text.as_ref())),
        ContextPiece::Bytes(bytes) => ContextPiece::Bytes(Cow::Borrowed(bytes.as_ref())),
        ContextPiece::U8(v) => ContextPiece::U8(*v),
        ContextPiece::U16(v) => ContextPiece::U16(*v),
        ContextPiece::U32(v) => ContextPiece::U32(*v),
        ContextPiece::U64(v) => ContextPiece::U64(*v),
        ContextPiece::U128(v) => ContextPiece::U128(*v),
        ContextPiece::I8(v) => ContextPiece::I8(*v),
        ContextPiece::I16(v) => ContextPiece::I16(*v),
        ContextPiece::I32(v) => ContextPiece::I32(*v),
        ContextPiece::I64(v) => ContextPiece::I64(*v),
        ContextPiece::I128(v) => ContextPiece::I128(*v),
        ContextPiece::Encoded(bytes) => ContextPiece::Encoded(Cow::Borrowed(bytes.as_ref())),
        ContextPiece::List(parts) => ContextPiece::List(parts.iter().map(borrowed).collect()),
        other => other.clone().into_owned(),
    }
}

/// A text value read as a plan's context: what a data plan's
/// `"context_field"` holds (`"tenants/acme"`), parsed as a label
/// ([`Label::parse`]). Anything else is [`LabelError::NotText`]. The frame
/// is read in place: a record's context field is read once per sealed
/// field, and nothing is copied for it.
impl IntoLabel for Frame<'_> {
    fn into_label(self) -> Result<Label, LabelError> {
        self.visit(OneScalar::new(
            |ty: Option<Logical>, value: Physical<'_>| match (ty, value) {
                (None, Physical::Text(text)) => Ok(Label::parse(text)),
                _ => Err(None),
            },
        ))
        .unwrap_or(Err(LabelError::NotText))
    }
}

/// An owned frame's text, read as [`Frame`]'s is.
impl IntoLabel for &OwnedFrame {
    fn into_label(self) -> Result<Label, LabelError> {
        self.frame().into_label()
    }
}

#[cfg(test)]
mod tests;
