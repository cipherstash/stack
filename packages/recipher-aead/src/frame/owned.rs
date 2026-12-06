//! [`OwnedFrame`]: a [`Buffer`] that holds exactly one frame.

use vitaminc_protected::{Buffer, Controlled, OpaqueDebug};
use zeroize::Zeroize;

use super::{to_frame, Container, Frame, FrameError, FrameWriteError, FrameWriter, ARRAY, OBJECT};
use crate::decrypt::{DecodeError, Decrypt, TakesScalar};
use crate::leaf::tags;
use crate::leaf::{self, typed_null_len};
use crate::plaintext::{
    Encrypt, EncryptRef, FixedType, Logical, MapSink, Physical, SeqSink, Sink, SourceError,
};

/// One value as a transport frame, in a [`Buffer`] of its own: a value
/// kept past the call that wrote it, and what a ciphertext opens into.
///
/// The buffer holds exactly one frame that [`Frame::parse`] accepted, so
/// [`frame`](Self::frame) lends it without a check and without a copy. The
/// buffer is wiped when it drops, and wipes each allocation it outgrows
/// while it is written.
///
/// A value only read within one call does not need one: read it as a
/// [`Frame`] borrowed from wherever its bytes are. Every reader of a frame
/// reads a `Frame`. An `OwnedFrame` is for a value that must outlive its
/// bytes' owner, such as a decrypted field or a value an async call holds.
///
/// - Make one from any source with [`of`](Self::of), from a [`Buffer`] a
///   [`FrameWriter`] filled with [`from_buffer`](Self::from_buffer), or as a
///   [`null`](Self::null) or a [`typed_null`](Self::typed_null).
/// - It is a source ([`Encrypt`]): walking it into a sink seals, indexes or
///   writes the value, reading the bytes in place.
/// - It is a decrypt target ([`Decrypt`]): a ciphertext opens straight
///   into one buffer, with no value tree in between and no copy per child.
/// - [`into_buffer`](Self::into_buffer) hands the bytes back, still in the
///   `Buffer` that wipes them.
///
/// `Debug` names the type and masks the bytes, which are plaintext. It has
/// no `==`: compare two frames with [`Frame`]'s, in constant time.
///
/// ```
/// use recipher_aead::{OwnedFrame, ValueKind};
///
/// let frame = OwnedFrame::of("alice")?;
/// assert_eq!(frame.frame().kind(), Some(ValueKind::String));
///
/// // The same value, written into a buffer and moved in without a copy.
/// let moved = OwnedFrame::from_buffer(recipher_aead::to_frame("alice")?)?;
/// assert_eq!(moved.frame(), frame.frame());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(OpaqueDebug)]
pub struct OwnedFrame(Buffer);

impl OwnedFrame {
    /// The frame of any source, as [`to_frame`] writes it: a typed null is
    /// written as a plain null.
    ///
    /// # Errors
    ///
    /// As [`to_frame`]: [`FrameWriteError::Invalid`] for a scalar its
    /// logical type does not admit ([`Logical::admits`]), and the other
    /// [`FrameWriteError`]s for a value deeper or longer than a frame allows,
    /// a map that repeats a key, or a source that fails.
    pub fn of<P: Encrypt>(value: P) -> Result<Self, FrameWriteError> {
        to_frame(value).map(Self)
    }

    /// The frame a [`FrameWriter`] wrote into `buffer`, moved in without a
    /// copy. The bytes are kept as they are, a typed null included.
    ///
    /// # Errors
    ///
    /// [`FrameError`] when the buffer does not hold exactly one well-formed
    /// frame ([`Frame::parse`]), such as one a writer left unfinished after
    /// an error. The buffer is dropped, which wipes it.
    pub fn from_buffer(buffer: Buffer) -> Result<Self, FrameError> {
        Frame::parse(buffer.risky_ref())?;
        Ok(Self(buffer))
    }

    /// The plain null.
    pub fn null() -> Self {
        let mut buffer = Buffer::new();
        buffer.push(tags::NULL);
        Self(buffer)
    }

    /// A typed null of `ty`: a null that says what it stands in for. Walked
    /// into the encrypting sink, it is sealed padded to the length of a
    /// value of `ty` (see [`Sink::typed_null`]); any other sink sees a
    /// null. A [`FrameWriter`] writes a plain null for one, so this is how
    /// an owned frame comes to hold one.
    pub fn typed_null(ty: FixedType) -> Self {
        // The bytes are a type's tags and zeros, and no plaintext.
        let mut leaf = Vec::with_capacity(typed_null_len(ty));
        leaf::write_typed_null(ty, &mut leaf);
        let mut buffer = Buffer::new();
        buffer.extend_from_slice(&leaf);
        Self(buffer)
    }

    /// The frame, borrowed: what every reader of a frame takes.
    pub fn frame(&self) -> Frame<'_> {
        Frame {
            bytes: self.0.risky_ref(),
        }
    }

    /// The frame's bytes, in the [`Buffer`] that wipes them.
    pub fn into_buffer(self) -> Buffer {
        self.0
    }
}

/// Walks the frame in place: no scalar leaves the buffer except to go
/// straight to the sink.
impl Encrypt for &OwnedFrame {
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.frame().visit(sink)
    }
}

/// Walks the frame, then drops it, which wipes it.
impl Encrypt for OwnedFrame {
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.frame().visit(sink)
    }
}

/// What a ciphertext opens into: the opened value written straight into
/// one buffer.
impl Decrypt for OwnedFrame {
    type Sink = OwnedFrameSink;
    fn sink() -> OwnedFrameSink {
        OwnedFrameSink(())
    }
}

/// Wipes the bytes and leaves the plain null, the frame a buffer of no
/// value holds: an `OwnedFrame` always holds one frame, so a zeroized one
/// reads, walks and seals as a null.
impl Zeroize for OwnedFrame {
    fn zeroize(&mut self) {
        self.0.zeroize();
        self.0.push(tags::NULL);
    }
}

/// A frame writer's refusal, as a decrypt target reports it. A scalar its
/// logical type does not admit is [`DecodeError::Expected`]; a source's
/// own failure is that failure; any other refusal is the writer's error,
/// as the source of [`DecodeError::Source`].
impl From<FrameWriteError> for DecodeError {
    fn from(error: FrameWriteError) -> Self {
        match error {
            FrameWriteError::Invalid => DecodeError::Expected("a scalar its logical type admits"),
            FrameWriteError::Source(error) => DecodeError::Source(error),
            other => DecodeError::Source(SourceError::new(other)),
        }
    }
}

// =============================================================================
// Opening into a frame
// =============================================================================

/// The [`Decrypt`] sink of an [`OwnedFrame`]: writes the opened value into
/// one buffer, the frame's. A container's children are written into the
/// same buffer as they are opened, so nothing is copied after it is
/// written.
pub struct OwnedFrameSink(());

/// One scalar always builds a frame: the frame of that scalar, or the null
/// frame. So one leaf can be decrypted into an [`OwnedFrame`].
impl TakesScalar for OwnedFrameSink {}

/// A container an [`OwnedFrameSink`] is opening: a sequence or a map
/// written in place into the frame's buffer, which it owns until it ends.
/// A map refuses a repeated key, without naming it.
pub struct OwnedFrameContainer(Container<Buffer, DecodeError>);

/// The frame in `buffer`, which a writer has finished writing: checked
/// once more, so a source that opened a container and never ended it is
/// refused rather than kept.
fn finished(buffer: Buffer) -> Result<OwnedFrame, DecodeError> {
    OwnedFrame::from_buffer(buffer).map_err(|_| FrameWriteError::Unfinished.into())
}

/// Write one node into a fresh buffer.
fn node(
    write: impl FnOnce(FrameWriter<'_, DecodeError>) -> Result<(), DecodeError>,
) -> Result<OwnedFrame, DecodeError> {
    let mut buffer = Buffer::new();
    write(FrameWriter::reporting(&mut buffer, 0))?;
    finished(buffer)
}

impl Sink for OwnedFrameSink {
    type Ok = OwnedFrame;
    type Error = DecodeError;
    type Seq = OwnedFrameContainer;
    type Map = OwnedFrameContainer;

    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<OwnedFrame, DecodeError> {
        node(|writer| writer.scalar(ty, value))
    }

    /// Written as the plain null, as a [`FrameWriter`] writes one.
    fn typed_null(self, ty: FixedType) -> Result<OwnedFrame, DecodeError> {
        node(|writer| writer.typed_null(ty))
    }

    fn seq(self, len: Option<usize>) -> Result<OwnedFrameContainer, DecodeError> {
        Container::open(Buffer::new(), ARRAY, 0, len).map(OwnedFrameContainer)
    }

    fn map(self, len: Option<usize>) -> Result<OwnedFrameContainer, DecodeError> {
        Container::open(Buffer::new(), OBJECT, 0, len).map(OwnedFrameContainer)
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<OwnedFrame, DecodeError> {
        node(|writer| writer.passthrough(value))
    }
}

impl SeqSink for OwnedFrameContainer {
    type Ok = OwnedFrame;
    type Error = DecodeError;
    type Element<'s>
        = FrameWriter<'s, DecodeError>
    where
        Self: 's;

    fn element(&mut self) -> Result<FrameWriter<'_, DecodeError>, DecodeError> {
        self.0.element()
    }

    fn end(self) -> Result<OwnedFrame, DecodeError> {
        finished(self.0.end()?)
    }
}

impl MapSink for OwnedFrameContainer {
    type Ok = OwnedFrame;
    type Error = DecodeError;
    type Entry<'s>
        = FrameWriter<'s, DecodeError>
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<FrameWriter<'_, DecodeError>, DecodeError> {
        self.0.entry(key)
    }

    fn end(self) -> Result<OwnedFrame, DecodeError> {
        finished(self.0.end()?)
    }
}

#[cfg(test)]
mod tests;
