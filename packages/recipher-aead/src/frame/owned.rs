//! [`OwnedFrame`]: a [`Buffer`] that holds exactly one frame.

use core::marker::PhantomData;

use vitaminc_protected::{Buffer, Controlled, OpaqueDebug};
use zeroize::Zeroize;

use super::{
    to_frame, Container, Frame, FrameError, FrameWriteError, FrameWriter, ARRAY, OBJECT,
    PASSTHROUGH,
};
use crate::decrypt::{DecodeError, Decrypt};
use crate::leaf::tags;
use crate::leaf::{self, typed_null_len};
use crate::plaintext::{
    AnySink, Encrypt, EncryptNull, Error, FixedType, Logical, MapSink, Physical, SeqSink, Sink,
    SourceError, TakesMap, TakesNull, TakesPassthrough, TakesScalar, TakesSeq,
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
    pub fn of<P>(value: P) -> Result<Self, FrameWriteError>
    where
        P: Encrypt,
    {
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
    /// value of `ty` (see [`TakesNull::typed_null`]); any other sink sees a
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
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.frame().visit(sink)
    }
}

/// Walks the frame, then drops it, which wipes it.
impl Encrypt for OwnedFrame {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.frame().visit(sink)
    }
}

impl EncryptNull for OwnedFrame {}

/// What a ciphertext opens into: the opened value written straight into
/// one buffer.
impl Decrypt for OwnedFrame {
    type Sink = OwnedFrameSink;
    fn sink() -> OwnedFrameSink {
        OwnedFrameSink::new()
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
// Writing into a frame
// =============================================================================

/// The sink that writes a value into one buffer, the frame's, and returns
/// the frame. A container's children are written into the same buffer as
/// they are walked, so nothing is copied after it is written.
///
/// It is the [`Decrypt`] sink of an [`OwnedFrame`]: a ciphertext opens
/// into it. With the error type `E` of another walk, it keeps the frame of
/// the value that the walk gives it, such as a passthrough.
///
/// `E` is the error it reports, [`DecodeError`] unless a walk that it is
/// part of reports its own. A frame writer's refusal reaches `E` through
/// `From`, as for a [`FrameWriter`].
pub struct OwnedFrameSink<E = DecodeError> {
    /// The passthrough tags that are already written, if any.
    buffer: Buffer,
    /// The depth of the next node.
    depth: usize,
    error: PhantomData<fn() -> E>,
}

impl<E> OwnedFrameSink<E> {
    /// A sink for a whole value, at the top of its frame.
    pub fn new() -> Self {
        Self {
            buffer: Buffer::new(),
            depth: 0,
            error: PhantomData,
        }
    }
}

impl<E> Default for OwnedFrameSink<E> {
    fn default() -> Self {
        Self::new()
    }
}

/// A container an [`OwnedFrameSink`] is writing: a sequence or a map
/// written in place into the frame's buffer, which it owns until it ends.
/// A map refuses a repeated key, without naming it.
pub struct OwnedFrameContainer<E = DecodeError>(Container<Buffer, E>);

/// The frame in `buffer`, which a writer has finished writing: checked
/// once more, so a source that opened a container and never ended it is
/// refused rather than kept.
fn finished<E: From<FrameWriteError>>(buffer: Buffer) -> Result<OwnedFrame, E> {
    OwnedFrame::from_buffer(buffer).map_err(|_| FrameWriteError::Unfinished.into())
}

impl<E: Error + From<FrameWriteError>> OwnedFrameSink<E> {
    /// Write one node after the tags that are already in the buffer.
    fn node(
        mut self,
        write: impl FnOnce(FrameWriter<'_, E>) -> Result<(), E>,
    ) -> Result<OwnedFrame, E> {
        write(FrameWriter::reporting(&mut self.buffer, self.depth))?;
        finished(self.buffer)
    }
}

/// It builds a frame of any shape, so it is its own checked sink.
impl<E: Error + From<FrameWriteError>> Sink for OwnedFrameSink<E> {
    type Ok = OwnedFrame;
    type Error = E;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<E: Error + From<FrameWriteError>> TakesScalar for OwnedFrameSink<E> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<OwnedFrame, E> {
        self.node(|writer| writer.scalar(ty, value))
    }
}

impl<E: Error + From<FrameWriteError>> TakesNull for OwnedFrameSink<E> {
    fn null(self) -> Result<OwnedFrame, E> {
        self.node(|writer| writer.null())
    }

    fn typed_null(self, ty: FixedType) -> Result<OwnedFrame, E> {
        self.node(|writer| writer.typed_null(ty))
    }
}

impl<E: Error + From<FrameWriteError>> TakesSeq for OwnedFrameSink<E> {
    type Seq = OwnedFrameContainer<E>;

    fn seq(self, len: Option<usize>) -> Result<OwnedFrameContainer<E>, E> {
        Container::open(self.buffer, ARRAY, self.depth, len).map(OwnedFrameContainer)
    }
}

impl<E: Error + From<FrameWriteError>> TakesMap for OwnedFrameSink<E> {
    type Map = OwnedFrameContainer<E>;

    fn map(self, len: Option<usize>) -> Result<OwnedFrameContainer<E>, E> {
        Container::open(self.buffer, OBJECT, self.depth, len).map(OwnedFrameContainer)
    }
}

/// The subtree is written after the passthrough tag, one level deeper, into
/// the same buffer.
impl<E: Error + From<FrameWriteError>> TakesPassthrough for OwnedFrameSink<E> {
    type Passthrough = Self;

    fn passthrough(mut self) -> Result<Self, E> {
        if self.depth > super::MAX_DEPTH {
            return Err(FrameWriteError::TooDeep.into());
        }
        self.buffer.push(PASSTHROUGH);
        self.depth += 1;
        Ok(self)
    }
}

impl<E: Error + From<FrameWriteError>> SeqSink for OwnedFrameContainer<E> {
    type Ok = OwnedFrame;
    type Error = E;
    type Element<'s>
        = FrameWriter<'s, E>
    where
        Self: 's;

    fn element(&mut self) -> Result<FrameWriter<'_, E>, E> {
        self.0.element()
    }

    fn end(self) -> Result<OwnedFrame, E> {
        finished(self.0.end()?)
    }
}

impl<E: Error + From<FrameWriteError>> MapSink for OwnedFrameContainer<E> {
    type Ok = OwnedFrame;
    type Error = E;
    type Entry<'s>
        = FrameWriter<'s, E>
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<FrameWriter<'_, E>, E> {
        self.0.entry(key)
    }

    fn end(self) -> Result<OwnedFrame, E> {
        finished(self.0.end()?)
    }
}

#[cfg(test)]
mod tests;
