use core::marker::PhantomData;

use crate::decrypt::{DecodeError, TakesScalar};
use crate::plaintext::{EncryptRef, FixedType, Logical, MapSink, Physical, SeqSink, Sink};

/// A conversion applied to a sink's result: what a newtype's sink does to
/// its inner type's result. Fallible, so a newtype whose conversion can
/// refuse a value (a length-checked string, say) is one `Rewrap` impl, with
/// the refusal reported as a [`DecodeError`].
pub trait Rewrap<T> {
    /// Owned value produced after conversion from the inner sink's result.
    type Output;
    /// Convert the decoded value, returning [`DecodeError`] if its invariants
    /// are not met. The input is consumed on both success and failure.
    fn rewrap(value: T) -> Result<Self::Output, DecodeError>;
}

/// `S` with its result passed through `W`. A derived newtype's sink is
/// `Wrapped<Inner::Sink, W>` for a `W` that rewraps the inner value.
pub struct Wrapped<S, W>(S, PhantomData<W>);

impl<S, W> Wrapped<S, W> {
    /// Wrap a sink so completed scalar or container output is converted by `W`.
    pub fn new(sink: S) -> Self {
        Self(sink, PhantomData)
    }
}

impl<S: Sink<Error = DecodeError>, W: Rewrap<S::Ok>> Sink for Wrapped<S, W> {
    type Ok = W::Output;
    type Error = DecodeError;
    type Seq = WrappedEnd<S::Seq, W>;
    type Map = WrappedEnd<S::Map, W>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<W::Output, DecodeError> {
        self.0.scalar(ty, v).and_then(W::rewrap)
    }

    fn typed_null(self, ty: FixedType) -> Result<W::Output, DecodeError> {
        self.0.typed_null(ty).and_then(W::rewrap)
    }

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(WrappedEnd(self.0.seq(len)?, PhantomData))
    }

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(WrappedEnd(self.0.map(len)?, PhantomData))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<W::Output, DecodeError> {
        self.0.passthrough(value).and_then(W::rewrap)
    }
}

/// `Wrapped` passes a scalar to the inner sink and rewraps the result. So
/// `Wrapped` builds its value from one scalar exactly when the inner sink
/// does. That is why a derived newtype of a scalar target is a scalar
/// target.
impl<S: Sink<Error = DecodeError> + TakesScalar, W: Rewrap<S::Ok>> TakesScalar for Wrapped<S, W> {}

/// A container sink whose `end` passes its result through `W`.
pub struct WrappedEnd<Q, W>(Q, PhantomData<W>);

impl<Q: SeqSink<Error = DecodeError>, W: Rewrap<Q::Ok>> SeqSink for WrappedEnd<Q, W> {
    type Ok = W::Output;
    type Error = DecodeError;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        self.0.element()
    }

    fn end(self) -> Result<W::Output, DecodeError> {
        self.0.end().and_then(W::rewrap)
    }
}

impl<Q: MapSink<Error = DecodeError>, W: Rewrap<Q::Ok>> MapSink for WrappedEnd<Q, W> {
    type Ok = W::Output;
    type Error = DecodeError;
    type Entry<'e>
        = Q::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, DecodeError> {
        self.0.entry(key)
    }

    fn end(self) -> Result<W::Output, DecodeError> {
        self.0.end().and_then(W::rewrap)
    }
}
