use std::collections::{BTreeMap, HashMap};

use crate::plaintext::{
    FixedType, Logical, MapSink, Physical, SeqSink, Sink, TakesMap, TakesNull, TakesPassthrough,
    TakesScalar, TakesSeq,
};

// Names that the docs in this file link to.
#[cfg(doc)]
use crate::decrypt::Decrypt;

/// Somewhere a finished child goes.
pub trait Put<T> {
    /// Consume this output slot and store the completed child.
    /// This is an immediate write; a later sibling's failure does not undo it.
    fn put(self, value: T);
}

/// The next slot of a sequence.
pub struct Push<'s, T>(pub &'s mut Vec<T>);

impl<T> Put<T> for Push<'_, T> {
    fn put(self, value: T) {
        self.0.push(value);
    }
}

/// A map entry: the key it arrived under.
pub struct Insert<'s, M>(pub &'s mut M, pub String);

impl<T> Put<T> for Insert<'_, HashMap<String, T>> {
    fn put(self, value: T) {
        self.0.insert(self.1, value);
    }
}

impl<T> Put<T> for Insert<'_, BTreeMap<String, T>> {
    fn put(self, value: T) {
        self.0.insert(self.1, value);
    }
}

/// A single slot, such as a struct field.
pub struct Slot<'s, T>(pub &'s mut Option<T>);

impl<T> Put<T> for Slot<'_, T> {
    fn put(self, value: T) {
        *self.0 = Some(value);
    }
}

/// The sink `S`, with its result handed to `O` instead of returned.
///
/// This is how every container decodes a child. The sink of a child accepts
/// every shape, so a container hands out the checked sink of the child's
/// type ([`Decrypt::sink`], then [`Sink::checked`]):
/// `Forward(T::sink().checked(), slot)`.
///
/// It takes each shape that `S` takes.
pub struct Forward<S, O>(pub S, pub O);

impl<S: Sink, O: Put<S::Ok>> Sink for Forward<S, O> {
    type Ok = ();
    type Error = S::Error;
    type Checked = Forward<S::Checked, O>;

    fn checked(self) -> Self::Checked {
        Forward(self.0.checked(), self.1)
    }
}

impl<S: TakesScalar, O: Put<S::Ok>> TakesScalar for Forward<S, O> {
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<(), S::Error> {
        self.1.put(self.0.scalar(ty, v)?);
        Ok(())
    }
}

impl<S: TakesNull, O: Put<S::Ok>> TakesNull for Forward<S, O> {
    fn null(self) -> Result<(), S::Error> {
        self.1.put(self.0.null()?);
        Ok(())
    }

    fn omitted_null(self) -> Result<(), S::Error> {
        self.1.put(self.0.omitted_null()?);
        Ok(())
    }

    fn typed_null(self, ty: FixedType) -> Result<(), S::Error> {
        self.1.put(self.0.typed_null(ty)?);
        Ok(())
    }
}

impl<S: TakesSeq, O: Put<S::Ok>> TakesSeq for Forward<S, O> {
    type Seq = ForwardEnd<S::Seq, O>;

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, S::Error> {
        Ok(ForwardEnd(self.0.seq(len)?, self.1))
    }
}

impl<S: TakesMap, O: Put<S::Ok>> TakesMap for Forward<S, O> {
    type Map = ForwardEnd<S::Map, O>;

    fn map(self, len: Option<usize>) -> Result<Self::Map, S::Error> {
        Ok(ForwardEnd(self.0.map(len)?, self.1))
    }
}

impl<S: TakesPassthrough, O: Put<S::Ok>> TakesPassthrough for Forward<S, O> {
    type Passthrough = Forward<S::Passthrough, O>;

    fn passthrough(self) -> Result<Self::Passthrough, S::Error> {
        Ok(Forward(self.0.passthrough()?, self.1))
    }
}

/// A container sink whose `end` hands its result to `O`.
pub struct ForwardEnd<Q, O>(Q, O);

impl<Q: SeqSink, O: Put<Q::Ok>> SeqSink for ForwardEnd<Q, O> {
    type Ok = ();
    type Error = Q::Error;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, Q::Error> {
        self.0.element()
    }

    fn end(self) -> Result<(), Q::Error> {
        self.1.put(self.0.end()?);
        Ok(())
    }
}

impl<Q: MapSink, O: Put<Q::Ok>> MapSink for ForwardEnd<Q, O> {
    type Ok = ();
    type Error = Q::Error;
    type Entry<'e>
        = Q::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, Q::Error> {
        self.0.entry(key)
    }

    fn end(self) -> Result<(), Q::Error> {
        self.1.put(self.0.end()?);
        Ok(())
    }
}
