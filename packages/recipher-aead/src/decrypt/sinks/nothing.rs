use core::marker::PhantomData;

use crate::decrypt::DecodeError;
use crate::plaintext::{EncryptRef, FixedType, Logical, MapSink, Physical, SeqSink, Sink};

/// A sink nothing is ever walked into: the element and entry type of a
/// container sink that hands out none, such as [`Never`] and the map sink
/// of a derived struct with no fields. Uninhabited, so it cannot be built.
pub enum Nothing {}

impl Sink for Nothing {
    type Ok = ();
    type Error = DecodeError;
    type Seq = Never<()>;
    type Map = Never<()>;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), DecodeError> {
        match self {}
    }

    fn typed_null(self, _: FixedType) -> Result<(), DecodeError> {
        match self {}
    }

    fn seq(self, _: Option<usize>) -> Result<Never<()>, DecodeError> {
        match self {}
    }

    fn map(self, _: Option<usize>) -> Result<Never<()>, DecodeError> {
        match self {}
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<(), DecodeError> {
        match self {}
    }
}

/// Container sinks for a target that has none. Never built.
pub enum Never<T> {
    #[doc(hidden)]
    _Never(core::convert::Infallible, PhantomData<T>),
}

impl<T> Never<T> {
    fn absurd<R>(&self) -> R {
        match *self {
            Never::_Never(never, _) => match never {},
        }
    }
}

impl<T> SeqSink for Never<T> {
    type Ok = T;
    type Error = DecodeError;
    type Element<'s>
        = Nothing
    where
        Self: 's;

    fn element(&mut self) -> Result<Nothing, DecodeError> {
        self.absurd()
    }

    fn end(self) -> Result<T, DecodeError> {
        self.absurd()
    }
}

impl<T> MapSink for Never<T> {
    type Ok = T;
    type Error = DecodeError;
    type Entry<'s>
        = Nothing
    where
        Self: 's;

    fn entry(&mut self, _: &str) -> Result<Nothing, DecodeError> {
        self.absurd()
    }

    fn end(self) -> Result<T, DecodeError> {
        self.absurd()
    }
}
