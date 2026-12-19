use core::marker::PhantomData;

use crate::decrypt::{DecodeError, Decrypt};
use crate::plaintext::{
    FixedType, Logical, MapSink, Physical, SeqSink, Sink, TakesMap, TakesNull, TakesPassthrough,
    TakesScalar, TakesSeq,
};

/// `Option<T>`: null and `undefined` are `None`; anything else is `T`.
/// A typed null is `None` if `T` reads values of its type
/// ([`Decrypt::reads_null`]). Otherwise the typed null goes to the checked
/// sink of `T`. That sink may build a `T` from it, and the result is then
/// `Some` of the `T`. So `Option<OwnedFrame>` reads a typed null as `Some`
/// of a frame. Or that sink refuses it, as the sink of `String` does.
///
/// Since `None` is written as null, `Option<Option<T>>` cannot tell
/// `Some(None)` from `None`: both read back as `None`.
///
/// `S` is the sink that builds the `T`. The sink takes a null whatever `S`
/// is, and each other shape that `S` takes.
pub struct Optional<T: Decrypt, S = <T as Decrypt>::Sink>(S, PhantomData<T>);

impl<T: Decrypt, S> Optional<T, S> {
    /// The sink of an `Option<T>`, over the sink that builds the `T`.
    pub fn new(sink: S) -> Self {
        Self(sink, PhantomData)
    }
}

impl<T, S> Sink for Optional<T, S>
where
    T: Decrypt,
    S: Sink<Ok = T, Error = DecodeError>,
{
    type Ok = Option<T>;
    type Error = DecodeError;
    type Checked = Optional<T, S::Checked>;

    fn checked(self) -> Self::Checked {
        Optional(self.0.checked(), PhantomData)
    }
}

/// A null builds `None`. Any other scalar builds `Some` of the value that
/// the sink of `T` builds.
impl<T, S> TakesScalar for Optional<T, S>
where
    T: Decrypt,
    S: TakesScalar<Ok = T, Error = DecodeError>,
{
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Option<T>, DecodeError> {
        match (ty, v) {
            (None | Some(Logical::Undefined), Physical::Null) => Ok(None),
            _ => self.0.scalar(ty, v).map(Some),
        }
    }
}

/// An untyped null builds `None`, whatever `T` is. A typed null builds
/// `None` only when `T` reads values of its type. Otherwise the typed null
/// goes to the checked sink of `T`. A `T` that the sink builds from it
/// becomes `Some` of that `T`. A refusal of the sink is the result.
impl<T, S> TakesNull for Optional<T, S>
where
    T: Decrypt,
    S: Sink<Ok = T, Error = DecodeError>,
{
    fn null(self) -> Result<Option<T>, DecodeError> {
        Ok(None)
    }

    fn omitted_null(self) -> Result<Option<T>, DecodeError> {
        Ok(None)
    }

    fn typed_null(self, ty: FixedType) -> Result<Option<T>, DecodeError> {
        if T::reads_null(ty) {
            return Ok(None);
        }
        self.0.checked().typed_null(ty).map(Some)
    }
}

impl<T, S> TakesSeq for Optional<T, S>
where
    T: Decrypt,
    S: TakesSeq<Ok = T, Error = DecodeError>,
{
    type Seq = Some_<T, S::Seq>;

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(Some_(self.0.seq(len)?, PhantomData))
    }
}

impl<T, S> TakesMap for Optional<T, S>
where
    T: Decrypt,
    S: TakesMap<Ok = T, Error = DecodeError>,
{
    type Map = Some_<T, S::Map>;

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(Some_(self.0.map(len)?, PhantomData))
    }
}

impl<T, S> TakesPassthrough for Optional<T, S>
where
    T: Decrypt,
    S: TakesPassthrough<Ok = T, Error = DecodeError>,
{
    type Passthrough = Some_<T, S::Passthrough>;

    fn passthrough(self) -> Result<Self::Passthrough, DecodeError> {
        Ok(Some_(self.0.passthrough()?, PhantomData))
    }
}

/// A sink whose result is wrapped in `Some`: a container sink of an
/// [`Optional`], or the sink of its subtree in the clear.
pub struct Some_<T, Q>(Q, PhantomData<T>);

impl<T, Q: Sink<Ok = T>> Sink for Some_<T, Q> {
    type Ok = Option<T>;
    type Error = Q::Error;
    type Checked = Some_<T, Q::Checked>;

    fn checked(self) -> Self::Checked {
        Some_(self.0.checked(), PhantomData)
    }
}

impl<T, Q: TakesScalar<Ok = T>> TakesScalar for Some_<T, Q> {
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Option<T>, Q::Error> {
        self.0.scalar(ty, v).map(Some)
    }
}

impl<T, Q: TakesNull<Ok = T>> TakesNull for Some_<T, Q> {
    fn null(self) -> Result<Option<T>, Q::Error> {
        self.0.null().map(Some)
    }

    fn omitted_null(self) -> Result<Option<T>, Q::Error> {
        self.0.omitted_null().map(Some)
    }

    fn typed_null(self, ty: FixedType) -> Result<Option<T>, Q::Error> {
        self.0.typed_null(ty).map(Some)
    }
}

impl<T, Q: TakesSeq<Ok = T>> TakesSeq for Some_<T, Q> {
    type Seq = Some_<T, Q::Seq>;

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, Q::Error> {
        Ok(Some_(self.0.seq(len)?, PhantomData))
    }
}

impl<T, Q: TakesMap<Ok = T>> TakesMap for Some_<T, Q> {
    type Map = Some_<T, Q::Map>;

    fn map(self, len: Option<usize>) -> Result<Self::Map, Q::Error> {
        Ok(Some_(self.0.map(len)?, PhantomData))
    }
}

impl<T, Q: TakesPassthrough<Ok = T>> TakesPassthrough for Some_<T, Q> {
    type Passthrough = Some_<T, Q::Passthrough>;

    fn passthrough(self) -> Result<Self::Passthrough, Q::Error> {
        Ok(Some_(self.0.passthrough()?, PhantomData))
    }
}

impl<T, Q: SeqSink<Ok = T>> SeqSink for Some_<T, Q> {
    type Ok = Option<T>;
    type Error = Q::Error;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, Q::Error> {
        self.0.element()
    }

    fn end(self) -> Result<Option<T>, Q::Error> {
        self.0.end().map(Some)
    }
}

impl<T, Q: MapSink<Ok = T>> MapSink for Some_<T, Q> {
    type Ok = Option<T>;
    type Error = Q::Error;
    type Entry<'e>
        = Q::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, Q::Error> {
        self.0.entry(key)
    }

    fn end(self) -> Result<Option<T>, Q::Error> {
        self.0.end().map(Some)
    }
}

impl<T: Decrypt> Decrypt for Option<T> {
    type Sink = Optional<T>;
    fn sink() -> Optional<T> {
        Optional(T::sink(), PhantomData)
    }

    fn reads_null(ty: FixedType) -> bool {
        T::reads_null(ty)
    }

    /// A struct field of an `Option` type that the stored map lacks is
    /// `None`.
    fn missing_field(_: &'static str) -> Result<Self, DecodeError> {
        Ok(None)
    }
}
