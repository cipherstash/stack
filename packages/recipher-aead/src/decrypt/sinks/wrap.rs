use vitaminc_protected::Protected;
use zeroize::Zeroize;

use crate::decrypt::DecodeError;
use crate::plaintext::{
    FixedType, Logical, MapSink, Physical, SeqSink, Sink, TakesMap, TakesNull, TakesPassthrough,
    TakesScalar, TakesSeq,
};

// Names that the docs in this file link to.
#[cfg(doc)]
use super::ProtectedList;
#[cfg(doc)]
use crate::decrypt::DecryptProtected;

/// Any sink, with its result moved into `Protected` when it is done: the
/// simplest [`DecryptProtected`] sink for a struct target, as
/// `Wrap(MyStruct::sink())`.
///
/// The value is built bare and wrapped at the end, so a walk that fails
/// part way drops what it had built without wiping it. A target that holds
/// secrets in its own fields can do better by building each field inside
/// its own wrapper, as [`ProtectedList`] does.
///
/// It takes each shape that the inner sink takes. So `Wrap` takes a scalar
/// exactly when the inner sink does.
pub struct Wrap<S>(pub S);

impl<S> Sink for Wrap<S>
where
    S: Sink<Error = DecodeError>,
    S::Ok: Zeroize,
{
    type Ok = Protected<S::Ok>;
    type Error = DecodeError;
    type Checked = Wrap<S::Checked>;

    fn checked(self) -> Self::Checked {
        Wrap(self.0.checked())
    }
}

impl<S> TakesScalar for Wrap<S>
where
    S: TakesScalar<Error = DecodeError>,
    S::Ok: Zeroize,
{
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Self::Ok, DecodeError> {
        self.0.scalar(ty, v).map(Protected::new)
    }
}

impl<S> TakesNull for Wrap<S>
where
    S: TakesNull<Error = DecodeError>,
    S::Ok: Zeroize,
{
    fn null(self) -> Result<Self::Ok, DecodeError> {
        self.0.null().map(Protected::new)
    }

    fn omitted_null(self) -> Result<Self::Ok, DecodeError> {
        self.0.omitted_null().map(Protected::new)
    }

    fn typed_null(self, ty: FixedType) -> Result<Self::Ok, DecodeError> {
        self.0.typed_null(ty).map(Protected::new)
    }
}

impl<S> TakesSeq for Wrap<S>
where
    S: TakesSeq<Error = DecodeError>,
    S::Ok: Zeroize,
{
    type Seq = WrapEnd<S::Seq>;

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(WrapEnd(self.0.seq(len)?))
    }
}

impl<S> TakesMap for Wrap<S>
where
    S: TakesMap<Error = DecodeError>,
    S::Ok: Zeroize,
{
    type Map = WrapEnd<S::Map>;

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(WrapEnd(self.0.map(len)?))
    }
}

impl<S> TakesPassthrough for Wrap<S>
where
    S: TakesPassthrough<Error = DecodeError>,
    S::Ok: Zeroize,
{
    type Passthrough = Wrap<S::Passthrough>;

    fn passthrough(self) -> Result<Self::Passthrough, DecodeError> {
        Ok(Wrap(self.0.passthrough()?))
    }
}

/// A container sink whose result is moved into `Protected` at its end.
pub struct WrapEnd<Q>(Q);

impl<Q> SeqSink for WrapEnd<Q>
where
    Q: SeqSink<Error = DecodeError>,
    Q::Ok: Zeroize,
{
    type Ok = Protected<Q::Ok>;
    type Error = DecodeError;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        self.0.element()
    }

    fn end(self) -> Result<Self::Ok, DecodeError> {
        self.0.end().map(Protected::new)
    }
}

impl<Q> MapSink for WrapEnd<Q>
where
    Q: MapSink<Error = DecodeError>,
    Q::Ok: Zeroize,
{
    type Ok = Protected<Q::Ok>;
    type Error = DecodeError;
    type Entry<'e>
        = Q::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, DecodeError> {
        self.0.entry(key)
    }

    fn end(self) -> Result<Self::Ok, DecodeError> {
        self.0.end().map(Protected::new)
    }
}
