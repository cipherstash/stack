use core::marker::PhantomData;

use vitaminc_protected::{Controlled, Protected};
use zeroize::Zeroize;

use crate::decrypt::{DecodeError, DecryptProtected};
use crate::plaintext::{
    FixedType, Logical, MapSink, Physical, SeqSink, Sink, TakesMap, TakesNull, TakesPassthrough,
    TakesScalar, TakesSeq,
};

/// `Protected<Option<T>>`: null and `undefined` are `None`; anything else
/// is built by `Protected<T>`'s sink and moved into the wrapper's `Some`.
impl<T: DecryptProtected> DecryptProtected for Option<T> {
    type ProtectedSink = ProtectedOptional<T>;
    fn protected_sink() -> ProtectedOptional<T> {
        ProtectedOptional(T::protected_sink(), PhantomData)
    }
}

/// The sink for `Protected<Option<T>>`.
///
/// `S` is the sink that builds the `Protected<T>`. The sink takes a null
/// whatever `S` is, and each other shape that `S` takes.
pub struct ProtectedOptional<T: DecryptProtected, S = <T as DecryptProtected>::ProtectedSink>(
    S,
    PhantomData<T>,
);

impl<T, S> Sink for ProtectedOptional<T, S>
where
    T: DecryptProtected,
    S: Sink<Ok = Protected<T>, Error = DecodeError>,
{
    type Ok = Protected<Option<T>>;
    type Error = DecodeError;
    type Checked = ProtectedOptional<T, S::Checked>;

    fn checked(self) -> Self::Checked {
        ProtectedOptional(self.0.checked(), PhantomData)
    }
}

/// A null builds a protected `None`. Any other scalar builds a protected
/// `Some` of the value that the protected sink of `T` builds.
impl<T, S> TakesScalar for ProtectedOptional<T, S>
where
    T: DecryptProtected,
    S: TakesScalar<Ok = Protected<T>, Error = DecodeError>,
{
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Self::Ok, DecodeError> {
        match (ty, v) {
            (None | Some(Logical::Undefined), Physical::Null) => Ok(Protected::new(None)),
            _ => self.0.scalar(ty, v).map(some),
        }
    }
}

/// An untyped null builds a protected `None`, whatever `T` is. A typed
/// null builds a protected `None` only when `T` reads values of its type.
/// Otherwise the typed null goes to the checked protected sink of `T`. A
/// `Protected<T>` that the sink builds from it becomes a protected `Some`.
/// A refusal of the sink is the result.
impl<T, S> TakesNull for ProtectedOptional<T, S>
where
    T: DecryptProtected,
    S: Sink<Ok = Protected<T>, Error = DecodeError>,
{
    fn null(self) -> Result<Self::Ok, DecodeError> {
        Ok(Protected::new(None))
    }

    fn omitted_null(self) -> Result<Self::Ok, DecodeError> {
        Ok(Protected::new(None))
    }

    fn typed_null(self, ty: FixedType) -> Result<Self::Ok, DecodeError> {
        if T::reads_null(ty) {
            return Ok(Protected::new(None));
        }
        self.0.checked().typed_null(ty).map(some)
    }
}

impl<T, S> TakesSeq for ProtectedOptional<T, S>
where
    T: DecryptProtected,
    S: TakesSeq<Ok = Protected<T>, Error = DecodeError>,
{
    type Seq = SomeProtected<T, S::Seq>;

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(SomeProtected(self.0.seq(len)?, PhantomData))
    }
}

impl<T, S> TakesMap for ProtectedOptional<T, S>
where
    T: DecryptProtected,
    S: TakesMap<Ok = Protected<T>, Error = DecodeError>,
{
    type Map = SomeProtected<T, S::Map>;

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(SomeProtected(self.0.map(len)?, PhantomData))
    }
}

impl<T, S> TakesPassthrough for ProtectedOptional<T, S>
where
    T: DecryptProtected,
    S: TakesPassthrough<Ok = Protected<T>, Error = DecodeError>,
{
    type Passthrough = SomeProtected<T, S::Passthrough>;

    fn passthrough(self) -> Result<Self::Passthrough, DecodeError> {
        Ok(SomeProtected(self.0.passthrough()?, PhantomData))
    }
}

/// Move a protected value into a protected `Some`.
fn some<T: Zeroize>(value: Protected<T>) -> Protected<Option<T>> {
    value.map(Some)
}

/// A sink whose protected result is moved into a protected `Some`: a
/// container sink of a [`ProtectedOptional`], or the sink of its subtree in
/// the clear.
pub struct SomeProtected<T, Q>(Q, PhantomData<T>);

impl<T, Q> Sink for SomeProtected<T, Q>
where
    T: Zeroize,
    Q: Sink<Ok = Protected<T>, Error = DecodeError>,
{
    type Ok = Protected<Option<T>>;
    type Error = DecodeError;
    type Checked = SomeProtected<T, Q::Checked>;

    fn checked(self) -> Self::Checked {
        SomeProtected(self.0.checked(), PhantomData)
    }
}

impl<T, Q> TakesScalar for SomeProtected<T, Q>
where
    T: Zeroize,
    Q: TakesScalar<Ok = Protected<T>, Error = DecodeError>,
{
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Self::Ok, DecodeError> {
        self.0.scalar(ty, v).map(some)
    }
}

impl<T, Q> TakesNull for SomeProtected<T, Q>
where
    T: Zeroize,
    Q: TakesNull<Ok = Protected<T>, Error = DecodeError>,
{
    fn null(self) -> Result<Self::Ok, DecodeError> {
        self.0.null().map(some)
    }

    fn omitted_null(self) -> Result<Self::Ok, DecodeError> {
        self.0.omitted_null().map(some)
    }

    fn typed_null(self, ty: FixedType) -> Result<Self::Ok, DecodeError> {
        self.0.typed_null(ty).map(some)
    }
}

impl<T, Q> TakesSeq for SomeProtected<T, Q>
where
    T: Zeroize,
    Q: TakesSeq<Ok = Protected<T>, Error = DecodeError>,
{
    type Seq = SomeProtected<T, Q::Seq>;

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(SomeProtected(self.0.seq(len)?, PhantomData))
    }
}

impl<T, Q> TakesMap for SomeProtected<T, Q>
where
    T: Zeroize,
    Q: TakesMap<Ok = Protected<T>, Error = DecodeError>,
{
    type Map = SomeProtected<T, Q::Map>;

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(SomeProtected(self.0.map(len)?, PhantomData))
    }
}

impl<T, Q> TakesPassthrough for SomeProtected<T, Q>
where
    T: Zeroize,
    Q: TakesPassthrough<Ok = Protected<T>, Error = DecodeError>,
{
    type Passthrough = SomeProtected<T, Q::Passthrough>;

    fn passthrough(self) -> Result<Self::Passthrough, DecodeError> {
        Ok(SomeProtected(self.0.passthrough()?, PhantomData))
    }
}

impl<T, Q> SeqSink for SomeProtected<T, Q>
where
    T: Zeroize,
    Q: SeqSink<Ok = Protected<T>, Error = DecodeError>,
{
    type Ok = Protected<Option<T>>;
    type Error = DecodeError;
    type Element<'e>
        = Q::Element<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        self.0.element()
    }

    fn end(self) -> Result<Protected<Option<T>>, DecodeError> {
        self.0.end().map(some)
    }
}

impl<T, Q> MapSink for SomeProtected<T, Q>
where
    T: Zeroize,
    Q: MapSink<Ok = Protected<T>, Error = DecodeError>,
{
    type Ok = Protected<Option<T>>;
    type Error = DecodeError;
    type Entry<'e>
        = Q::Entry<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, DecodeError> {
        self.0.entry(key)
    }

    fn end(self) -> Result<Protected<Option<T>>, DecodeError> {
        self.0.end().map(some)
    }
}
