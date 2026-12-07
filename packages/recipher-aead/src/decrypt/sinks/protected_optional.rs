use core::marker::PhantomData;

use vitaminc_protected::{Controlled, Protected};
use zeroize::Zeroize;

use crate::decrypt::{DecodeError, DecryptProtected, TakesScalar};
use crate::plaintext::{EncryptRef, FixedType, Logical, MapSink, Physical, SeqSink, Sink};

/// `Protected<Option<T>>`: null and `undefined` are `None`; anything else
/// is built by `Protected<T>`'s sink and moved into the wrapper's `Some`.
impl<T: DecryptProtected> DecryptProtected for Option<T> {
    type ProtectedSink = ProtectedOptional<T>;
    fn protected_sink() -> ProtectedOptional<T> {
        ProtectedOptional(T::protected_sink())
    }
}

/// The sink for `Protected<Option<T>>`.
pub struct ProtectedOptional<T: DecryptProtected>(T::ProtectedSink);

/// A null builds a protected `None`. Any other scalar builds a protected
/// `Some` of the value that the protected sink of `T` builds.
impl<T: DecryptProtected> TakesScalar for ProtectedOptional<T> where T::ProtectedSink: TakesScalar {}

impl<T: DecryptProtected> Sink for ProtectedOptional<T> {
    type Ok = Protected<Option<T>>;
    type Error = DecodeError;
    type Seq = SomeProtected<T, <T::ProtectedSink as Sink>::Seq>;
    type Map = SomeProtected<T, <T::ProtectedSink as Sink>::Map>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Self::Ok, DecodeError> {
        match (ty, v) {
            (None | Some(Logical::Undefined), Physical::Null) => Ok(Protected::new(None)),
            _ => self.0.scalar(ty, v).map(some),
        }
    }

    fn typed_null(self, ty: FixedType) -> Result<Self::Ok, DecodeError> {
        if T::reads_null(ty) {
            return Ok(Protected::new(None));
        }
        self.0.typed_null(ty).map(some)
    }

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, DecodeError> {
        Ok(SomeProtected(self.0.seq(len)?, PhantomData))
    }

    fn map(self, len: Option<usize>) -> Result<Self::Map, DecodeError> {
        Ok(SomeProtected(self.0.map(len)?, PhantomData))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<Self::Ok, DecodeError> {
        self.0.passthrough(value).map(some)
    }
}

/// Move a protected value into a protected `Some`.
fn some<T: Zeroize>(value: Protected<T>) -> Protected<Option<T>> {
    value.map(Some)
}

/// A container sink whose protected result is moved into a protected
/// `Some`.
pub struct SomeProtected<T, Q>(Q, PhantomData<T>);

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
