use core::marker::PhantomData;

use crate::decrypt::{DecodeError, Decrypt, FromScalar, TakesScalar};
use crate::plaintext::{EncryptRef, FixedType, Logical, Physical, Sink};

use super::Never;

/// The sink for any [`FromScalar`] type. Refuses containers and passthrough.
pub struct ScalarSink<T>(PhantomData<T>);

impl<T: FromScalar> Sink for ScalarSink<T> {
    type Ok = T;
    type Error = DecodeError;
    type Seq = Never<T>;
    type Map = Never<T>;

    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<T, DecodeError> {
        T::from_scalar(ty, v).ok_or(DecodeError::Expected(T::EXPECTED))
    }

    /// An absent value is not a value, whatever its type.
    fn typed_null(self, _: FixedType) -> Result<T, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }

    fn seq(self, _: Option<usize>) -> Result<Never<T>, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }

    fn map(self, _: Option<usize>) -> Result<Never<T>, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<T, DecodeError> {
        Err(DecodeError::Expected(T::EXPECTED))
    }
}

impl<T: FromScalar> Decrypt for T {
    type Sink = ScalarSink<T>;
    fn sink() -> ScalarSink<T> {
        ScalarSink(PhantomData)
    }

    /// A typed null of `T::FIXED`, as written or as sealed (a timestamp's
    /// in nanoseconds, see [`sealed_null_type`](crate::leaf::sealed_null_type)),
    /// or of any type whose zero `T` reads.
    fn reads_null(ty: FixedType) -> bool {
        T::FIXED == Some(ty)
            || T::FIXED.map(crate::leaf::sealed_null_type) == Some(ty)
            || T::from_scalar(ty.logical(), ty.width().zero()).is_some()
    }
}

impl<T: FromScalar> TakesScalar for ScalarSink<T> {}
