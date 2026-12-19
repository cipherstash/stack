use core::marker::PhantomData;

use crate::decrypt::{DecodeError, Decrypt, FromScalar};
use crate::plaintext::{Checked, FixedType, Logical, Physical, ScalarOnly, Sink, TakesScalar};

/// The sink for any [`FromScalar`] type. It takes a scalar, and no other
/// shape. An absent value is not a value, whatever its type.
pub struct ScalarSink<T>(PhantomData<T>);

impl<T: FromScalar> Sink for ScalarSink<T> {
    type Ok = T;
    type Error = DecodeError;
    type Checked = Checked<Self, ScalarOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| DecodeError::Expected(T::EXPECTED))
    }
}

impl<T: FromScalar> TakesScalar for ScalarSink<T> {
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<T, DecodeError> {
        T::from_scalar(ty, v).ok_or(DecodeError::Expected(T::EXPECTED))
    }
}

impl<T: FromScalar> Decrypt for T {
    type Sink = ScalarSink<T>;
    fn sink() -> ScalarSink<T> {
        ScalarSink(PhantomData)
    }

    /// A typed null of `T::NULL_TYPE`, as written or as sealed (a
    /// timestamp's in nanoseconds, see
    /// [`sealed_null_type`](crate::leaf::sealed_null_type)), or of any type
    /// whose zero `T` reads.
    fn reads_null(ty: FixedType) -> bool {
        T::NULL_TYPE == Some(ty)
            || T::NULL_TYPE.map(crate::leaf::sealed_null_type) == Some(ty)
            || T::from_scalar(ty.logical(), ty.width().zero()).is_some()
    }
}
