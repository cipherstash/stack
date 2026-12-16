use core::marker::PhantomData;

use vitaminc_protected::Protected;
use zeroize::Zeroize;

use crate::decrypt::{DecodeError, DecryptProtected, FromScalar};
use crate::plaintext::{Checked, Logical, Physical, ScalarOnly, Sink, TakesScalar};

// Names that the docs in this file link to.
#[cfg(doc)]
use super::ScalarSink;

/// Any scalar target that can be wiped, read into `Protected`. A heap
/// type (`String`, `Vec<u8>`) is copied once, into the wrapper's buffer.
/// An inline type (an integer, `[u8; N]`) moves by value, so a move can
/// leave an unwiped copy on the stack. The opened leaf's buffer is wiped
/// when it drops.
impl<T: FromScalar + Zeroize> DecryptProtected for T {
    type ProtectedSink = ScalarProtected<T>;
    fn protected_sink() -> ScalarProtected<T> {
        ScalarProtected(PhantomData)
    }
}

/// The sink for `Protected<T>` of a [`FromScalar`] type. It takes a scalar,
/// and no other shape, as [`ScalarSink`] does.
pub struct ScalarProtected<T>(PhantomData<T>);

impl<T: FromScalar + Zeroize> Sink for ScalarProtected<T> {
    type Ok = Protected<T>;
    type Error = DecodeError;
    type Checked = Checked<Self, ScalarOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| DecodeError::Expected(T::EXPECTED))
    }
}

impl<T: FromScalar + Zeroize> TakesScalar for ScalarProtected<T> {
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Protected<T>, DecodeError> {
        T::from_scalar_protected(ty, v).ok_or(DecodeError::Expected(T::EXPECTED))
    }
}
