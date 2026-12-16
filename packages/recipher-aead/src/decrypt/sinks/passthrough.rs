use core::marker::PhantomData;

use crate::decrypt::{DecodeError, Decrypt};
use crate::plaintext::{Checked, PassthroughOnly, Sink, TakesPassthrough};

use super::{Forward, Put};

/// A passthrough target: `T` built from a subtree that travelled in the
/// clear, with the result handed to `O`. A derived struct uses it for a
/// `#[aead(passthrough)]` field. The subtree is walked into `T`'s own sink,
/// so it decodes exactly as a sealed `T` would; what it refuses is a
/// sealed value where a passthrough was expected, since the two are not
/// interchangeable. Nothing here is authenticated.
///
/// It takes a subtree in the clear, and no other shape.
pub struct Passthrough<T: Decrypt, O>(O, PhantomData<T>);

impl<T: Decrypt, O: Put<T>> Passthrough<T, O> {
    /// Create a passthrough-only target that writes a successfully decoded `T` to `out`.
    pub fn new(out: O) -> Self {
        Self(out, PhantomData)
    }
}

impl<T: Decrypt, O: Put<T>> Sink for Passthrough<T, O> {
    type Ok = ();
    type Error = DecodeError;
    type Checked = Checked<Self, PassthroughOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| DecodeError::Expected("passthrough"))
    }
}

impl<T: Decrypt, O: Put<T>> TakesPassthrough for Passthrough<T, O> {
    type Passthrough = Forward<<T::Sink as Sink>::Checked, O>;

    fn passthrough(self) -> Result<Self::Passthrough, DecodeError> {
        Ok(Forward(T::sink().checked(), self.0))
    }
}
