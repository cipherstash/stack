use core::marker::PhantomData;

use crate::decrypt::{DecodeError, Decrypt};
use crate::plaintext::{EncryptRef, FixedType, Logical, Physical, Sink};

use super::{Never, Put};

/// A passthrough target: `T` built from a subtree that travelled in the
/// clear, with the result handed to `O`. A derived struct uses it for a
/// `#[aead(passthrough)]` field. The subtree is walked into `T`'s own sink,
/// so it decodes exactly as a sealed `T` would; what it refuses is a
/// sealed value where a passthrough was expected, since the two are not
/// interchangeable. Nothing here is authenticated.
pub struct Clear<T: Decrypt, O>(O, PhantomData<T>);

impl<T: Decrypt, O: Put<T>> Clear<T, O> {
    /// Create a passthrough-only target that writes a successfully decoded `T` to `out`.
    pub fn new(out: O) -> Self {
        Self(out, PhantomData)
    }
}

impl<T: Decrypt, O: Put<T>> Sink for Clear<T, O> {
    type Ok = ();
    type Error = DecodeError;
    type Seq = Never<()>;
    type Map = Never<()>;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), DecodeError> {
        Err(DecodeError::Expected("passthrough"))
    }

    fn typed_null(self, _: FixedType) -> Result<(), DecodeError> {
        Err(DecodeError::Expected("passthrough"))
    }

    fn seq(self, _: Option<usize>) -> Result<Never<()>, DecodeError> {
        Err(DecodeError::Expected("passthrough"))
    }

    fn map(self, _: Option<usize>) -> Result<Never<()>, DecodeError> {
        Err(DecodeError::Expected("passthrough"))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, value: &P) -> Result<(), DecodeError> {
        self.0.put(value.visit_ref(T::sink())?);
        Ok(())
    }
}
