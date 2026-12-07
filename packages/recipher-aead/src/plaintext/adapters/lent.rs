use crate::plaintext::{Encrypt, EncryptRef, FixedType, Sink};

/// A borrowed plaintext as an [`Encrypt`] source: what
/// [`EncryptRef::lend`] returns. It walks exactly as `&T` does.
pub struct Lent<'a, T: ?Sized>(pub(in crate::plaintext) &'a T);

impl<T: ?Sized> Clone for Lent<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T: ?Sized> Copy for Lent<'_, T> {}

impl<T: ?Sized + EncryptRef> Encrypt for Lent<'_, T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    const FIXED: Option<FixedType> = T::REF_FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit_ref(sink)
    }
}

/// A borrow of a `Lent` walks as the `Lent` does, so a `Lent` is itself
/// [`EncryptRef`]: it can sit in a container walked by reference
/// (`&Vec<Lent<T>>`) or in a derived struct's field.
impl<T: ?Sized + EncryptRef> Encrypt for &Lent<'_, T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    const FIXED: Option<FixedType> = T::REF_FIXED;
    fn visit<S: Sink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit_ref(sink)
    }
}
