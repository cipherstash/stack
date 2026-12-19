use crate::plaintext::{AnySink, Encrypt, EncryptNull, EncryptRef, SealedNull};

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
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit_ref(sink)
    }
}

/// A `Lent` has the null of what it lends.
impl<T: ?Sized + EncryptNull> EncryptNull for Lent<'_, T> {
    const SEALED_NULL: Option<SealedNull> = T::SEALED_NULL;
}

/// A borrow of a `Lent` walks as the `Lent` does, so a `Lent` is itself
/// [`EncryptRef`]: it can sit in a container walked by reference
/// (`&Vec<Lent<T>>`) or in a derived struct's field.
impl<T: ?Sized + EncryptRef> Encrypt for &Lent<'_, T> {
    const DEPTH: Option<usize> = T::REF_DEPTH;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.0.visit_ref(sink)
    }
}
