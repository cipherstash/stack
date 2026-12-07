use recipher_aead::Unspecified;
use vitaminc::random::{Generatable, SafeRand};

/// A nonce of `N` bytes. It is public data, stored in the leaf it was used
/// for, and not a secret. Holding one does not prove it is unique for a
/// key.
///
/// A nonce is neither `Clone` nor `Copy`. Writing it into a leaf consumes
/// it, so one nonce from the generator goes into one leaf.
pub(crate) struct Nonce<const N: usize>([u8; N]);

impl<const N: usize> Nonce<N> {
    pub(crate) fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// The nonce's bytes, to read while the nonce is still held.
    pub(crate) fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// The nonce's bytes. This consumes the nonce.
    pub(crate) fn into_inner(self) -> [u8; N] {
        self.0
    }
}

/// Random nonces for the leaves of one call, from a [`SafeRand`] seeded
/// from the operating system once, when the generator is made.
///
/// The generator does not track which nonces it has drawn, or under which
/// key. It does not limit how many are drawn. A random 96-bit nonce can
/// repeat by chance, so the number of leaves sealed under one key must stay
/// well below 2³².
pub(crate) struct Nonces(SafeRand);

impl Nonces {
    /// Seed a generator from the operating system.
    pub(crate) fn new() -> Result<Self, Unspecified> {
        SafeRand::from_entropy().map(Self).map_err(|_| Unspecified)
    }

    /// The next nonce.
    pub(crate) fn next(&mut self) -> Result<Nonce<{ super::NONCE_LEN }>, Unspecified> {
        Generatable::random(&mut self.0)
            .map(Nonce::new)
            .map_err(|_| Unspecified)
    }
}
