use super::backend::{CipherKey, NONCE_LEN};
use super::Key;
use crate::seal::Cipher;
use crate::{
    CipherTextBuilder, Context, IntoAad, LocalCipherText, NonceGenerator, RandomNonceGenerator,
    Unspecified, WIRE_VERSION,
};
use vitaminc_protected::Protected;

/// Implements AES-256-GCM. Backend is selected at compile time:
/// `aws-lc-rs` on native targets, `aes-gcm` (RustCrypto) on `wasm32`.
///
/// This [`Cipher`] seals and opens one
/// tagged leaf under the AAD the walk derived for the leaf's place in the
/// tree, and nothing else. The container logic (element and entry AAD,
/// empty markers, the nothing-sealed refusal) lives once in
/// `crate::EncryptSink` and the opening walk, so a value encrypted
/// from static Rust seals the same tagged leaves a host value does and
/// every ciphertext is self-describing. Drive it with
/// [`crate::encrypt`](fn@crate::encrypt) and [`crate::decrypt`](fn@crate::decrypt).
///
/// The nonce generator is a `RefCell`, so the cipher is `!Sync`: it is
/// used from one thread at a time.
///
/// ```compile_fail,E0277
/// fn assert_sync<T: Sync>() {}
/// assert_sync::<recipher_aead::aes::Aes256Cipher>();
/// ```
pub struct Aes256Cipher {
    pub(crate) nonce_generator: RandomNonceGenerator<NONCE_LEN>,
    pub(crate) key: CipherKey,
}

impl Aes256Cipher {
    /// Construct a new AES-256-GCM cipher bound to the given [`Key`].
    ///
    /// A fresh random nonce generator is initialised for each cipher instance.
    /// Returns an error if the platform RNG cannot be seeded or the key cannot
    /// be loaded into the backend.
    pub fn new(key: &Key) -> Result<Self, Unspecified> {
        Ok(Self {
            nonce_generator: RandomNonceGenerator::init()?,
            key: key.cipher_key()?,
        })
    }
}

/// Seal one leaf: `version(1) ‖ nonce ‖ ciphertext ‖ tag`, with the wire
/// version bound into the AAD via `Context::for_leaf`.
///
pub(crate) fn seal_leaf<'a, A>(
    cipher: &Aes256Cipher,
    data: Protected<Vec<u8>>,
    aad: A,
) -> Result<LocalCipherText, Unspecified>
where
    A: IntoAad<'a>,
{
    let nonce = cipher.nonce_generator.generate()?;
    let nonce_bytes: [u8; NONCE_LEN] = nonce.as_ref().try_into().map_err(|_| Unspecified)?;
    // Outermost derivation: bind the wire version the builder prefixes to
    // the stored leaf — see `Context::for_leaf`.
    let aad = aad.into_aad().for_leaf(WIRE_VERSION);

    CipherTextBuilder::new()
        .append_nonce(nonce)
        .append_target_plaintext(data)
        .accepts_ciphertext_and_tag_ok(|mut buf| {
            cipher
                .key
                .seal(&nonce_bytes, aad.as_bytes(), &mut buf)
                .map(|()| buf)
        })
        .build()
}

/// Open one leaf sealed by [`seal_leaf`]: checks the wire version before
/// parsing, then verifies with the same `Context::for_leaf` derivation.
/// Only the current wire version opens.
pub(crate) fn open_leaf<'a, A>(
    cipher: &Aes256Cipher,
    ct: LocalCipherText,
    aad: A,
) -> Result<Protected<Vec<u8>>, Unspecified>
where
    A: IntoAad<'a>,
{
    // `read_version` rejects any other wire version before parsing; the
    // version is *also* bound under the tag (`for_leaf`, mirroring the seal
    // side), so a relabeled byte that parses still fails.
    let (nonce, reader) = ct.into_reader().read_version()?.read_nonce::<NONCE_LEN>()?;
    let nonce_bytes = nonce.into_inner();
    let aad = aad.into_aad().for_leaf(WIRE_VERSION);

    reader
        .accepts_plaintext_ok(|data| cipher.key.open(&nonce_bytes, aad.as_bytes(), data))
        .read()
}

impl Cipher for Aes256Cipher {
    type Leaf = LocalCipherText;
    type Error = Unspecified;

    fn seal(
        &self,
        plaintext: Protected<Vec<u8>>,
        aad: &Context<'_>,
    ) -> Result<LocalCipherText, Unspecified> {
        seal_leaf(self, plaintext, aad.clone())
    }

    fn open(
        &self,
        leaf: LocalCipherText,
        aad: &Context<'_>,
    ) -> Result<Protected<Vec<u8>>, Unspecified> {
        open_leaf(self, leaf, aad.clone())
    }
}

// Split cfgs (not `all(test, …)`) so cargo-mutants recognises the test
// module and skips it. The property tests draw random keys, which the
// wasm32 test harness cannot seed.
#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::unwrap_used)]
mod test;
