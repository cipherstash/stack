//! AES-256-GCM for one leaf.
//!
//! [`seal`] encrypts one leaf's plaintext under a data key and an AAD, and
//! [`open`] decrypts one. The bytes of a leaf are laid out as
//! [`leaf_layout`](crate::sealed::leaf_layout) says:
//! `version ‖ nonce ‖ ciphertext ‖ tag`. Each leaf has a fresh random
//! 96-bit nonce. The version is bound into the leaf's AAD.
//!
//! The backend is chosen when the crate is built:
//!
//! - On native targets, aws-lc-rs. It is FIPS-validated and uses the
//!   processor's AES instructions.
//! - On `wasm32`, RustCrypto's `aes-gcm`. It is pure Rust, so it builds
//!   without a C toolchain.
//!
//! Both follow RFC 5116 and produce the same bytes for the same inputs. The
//! `stack_encrypt_rust_crypto` cfg makes a native build use RustCrypto, so
//! its tests run on the host.

#[cfg(not(any(target_arch = "wasm32", stack_encrypt_rust_crypto)))]
mod aws_lc;
mod nonce;
#[cfg(any(target_arch = "wasm32", stack_encrypt_rust_crypto))]
mod rust_crypto;

#[cfg(not(any(target_arch = "wasm32", stack_encrypt_rust_crypto)))]
pub(crate) use aws_lc::CipherKey;
pub(crate) use nonce::{Nonce, Nonces};
#[cfg(any(target_arch = "wasm32", stack_encrypt_rust_crypto))]
pub(crate) use rust_crypto::CipherKey;

use crate::sealed::leaf_layout::{CipherTextBuilder, LocalCipherText, WIRE_VERSION};
use recipher_aead::{Context, Plaintext, Unspecified};

/// The length of an AES-256-GCM nonce, in bytes.
pub(crate) const NONCE_LEN: usize = 12;

/// Seal one leaf's plaintext under `key` and `aad`, with the next nonce of
/// `nonces`.
///
/// The leaf is `version ‖ nonce ‖ ciphertext ‖ tag`. The cipher
/// authenticates `aad` with the version bound into it by
/// [`Context::for_leaf`]. So a leaf whose version byte is changed does not
/// open.
pub(crate) fn seal(
    key: &CipherKey,
    nonces: &mut Nonces,
    plaintext: Plaintext,
    aad: &Context<'_>,
) -> Result<LocalCipherText, Unspecified> {
    let nonce = nonces.next()?;
    let nonce_bytes = nonce.into_inner();
    let aad = aad.for_leaf(WIRE_VERSION);

    CipherTextBuilder::new()
        .append_nonce(nonce)
        .append_target_plaintext(plaintext)
        .accepts_ciphertext_and_tag_ok(|mut buf| {
            key.seal(&nonce_bytes, aad.as_bytes(), &mut buf)
                .map(|()| buf)
        })
        .build()
}

/// Open one leaf sealed by [`seal`] under the same `key` and `aad`.
///
/// The version byte is read first, and a leaf of any other version is
/// refused before anything else is read. Only the current version opens.
pub(crate) fn open(
    key: &CipherKey,
    leaf: LocalCipherText,
    aad: &Context<'_>,
) -> Result<Plaintext, Unspecified> {
    let (nonce, reader) = leaf
        .into_reader()
        .read_version()?
        .read_nonce::<NONCE_LEN>()?;
    let nonce_bytes = nonce.into_inner();
    let aad = aad.for_leaf(WIRE_VERSION);

    reader
        .accepts_plaintext_ok(|data| key.open(&nonce_bytes, aad.as_bytes(), data))
        .read()
}

// Split cfgs, not `all(test, …)`, so cargo-mutants finds the test module
// and skips it.
#[cfg(test)]
mod tests;
