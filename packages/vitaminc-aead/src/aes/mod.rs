//! AES-256-GCM: the [`Cipher`](crate::Cipher) that seals and opens
//! [`LocalCipherText`](crate::LocalCipherText) leaves.
//!
//! Each leaf is `version ‖ nonce ‖ ciphertext ‖ tag`, under a fresh random
//! 96-bit nonce, with the wire version bound into the leaf's AAD.
//!
//! The backend is chosen when the crate is built: `aws-lc-rs` on native
//! targets, and RustCrypto's `aes-gcm` on `wasm32`. Both produce the same
//! bytes for the same inputs.
//!
//! ```rust
//! use vitaminc_aead::aes::{Aes256Cipher, Key};
//! use vitaminc_aead::{decrypt, encrypt};
//!
//! let cipher = Aes256Cipher::new(&Key::from([0u8; 32])).unwrap();
//! let sealed = encrypt("message", &cipher, "users:email").unwrap();
//! let opened: String = decrypt(&cipher, sealed, "users:email").unwrap();
//! assert_eq!(opened, "message");
//! ```
mod backend;
mod cipher;
mod key;

pub use cipher::Aes256Cipher;
pub use key::Key;
