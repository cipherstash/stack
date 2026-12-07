//! Records as ciphertext trees: `keyset.encryptRecord` and
//! `cipher.decryptRecord`.
//!
//! A record is a JavaScript object of fields, or an array of them. A plan
//! names each field, the context it is encrypted under, and its outputs:
//! the sealed value, a passthrough, or search terms. `encryptRecord`
//! returns the record's ciphertext tree as transport bytes, which
//! TypeScript reads with `decodeCipherText`. `decryptRecord` takes a tree
//! back as transport bytes, and returns the record.
//!
//! Transport bytes are not a stored format.

use std::sync::Arc;

use napi::bindgen_prelude::{Object, PromiseRaw, ToNapiValue, Uint8Array, Unknown};
use napi::Env;
use stack_encrypt::dynamic::frame::{
    decode_ciphertext_with, encode_ciphertext, encoded_ciphertext_len, DecodeError,
};
use stack_encrypt::dynamic::record::{self, Plan};
use stack_encrypt::{AsProtectedRef, ErrorPayload, SealedValue, StackCipherText};
use vitaminc_protected::Protected;

use crate::cipher::Engine;
use crate::error::{Error, RecipherErrorFields};
use crate::js;
use crate::result::{not_made, refused, spawn, NativeResult};

/// Reads a plan from a JavaScript object, through the value bridge.
///
/// # Errors
///
/// Returns the value bridge's error for a value it cannot read, and Stack
/// Encrypt's error for a plan it refuses.
fn plan_of(env: &Env, plan: Unknown<'_>) -> NativeResult<Plan> {
    let frame = js::read(env, plan)?.into_buffer();
    Plan::from_frame(frame.as_protected_ref()).map_err(|error| RecipherErrorFields::engine(&error))
}

/// Encrypts `source` under the cipher's default keyset with `plan`, and
/// returns a promise of the tree's transport bytes.
pub(crate) fn encrypt<'e>(
    env: &'e Env,
    engine: &Arc<Engine>,
    source: Unknown<'_>,
    plan: Unknown<'_>,
) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
    let plan = match plan_of(env, plan) {
        Ok(plan) => plan,
        Err(error) => return refused(env, error),
    };
    let source = match js::read(env, source) {
        Ok(source) => source,
        Err(error) => return refused(env, error),
    };
    let engine = Arc::clone(engine);
    spawn(
        env,
        async move {
            crate::cipher::with_engine!(&*engine, |cipher| {
                let keyset = cipher.default_keyset();
                // Stack Encrypt reads the source before the key request, and
                // `encrypt` drops it, which wipes it.
                let pending = record::encrypt(&keyset, source, &plan)
                    .map_err(|error| RecipherErrorFields::engine(&error))?;
                let tree = pending
                    .await
                    .map_err(|error| RecipherErrorFields::engine(&error))?;
                encode(&tree)
            })
        },
        |env, bytes| Uint8Array::from(bytes).into_unknown(env).map_err(not_made),
    )
}

/// Decrypts the tree in `tree`, transport bytes, with `plan`, through the
/// whole cipher. Returns a promise of the record.
pub(crate) fn decrypt<'e>(
    env: &'e Env,
    engine: &Arc<Engine>,
    tree: Unknown<'_>,
    plan: Unknown<'_>,
) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
    // The bytes hold each passthrough's plaintext, so the copy is wiped
    // when it is dropped.
    let Some(bytes) = crate::ciphertext::bytes_of(tree).map(Protected::from) else {
        return refused(env, Error::NotATree.into());
    };
    let tree = match decode(bytes.as_protected_ref().risky_ref()) {
        Ok(tree) => tree,
        Err(error) => return refused(env, error),
    };
    let plan = match plan_of(env, plan) {
        Ok(plan) => plan,
        Err(error) => return refused(env, error),
    };
    let engine = Arc::clone(engine);
    spawn(
        env,
        async move {
            crate::cipher::with_engine!(&*engine, |cipher| {
                let pending = record::decrypt(&**cipher, tree, &plan, None)
                    .map_err(|error| RecipherErrorFields::engine(&error))?;
                pending
                    .await
                    .map_err(|error| RecipherErrorFields::engine(&error))
            })
        },
        js::build,
    )
}

/// Writes a tree as transport bytes, in a buffer of exactly its length. A
/// passthrough holds plaintext, and a buffer that grew would leave a copy
/// of it behind. A buffer that a failed write leaves part-written is
/// wiped.
fn encode(tree: &StackCipherText) -> NativeResult<Vec<u8>> {
    let len = encoded_ciphertext_len(tree).map_err(|_| Error::BuildValue)?;
    let mut out = Vec::with_capacity(len);
    if encode_ciphertext(tree, &mut out).is_err() {
        drop(Protected::from(out));
        return Err(Error::BuildValue.into());
    }
    Ok(out)
}

/// Reads transport bytes as a tree. Each leaf is read in the sealed value's
/// byte format.
///
/// # Errors
///
/// Returns `recipher_js::not_a_tree` for bytes that are not one tree. A
/// malformed tree is reported as malformed, even when a leaf before the
/// fault is not in the sealed format. Otherwise, a refused leaf is
/// reported with its own error.
fn decode(bytes: &[u8]) -> NativeResult<StackCipherText> {
    decode_ciphertext_with(bytes, SealedValue::from_bytes).map_err(|error| match error {
        DecodeError::Malformed => Error::NotATree.into(),
        DecodeError::RefusedLeaf(error) => {
            RecipherErrorFields::diagnostic(&error, Some(error.payload()))
        }
    })
}
