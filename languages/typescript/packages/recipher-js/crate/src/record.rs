//! Records as ciphertext trees: the [`RecordPlan`] handle,
//! `keyset.encryptRecord`, and `decryptRecord` on a cipher or a keyset.
//!
//! A record is a JavaScript object of fields, or an array of them. A plan
//! names each field, the context it is encrypted under, and its outputs:
//! the sealed value, a passthrough, or search terms. `RecordPlan.read`
//! reads a plan once, and stack-encrypt checks it then. `encryptRecord`
//! returns the record's ciphertext tree as transport bytes, which
//! TypeScript reads with `decodeCipherText`. `decryptRecord` takes a tree
//! back as transport bytes, and returns the record.
//!
//! Transport bytes are not a stored format.

use std::sync::Arc;

use napi::bindgen_prelude::{
    JavaScriptClassExt, JsValue, Object, PromiseRaw, ToNapiValue, Uint8Array, Unknown,
};
use napi::Env;
use napi_derive::napi;
use stack_encrypt::dynamic::frame::OwnedFrame;
use stack_encrypt::dynamic::frame::{
    decode_ciphertext_with, encode_ciphertext, encoded_ciphertext_len, DecodeError,
};
use stack_encrypt::dynamic::record::{self, Plan};
use stack_encrypt::{AsProtectedRef, ErrorPayload, SealedValue, StackCipherText};
use vitaminc_protected::{Buffer, OpaqueDebug, Protected};

use crate::cipher::{Confined, Engine};
use crate::error::{Error, RecipherErrorFields};
use crate::js;
use crate::result::{not_made, refused, settle, spawn, NativeResult};

/// The native handle of a record plan that stack-encrypt has read and
/// checked. The package makes one for each record declaration, and reuses
/// it for every call with that declaration. napi-rs gives the handle no
/// constructor.
#[napi]
#[derive(OpaqueDebug)]
pub struct RecordPlan {
    plan: Arc<Plan>,
}

#[napi]
impl RecordPlan {
    /// Reads a plan from a JavaScript object, through the value bridge, and
    /// checks it. The check needs no cipher and makes no request.
    ///
    /// Fails with the value bridge's error for a value it cannot read, and
    /// with stack-encrypt's error for a plan it refuses. This method does
    /// not throw.
    #[napi(ts_args_type = "plan: object", ts_return_type = "Result<RecordPlan>")]
    pub fn read<'e>(env: &'e Env, plan: Unknown<'_>) -> napi::Result<Object<'e>> {
        settle(env, plan_of(env, plan), plan_value)
    }

    /// Returns the plan of one field of this plan, alone. A value of that
    /// field then encrypts and decrypts without the rest of its record,
    /// under the same context as in the record.
    ///
    /// Fails with `recipher_js::no_field` for a name that is not a field of
    /// this plan. Fails with stack-encrypt's error for a field that makes
    /// no plan alone. This method does not throw.
    #[napi(ts_return_type = "Result<RecordPlan>")]
    pub fn field<'e>(&self, env: &'e Env, name: String) -> napi::Result<Object<'e>> {
        settle(env, one_field(&self.plan, &name), plan_value)
    }

    /// Returns the type's name.
    #[napi(js_name = "toString")]
    pub fn describe(&self) -> &'static str {
        "RecordPlan"
    }
}

/// Returns the JavaScript value of a new plan handle.
fn plan_value(env: &Env, plan: Plan) -> NativeResult<Unknown<'_>> {
    Ok(RecordPlan {
        plan: Arc::new(plan),
    }
    .into_instance(env)
    .map_err(not_made)?
    .to_unknown())
}

/// Returns the plan of the field `name` of `plan`, with the plan's
/// bindings.
fn one_field(plan: &Plan, name: &str) -> NativeResult<Plan> {
    let field = plan
        .fields()
        .iter()
        .find(|field| field.name() == name)
        .ok_or(Error::NoField)?;
    Plan::new(vec![field.clone()])
        .and_then(|alone| alone.with_bindings(plan.bindings().to_vec()))
        .map_err(|error| RecipherErrorFields::engine(&error))
}

/// Returns the frame of a passthrough value, for a passthrough node of a
/// ciphertext tree. The value bridge reads the value, as it reads a field
/// of a record. A passthrough value is not encrypted.
///
/// Fails with the value bridge's error for a value it cannot read. This
/// function does not throw.
#[napi(ts_args_type = "value: Plain", ts_return_type = "Result<Uint8Array>")]
pub fn passthrough_frame<'e>(env: &'e Env, value: Unknown<'_>) -> napi::Result<Object<'e>> {
    settle(env, js::read_plain(env, value), |env, frame| {
        Uint8Array::from(frame.frame().as_bytes().to_vec())
            .into_unknown(env)
            .map_err(not_made)
    })
}

/// Returns the value of a passthrough node's frame, as the value bridge
/// builds it.
///
/// Fails with `recipher_js::not_a_frame` when `frame` is not a
/// `Uint8Array` of one frame. This function does not throw.
#[napi(ts_args_type = "frame: Uint8Array", ts_return_type = "Result<Plain>")]
pub fn passthrough_value<'e>(env: &'e Env, frame: Unknown<'_>) -> napi::Result<Object<'e>> {
    settle(env, frame_of(frame), js::build)
}

/// Reads bytes as the frame of one value.
fn frame_of(bytes: Unknown<'_>) -> NativeResult<OwnedFrame> {
    let bytes = crate::ciphertext::bytes_of(bytes)
        .map(Protected::from)
        .ok_or(Error::NotAFrame)?;
    let bytes = bytes.as_protected_ref();
    let mut buffer = Buffer::with_capacity(bytes.risky_ref().len());
    buffer.extend_from_slice(bytes.risky_ref());
    OwnedFrame::from_buffer(buffer).map_err(|_| Error::NotAFrame.into())
}

/// Reads a plan from a JavaScript object, through the value bridge.
///
/// # Errors
///
/// Returns the value bridge's error for a value it cannot read, and
/// stack-encrypt's error for a plan it refuses.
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
    plan: &RecordPlan,
) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
    let plan = Arc::clone(&plan.plan);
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

/// Decrypts the tree in `tree`, transport bytes, with `plan`. Returns a
/// promise of the record. `confined` says whether the tree's ciphertexts may
/// be from any of the cipher's keysets, or only from its default keyset.
pub(crate) fn decrypt<'e>(
    env: &'e Env,
    engine: &Arc<Engine>,
    tree: Unknown<'_>,
    plan: &RecordPlan,
    confined: Confined,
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
    let plan = Arc::clone(&plan.plan);
    let engine = Arc::clone(engine);
    spawn(
        env,
        async move {
            crate::cipher::with_engine!(&*engine, |cipher| {
                let opened = match confined {
                    Confined::No => {
                        record::decrypt(&**cipher, tree, &plan, None)
                            .map_err(|error| RecipherErrorFields::engine(&error))?
                            .await
                    }
                    Confined::ToDefault => {
                        let keyset = cipher.default_keyset();
                        record::decrypt(&keyset, tree, &plan, None)
                            .map_err(|error| RecipherErrorFields::engine(&error))?
                            .await
                    }
                };
                opened.map_err(|error| RecipherErrorFields::engine(&error))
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
