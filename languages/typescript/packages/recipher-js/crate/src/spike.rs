//! A spike, not for merging. Two calls that put a ciphertext tree across
//! the boundary as bytes, so that TypeScript can read it with a visitor.
//!
//! `spikeEncryptRecords` encrypts records under a plan and returns the tree
//! in the transport codec, as the Go binding's guest does. No EQL code runs
//! here: the plan lists outputs, and the TypeScript type builds its value.
//! `spikeDecryptRecords` takes a tree back and returns the records as JSON.
//!
//! The plan and the records cross as JSON text to keep the spike small. The
//! real calls would read JavaScript values, as `Keyset::encrypt` does.

use std::sync::Arc;

use napi::bindgen_prelude::{Object, PromiseRaw, ToNapiValue, Uint8Array};
use napi::Env;
use napi_derive::napi;
use stack_encrypt::dynamic::{self, frame};
use stack_encrypt::kms::{DataKeySource, IndexKeySource};
use stack_encrypt::{
    AsProtectedRef, CipherText, Controlled, KeysetCipher, Node, Protected, SealedValue,
    StackCipherText,
};

use super::{Engine, Keyset};
use crate::error::{Error, RecipherErrorFields};
use crate::outcome::{not_made, spawn, Outcome};

#[napi]
impl Keyset {
    /// Encrypts `records`, a JSON array of objects, under `plan`, a plan as
    /// JSON. Resolves to the transport bytes of one ciphertext tree.
    #[napi(
        js_name = "spikeEncryptRecords",
        ts_return_type = "Promise<Result<Uint8Array, RecipherError>>"
    )]
    pub fn spike_encrypt_records<'e>(
        &self,
        env: &'e Env,
        plan: String,
        records: String,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        let engine = Arc::clone(&self.engine);
        spawn(
            env,
            async move {
                with_engine!(&*engine, |cipher| {
                    encrypt_records(&cipher.default_keyset(), &plan, &records).await
                })
            },
            |env, tree: Vec<u8>| Uint8Array::from(tree).into_unknown(env).map_err(not_made),
        )
    }

    /// Decrypts `tree`, the transport bytes of a ciphertext tree, under
    /// `plan`. Resolves to the records as JSON text.
    #[napi(
        js_name = "spikeDecryptRecords",
        ts_return_type = "Promise<Result<string, RecipherError>>"
    )]
    pub fn spike_decrypt_records<'e>(
        &self,
        env: &'e Env,
        plan: String,
        tree: Uint8Array,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        let engine = Arc::clone(&self.engine);
        let tree = tree.to_vec();
        spawn(
            env,
            async move {
                with_engine!(&*engine, |cipher| {
                    decrypt_records(&cipher.default_keyset(), &plan, &tree).await
                })
            },
            |env, records: String| records.into_unknown(env).map_err(not_made),
        )
    }
}

/// The spike has one error for an input it cannot read.
fn unreadable<E>(_: E) -> RecipherErrorFields {
    Error::BuildValue.into()
}

/// JSON text as a transport frame.
fn frame_of(json: &str) -> Outcome<Protected<Vec<u8>>> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(unreadable)?;
    let buffer = frame::serde::to_vec(&value).map_err(unreadable)?;
    Ok(Protected::new(buffer.risky_ref().to_vec()))
}

fn plan_of(json: &str) -> Outcome<dynamic::record::Plan> {
    let bytes = frame_of(json)?;
    dynamic::record::plan(bytes.as_protected_ref().as_deref())
        .map_err(|error| RecipherErrorFields::engine(&error))
}

async fn encrypt_records<K>(
    keyset: &KeysetCipher<'_, K>,
    plan: &str,
    records: &str,
) -> Outcome<Vec<u8>>
where
    K: DataKeySource + IndexKeySource + Sync + 'static,
{
    let plan = plan_of(plan)?;
    let source = frame_of(records)?;
    let source = frame::Frame::parse(source.risky_ref()).map_err(unreadable)?;
    let tree = dynamic::record::encrypt(keyset, source, &plan)
        .map_err(|error| RecipherErrorFields::engine(&error))?
        .await
        .map_err(|error| RecipherErrorFields::engine(&error))?;
    let tree = map_leaves(tree, &mut |leaf: SealedValue| {
        Ok::<_, RecipherErrorFields>(leaf.to_bytes())
    })?;
    let mut out = Vec::new();
    frame::encode_ciphertext(&tree, &mut out).map_err(unreadable)?;
    Ok(out)
}

async fn decrypt_records<K>(
    keyset: &KeysetCipher<'_, K>,
    plan: &str,
    tree: &[u8],
) -> Outcome<String>
where
    K: DataKeySource + IndexKeySource + Sync + 'static,
{
    let plan = plan_of(plan)?;
    let tree: Node<Vec<u8>> = frame::decode_ciphertext(tree).map_err(unreadable)?;
    let tree: StackCipherText = map_leaves(tree, &mut |leaf: Vec<u8>| {
        SealedValue::from_bytes(&leaf).map_err(unreadable)
    })?;
    let opened = dynamic::record::decrypt(keyset, tree, &plan, None)
        .map_err(|error| RecipherErrorFields::engine(&error))?
        .await
        .map_err(|error| RecipherErrorFields::engine(&error))?;
    let value: serde_json::Value = frame::serde::from_frame(opened.frame()).map_err(unreadable)?;
    serde_json::to_string(&value).map_err(unreadable)
}

/// Rebuilds a tree with every leaf run through `leaf`.
fn map_leaves<A, B, E>(
    tree: Node<A>,
    leaf: &mut impl FnMut(A) -> Result<B, E>,
) -> Result<Node<B>, E> {
    Ok(match tree {
        CipherText::Single(l) => CipherText::Single(leaf(l)?),
        CipherText::EmptySequence(l) => CipherText::EmptySequence(leaf(l)?),
        CipherText::EmptyMap(l) => CipherText::EmptyMap(leaf(l)?),
        CipherText::Sequence(items) => CipherText::Sequence(
            items
                .into_iter()
                .map(|item| map_leaves(item, leaf))
                .collect::<Result<_, E>>()?,
        ),
        CipherText::Map(entries) => CipherText::Map(
            entries
                .into_iter()
                .map(|(key, value)| Ok((key, map_leaves(value, leaf)?)))
                .collect::<Result<_, E>>()?,
        ),
        CipherText::Passthrough(frame) => CipherText::Passthrough(frame),
    })
}
