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
    AsProtectedRef, CipherText, Controlled, KeysetCipher, PassthroughFrame, Protected, SealedValue,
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

    /// Derives the query for `operator` on `field` of `plan`, from `input`,
    /// a JSON value. Resolves to the query as the transport bytes of a
    /// tree, in the form a record's field has: a map from the index's
    /// output key to its term. A range is a sequence of two terms.
    ///
    /// Stack Encrypt answers a query with a flat value today. The spike
    /// builds the tree here, to show a query read by the same deserializer
    /// and visitor as a record.
    #[napi(
        js_name = "spikeQueryTree",
        ts_return_type = "Promise<Result<Uint8Array, RecipherError>>"
    )]
    pub fn spike_query_tree<'e>(
        &self,
        env: &'e Env,
        plan: String,
        field: String,
        operator: String,
        input: String,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        let engine = Arc::clone(&self.engine);
        spawn(
            env,
            async move {
                with_engine!(&*engine, |cipher| {
                    query_tree(&cipher.default_keyset(), &plan, &field, &operator, &input).await
                })
            },
            |env, tree: Vec<u8>| Uint8Array::from(tree).into_unknown(env).map_err(not_made),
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
    // The codec writes each sealed value itself, into a buffer of the exact
    // length: a passthrough can hold plaintext, so the buffer must not grow.
    let len = frame::encoded_len(&tree).ok_or_else(|| unreadable(()))?;
    let mut out = Vec::with_capacity(len);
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
    let tree: StackCipherText = frame::decode_ciphertext_with(tree, |leaf| {
        SealedValue::from_bytes(leaf).map_err(|_| frame::CodecError)
    })
    .map_err(unreadable)?;
    let opened = dynamic::record::decrypt(keyset, tree, &plan, None)
        .map_err(|error| RecipherErrorFields::engine(&error))?
        .await
        .map_err(|error| RecipherErrorFields::engine(&error))?;
    let value: serde_json::Value = frame::serde::from_frame(opened.frame()).map_err(unreadable)?;
    serde_json::to_string(&value).map_err(unreadable)
}

async fn query_tree<K>(
    keyset: &KeysetCipher<'_, K>,
    plan: &str,
    field: &str,
    operator: &str,
    input: &str,
) -> Outcome<Vec<u8>>
where
    K: DataKeySource + IndexKeySource + Sync + 'static,
{
    let plan = plan_of(plan)?;
    let operator = dynamic::Op::parse(operator).ok_or_else(|| unreadable(()))?;
    let input = frame_of(input)?;
    let input = frame::Frame::parse(input.risky_ref()).map_err(unreadable)?;
    let answer = dynamic::query_term(keyset, &plan, field, operator, input, &dynamic::NoTargets)
        .map_err(|error| RecipherErrorFields::engine(&error))?
        .await
        .map_err(|error| RecipherErrorFields::engine(&error))?;
    let term = match answer.operand() {
        dynamic::Operand::One(term) => term_node(term)?,
        dynamic::Operand::Range { lo, hi } => {
            CipherText::Sequence(vec![term_node(lo)?, term_node(hi)?])
        }
        _ => return Err(unreadable(())),
    };
    let tree: StackCipherText = CipherText::Map(vec![(answer.index().key().to_owned(), term)]);
    let len = frame::encoded_len(&tree).ok_or_else(|| unreadable(()))?;
    let mut out = Vec::with_capacity(len);
    frame::encode_ciphertext(&tree, &mut out).map_err(unreadable)?;
    Ok(out)
}

/// A term's bytes as a passthrough node, as a record's field has them.
fn term_node(term: &[u8]) -> Outcome<StackCipherText> {
    let frame = frame::to_frame(term.to_vec()).map_err(unreadable)?;
    Ok(CipherText::Passthrough(PassthroughFrame(
        frame.risky_unwrap(),
    )))
}
