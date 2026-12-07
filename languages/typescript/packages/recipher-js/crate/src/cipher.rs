//! The [`Cipher`] and [`Keyset`] handles, and the calls that run on
//! stack-encrypt.
//!
//! Each call reads its arguments on the JavaScript thread. The call then
//! runs the engine's future on napi's runtime. The future owns everything
//! it uses: the engine and the values read. Every `Cipher` and `Keyset`
//! object of one cipher shares the same engine.
//!
//! `spawn_future_with_callback` requires the future to be `Send` and
//! `'static`. So this module compiles only because the engine's pending
//! calls are `Send` and `'static` too.

use std::sync::Arc;

use napi::bindgen_prelude::{
    FromNapiValue, JavaScriptClassExt, JsValue, Object, PromiseRaw, ToNapiValue, Unknown,
};
use napi::{Env, ValueType};
use napi_derive::napi;
use recipher_aead::plaintext::SealedNull;
use stack_encrypt::dynamic::{frame::OwnedFrame, value, Found, Reason, ValueKind};
use stack_encrypt::kms::{DataKeySource, IndexKeySource, StackKms};
use stack_encrypt::{CipherRef, DecryptFrom, KeysetCipher, Pending, StackCipher};
use vitaminc_protected::OpaqueDebug;

use crate::ciphertext::{Ciphertext, Declared};
use crate::error::{Error, RecipherErrorFields};
use crate::js;
use crate::json::Json;
use crate::record::RecordPlan;
use crate::result::{not_made, refused, spawn, NativeResult};

/// The engine's cipher, with the key source it was built with. A napi class
/// cannot be generic, so each key source is one variant.
#[derive(OpaqueDebug)]
pub(crate) enum Engine {
    /// Keys from ZeroKMS, with the credentials the engine found.
    Detected(Box<StackCipher<StackKms<stack_auth::AutoStrategy>>>),
    /// Keys from the engine's deterministic test key source.
    #[cfg(feature = "testing")]
    Testing(Box<StackCipher<stack_encrypt::kms::DeterministicSource>>),
}

/// Runs `$body` with `$cipher` bound to the engine's cipher, for either key
/// source.
macro_rules! with_engine {
    ($engine:expr, |$cipher:ident| $body:expr) => {
        match $engine {
            Engine::Detected($cipher) => $body,
            #[cfg(feature = "testing")]
            Engine::Testing($cipher) => $body,
        }
    };
}
pub(crate) use with_engine;

/// The native handle of a cipher: stack-encrypt's cipher, and the keysets
/// it can use. The package's `Cipher` class, in `src/cipher.ts`, holds one
/// and documents the API. napi-rs gives the handle no constructor.
#[napi]
#[derive(OpaqueDebug)]
pub struct Cipher {
    engine: Arc<Engine>,
}

/// The native handle of a keyset. The package's `Keyset` class, in
/// `src/cipher.ts`, holds one and documents the API. napi-rs gives the
/// handle no constructor.
#[napi]
#[derive(OpaqueDebug)]
pub struct Keyset {
    engine: Arc<Engine>,
}

#[napi]
impl Cipher {
    /// Makes a cipher that gets its keys from ZeroKMS, with the credentials
    /// stack-encrypt detects. Resolves to stack-encrypt's error when it
    /// cannot. The promise does not reject.
    #[napi(ts_return_type = "Promise<Result<Cipher>>")]
    pub fn create(env: &Env) -> napi::Result<PromiseRaw<'_, Object<'_>>> {
        spawn(
            env,
            async {
                StackCipher::with_detected_credentials()
                    .await
                    .map(|cipher| Engine::Detected(Box::new(cipher)))
                    .map_err(|error| RecipherErrorFields::engine(&error))
            },
            cipher_value,
        )
    }

    /// Returns the handle of the client's default keyset.
    #[napi]
    pub fn default_keyset(&self) -> Keyset {
        Keyset {
            engine: Arc::clone(&self.engine),
        }
    }

    /// Decrypts a ciphertext, or an array of them, made under any of this
    /// cipher's keysets. Fails with `recipher_js::not_a_ciphertext` for an
    /// argument, or an element, that is not a ciphertext. The promise does
    /// not reject.
    #[napi(
        ts_args_type = "ciphertexts: Ciphertext | readonly Ciphertext[]",
        ts_return_type = "Promise<Result<OpenedValue | OpenedValue[]>>"
    )]
    pub fn decrypt<'e>(
        &self,
        env: &'e Env,
        ciphertext: Unknown<'_>,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        open(env, &self.engine, ciphertext, Confined::No)
    }

    /// Decrypts a record from its ciphertext tree, with the plan it was
    /// encrypted with. `tree` is the transport bytes that
    /// `keyset.encryptRecord` returned. The record can be from any of this
    /// cipher's keysets. A batch of records decrypts to an array of
    /// records.
    ///
    /// Only the sealed fields and the passthrough fields come back. A search
    /// term is one-way.
    ///
    /// Resolves to a failure with the code `recipher_js::not_a_tree` when
    /// `tree` is not a `Uint8Array` of one ciphertext tree. A plan
    /// that does not fit the tree is Stack Encrypt's error. The promise
    /// does not reject.
    #[napi(
        ts_args_type = "tree: Uint8Array, plan: RecordPlan",
        ts_return_type = "Promise<Result<OpenedRecord | OpenedRecord[]>>"
    )]
    pub fn decrypt_record<'e>(
        &self,
        env: &'e Env,
        tree: Unknown<'_>,
        plan: &RecordPlan,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        crate::record::decrypt(env, &self.engine, tree, plan, Confined::No)
    }

    /// Returns the type's name.
    #[napi(js_name = "toString")]
    pub fn describe(&self) -> &'static str {
        "Cipher"
    }
}

#[napi]
impl Keyset {
    /// Encrypts a value, or an array of values, under this keyset. The
    /// options are absent or `{ kind }`. The package's `Keyset.encrypt`
    /// documents which values are accepted and how each is encrypted.
    ///
    /// Every refusal is a failure with its code, before any key is
    /// requested. The promise does not reject.
    #[napi(
        ts_args_type = "values: Encryptable | readonly Encryptable[], options?: EncryptOptions",
        ts_return_type = "Promise<Result<Ciphertext | Ciphertext[]>>"
    )]
    pub fn encrypt<'e>(
        &self,
        env: &'e Env,
        value: Unknown<'_>,
        options: Unknown<'_>,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        let declared = match crate::ciphertext::declared_kind(env, options) {
            Ok(declared) => declared,
            Err(error) => return refused(env, error),
        };
        let (many, values) = match js::elements(env, value) {
            Some(Ok(elements)) => (true, elements),
            Some(Err(error)) => return refused(env, error),
            None => (false, vec![value]),
        };
        let mut sealable = Vec::with_capacity(values.len());
        let mut opens_as = Vec::with_capacity(values.len());
        for value in values {
            match one_value(env, value, declared) {
                Ok((value, kind)) => {
                    sealable.push(value);
                    opens_as.push(kind);
                }
                Err(error) => return refused(env, error),
            }
        }
        let engine = Arc::clone(&self.engine);
        spawn(
            env,
            async move {
                with_engine!(&*engine, |cipher| {
                    seal(&cipher.default_keyset(), sealable).await
                })
            },
            move |env, sealed| {
                let mut instances = sealed
                    .into_iter()
                    .zip(opens_as)
                    .map(|(sealed, opens_as)| {
                        Ok(Ciphertext::new(sealed, opens_as)
                            .into_instance(env)
                            .map_err(not_made)?
                            .to_unknown())
                    })
                    .collect::<NativeResult<Vec<_>>>()?;
                if many {
                    return instances.into_unknown(env).map_err(not_made);
                }
                instances.pop().ok_or_else(|| Error::NoResult.into())
            },
        )
    }

    /// Decrypts a ciphertext made under this keyset, or an array of them. A
    /// ciphertext of another keyset fails with the code
    /// `stack_encrypt::foreign_keyset`, before any key is requested. The
    /// promise does not reject.
    #[napi(
        ts_args_type = "ciphertexts: Ciphertext | readonly Ciphertext[]",
        ts_return_type = "Promise<Result<OpenedValue | OpenedValue[]>>"
    )]
    pub fn decrypt<'e>(
        &self,
        env: &'e Env,
        ciphertext: Unknown<'_>,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        open(env, &self.engine, ciphertext, Confined::ToDefault)
    }

    /// Encrypts a record with a plan, and returns the record's ciphertext
    /// tree as transport bytes. Read the tree with `decodeCipherText`.
    ///
    /// A record is an object of fields, or an array of them for a batch. The
    /// plan names each field: the context it is encrypted under, its
    /// outputs, and its type. For example:
    ///
    /// ```ts
    /// { age: { context: ['users', 'age'], outputs: ['c', 'eq'], type: 'uint32' } }
    /// ```
    ///
    /// The keyset makes one key request for the whole call. Transport bytes
    /// are not a stored format: store what a type builds from the tree, not
    /// the bytes. A passthrough field is plaintext in the bytes.
    ///
    /// A plan that Stack Encrypt refuses, or a record that does not fit the
    /// plan, resolves to Stack Encrypt's error. That includes a whole
    /// `number` outside the safe range, 2^53 - 1 either side of zero, in a
    /// field of an integer type: pass that integer as a `bigint`. The
    /// promise does not reject.
    #[napi(
        ts_args_type = "record: RecordFields | readonly RecordFields[], plan: RecordPlan",
        ts_return_type = "Promise<Result<Uint8Array>>"
    )]
    pub fn encrypt_record<'e>(
        &self,
        env: &'e Env,
        record: Unknown<'_>,
        plan: &RecordPlan,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        crate::record::encrypt(env, &self.engine, record, plan)
    }

    /// Decrypts a record from its ciphertext tree, as `cipher.decryptRecord`
    /// does, but only a record made under this keyset. A ciphertext of
    /// another keyset fails with the code `stack_encrypt::foreign_keyset`,
    /// before any key is requested. The promise does not reject.
    #[napi(
        ts_args_type = "tree: Uint8Array, plan: RecordPlan",
        ts_return_type = "Promise<Result<OpenedRecord | OpenedRecord[]>>"
    )]
    pub fn decrypt_record<'e>(
        &self,
        env: &'e Env,
        tree: Unknown<'_>,
        plan: &RecordPlan,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        crate::record::decrypt(env, &self.engine, tree, plan, Confined::ToDefault)
    }

    /// Returns the type's name.
    #[napi(js_name = "toString")]
    pub fn describe(&self) -> &'static str {
        "Keyset"
    }
}

/// Makes a cipher over the engine's deterministic test keys, from a 32-byte
/// seed. Every key is derived from the seed and the value's context. So a
/// value encrypted by one test cipher decrypts in another with the same
/// seed.
///
/// The test cipher needs no credentials and makes no request. Anyone who
/// knows the seed can derive its keys.
///
/// Only the debug build of the adapter has the test cipher. In any
/// other build, the promise resolves to a failure with the code
/// `recipher_js::no_testing`. A seed that is not 32 bytes is a failure with the
/// code `recipher_js::testing_seed`. The promise does not reject.
///
/// Call `testCipher()` from `@cipherstash/recipher/testing` rather than
/// this function.
#[napi(
    ts_args_type = "seed: Uint8Array",
    ts_return_type = "Promise<Result<Cipher>>"
)]
pub fn create_testing<'e>(
    env: &'e Env,
    seed: Unknown<'_>,
) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
    let seed = crate::ciphertext::bytes_of(seed).and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
    let Some(seed) = seed else {
        return refused(env, Error::TestingSeed.into());
    };
    testing(env, seed)
}

#[cfg(feature = "testing")]
fn testing(env: &Env, seed: [u8; 32]) -> napi::Result<PromiseRaw<'_, Object<'_>>> {
    spawn(
        env,
        async move {
            StackCipher::builder()
                .kms(stack_encrypt::kms::DeterministicSource::new(seed))
                .init()
                .await
                .map(|cipher| Engine::Testing(Box::new(cipher)))
                .map_err(|error| RecipherErrorFields::engine(&error))
        },
        cipher_value,
    )
}

#[cfg(not(feature = "testing"))]
fn testing(env: &Env, _seed: [u8; 32]) -> napi::Result<PromiseRaw<'_, Object<'_>>> {
    refused(env, Error::NoTesting.into())
}

/// Returns the JavaScript value of a new cipher.
fn cipher_value(env: &Env, engine: Engine) -> NativeResult<Unknown<'_>> {
    Ok(Cipher {
        engine: Arc::new(engine),
    }
    .into_instance(env)
    .map_err(not_made)?
    .to_unknown())
}

/// The keysets whose values a decrypt call accepts.
#[derive(Clone, Copy)]
pub(crate) enum Confined {
    /// Any of the cipher's keysets.
    No,
    /// Only the default keyset.
    ToDefault,
}

/// Decrypts a ciphertext, or an array of them, for `cipher.decrypt` and
/// `keyset.decrypt`.
fn open<'e>(
    env: &'e Env,
    engine: &Arc<Engine>,
    value: Unknown<'_>,
    confined: Confined,
) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
    let (many, values) = match js::elements(env, value) {
        Some(Ok(elements)) => (true, elements),
        Some(Err(error)) => return refused(env, error),
        None => (false, vec![value]),
    };
    let mut ciphertexts = Vec::with_capacity(values.len());
    for value in values {
        match Ciphertext::of(env, value) {
            Some(ciphertext) => ciphertexts.push(ciphertext),
            None => return refused(env, Error::NotACiphertext.into()),
        }
    }
    let sealed = ciphertexts
        .iter()
        .map(|ciphertext| ciphertext.sealed().clone())
        .collect();
    let engine = Arc::clone(engine);
    spawn(
        env,
        async move {
            let opened = open_in(&engine, sealed, confined).await?;
            opened
                .into_iter()
                .zip(&ciphertexts)
                .map(|(value, ciphertext)| ciphertext.opened(value))
                .collect::<NativeResult<Vec<_>>>()
        },
        move |env, opened| {
            let mut values = opened
                .into_iter()
                .map(|value| js::build_opened(env, value))
                .collect::<NativeResult<Vec<_>>>()?;
            if many {
                return values.into_unknown(env).map_err(not_made);
            }
            values.pop().ok_or_else(|| Error::NoResult.into())
        },
    )
}

/// Decrypts ciphertexts through `engine`: through the whole cipher, or
/// through its default keyset only, as `confined` says.
pub(crate) async fn open_in(
    engine: &Engine,
    sealed: Vec<stack_encrypt::Ciphertext>,
    confined: Confined,
) -> NativeResult<Vec<OwnedFrame>> {
    with_engine!(engine, |cipher| match confined {
        Confined::No => unseal(&**cipher, sealed).await,
        Confined::ToDefault => unseal(&cipher.default_keyset(), sealed).await,
    })
}

/// One value to encrypt, as the engine's `dynamic::value::encrypt` takes
/// it: a frame, and the kind declared for the value.
///
/// The frame is plaintext. It wipes its bytes when it is dropped, and
/// `Debug` hides it.
#[derive(OpaqueDebug)]
pub(crate) struct Sealable {
    /// The value, as the bridge read it. A `Json`'s document is its JSON
    /// text.
    pub(crate) value: OwnedFrame,
    /// The kind declared for the value. `None` stores the value as the
    /// bridge read it. Whether the kind is nullable decides only the help of
    /// a refused null: the engine reads the kind alone.
    pub(crate) kind: Option<Declared>,
}

/// Returns one value to encrypt, and the kind its ciphertext decrypts as.
///
/// `declared` is the kind the caller declared, if any. A value with a
/// declared kind decrypts as that kind. A `Json`'s document is declared as
/// JSON, and decrypts as JSON. Any other value with no declared kind
/// decrypts as the type it was encrypted as.
///
/// # Errors
///
/// Returns `recipher_js::json_kind` for a `Json` declared as another kind,
/// and for `json` declared for a value that is not a `Json`. The engine
/// would take a string declared as `json` as the text of a document, so a
/// string could become a document without `json(..)`.
///
/// Returns `recipher_js::null_value` for a `null`, unless the kind declared
/// is `nullable(..)` of a fixed-width kind. That `null` becomes a typed null
/// of the kind, as a record field with `"null": "sealed"` stores one, and
/// the engine decides whether to encrypt it.
///
/// Returns `recipher_js::unsafe_integer` for a whole `number` outside the
/// safe range declared as an integer kind. The engine converts the
/// `number` exactly, but the `number` may not hold the digits that were
/// written: `12345678901234567890` is the `number` `12345678901234567168`.
/// `json(..)` refuses the same numbers.
fn one_value(
    env: &Env,
    value: Unknown<'_>,
    declared: Option<Declared>,
) -> NativeResult<(Sealable, Option<Declared>)> {
    let kind = declared.map(|declared| declared.kind);
    if let Some(text) = Json::of(env, value) {
        if kind.is_some_and(|kind| kind != ValueKind::Json) {
            return Err(Error::JsonKind.into());
        }
        let declared = declared.unwrap_or(Declared::plain(ValueKind::Json));
        let sealable = Sealable {
            value: text?,
            kind: Some(declared),
        };
        return Ok((sealable, Some(declared)));
    }
    if value.get_type().ok() == Some(ValueType::Null) {
        let sealable = Sealable {
            value: typed_null(declared).ok_or_else(|| Error::null_value(declared))?,
            kind: declared,
        };
        return Ok((sealable, declared));
    }
    if kind == Some(ValueKind::Json) {
        return Err(Error::JsonKind.into());
    }
    if kind.is_some_and(crate::ciphertext::integer) && unsafe_number(value) {
        return Err(Error::UnsafeInteger.into());
    }
    let sealable = Sealable {
        value: js::read(env, value)?,
        kind: declared,
    };
    Ok((sealable, declared))
}

/// Returns the null to give the engine for a `null` declared as `declared`:
/// a typed null of the kind, as long as a value of it, when the kind is
/// `nullable(..)` of a fixed-width kind. A boolean's null is the plain
/// null, which is already as long as a boolean. Returns `None` for any
/// other `null`, which is refused.
pub(crate) fn typed_null(declared: Option<Declared>) -> Option<OwnedFrame> {
    let declared = declared.filter(|declared| declared.nullable)?;
    match declared.kind.sealed_null()? {
        SealedNull::Typed(ty) => Some(OwnedFrame::typed_null(ty)),
        SealedNull::Plain => Some(OwnedFrame::null()),
    }
}

/// 2^53 - 1, JavaScript's `Number.MAX_SAFE_INTEGER`. A `number` stores
/// every whole number up to it exactly.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// Returns whether `value` is a finite `number` outside the safe range,
/// 2^53 - 1 either side of zero. Every such `number` is whole.
fn unsafe_number(value: Unknown<'_>) -> bool {
    if value.get_type().ok() != Some(ValueType::Number) {
        return false;
    }
    f64::from_unknown(value)
        .is_ok_and(|number| number.is_finite() && number.abs() > MAX_SAFE_INTEGER)
}

/// Encrypts values under `keyset`, with the engine's
/// `dynamic::value::encrypt`. Each value becomes one ciphertext with its own
/// data key. Rust's typed `keyset.decrypt` decrypts each ciphertext. The
/// function merges the calls, so all the values use one key request,
/// however many there are.
///
/// The engine checks each value before any key request. If it refuses one
/// value, no value is encrypted.
pub(crate) async fn seal<K>(
    keyset: &KeysetCipher<'_, K>,
    values: Vec<Sealable>,
) -> NativeResult<Vec<stack_encrypt::Ciphertext>>
where
    K: DataKeySource + IndexKeySource + Sync + 'static,
{
    let calls = values
        .iter()
        .map(|sealable| {
            let kind = sealable.kind.map(|declared| declared.kind);
            value::encrypt(keyset, sealable.value.frame(), kind)
                .map_err(|error| refusal(&error, sealable.kind))
        })
        .collect::<NativeResult<Vec<_>>>()?;
    // The engine has read every value. `drop` wipes the frames, so no value
    // stays in a frame during the key request.
    drop(values);
    Pending::all(keyset, calls)
        .await
        .map_err(|error| RecipherErrorFields::engine(&error))
}

/// The help of a value that does not convert exactly to its declared kind.
/// The engine's error has one help for every refusal of one value, and that
/// help is about what one ciphertext contains.
const CONVERSION_HELP: &str = "Pass a value of the declared kind, or one that converts to it exactly, such as a whole `number` for an integer kind.";

/// Returns the failure for a value that the engine refused to encrypt as
/// one ciphertext. `declared` is the kind declared for the value, if any.
///
/// For three values, the SDK's own error says what to do in JavaScript:
///
/// - an array inside an array: `recipher_js::not_a_scalar`;
/// - a plain object: `recipher_js::plain_object`;
/// - `null`: `recipher_js::null_value`.
///
/// Any other refusal keeps the engine's code and fields. A value that does
/// not convert to the declared kind gets [`CONVERSION_HELP`] in place of
/// the engine's help.
fn refusal(
    error: &stack_encrypt::dynamic::Error,
    declared: Option<Declared>,
) -> RecipherErrorFields {
    match (error.reason(), error.found()) {
        (Some(Reason::NotAScalar), Some(Found::Kind(ValueKind::Array))) => Error::NotAScalar.into(),
        (Some(Reason::NotAScalar), Some(Found::Kind(ValueKind::Object))) => {
            Error::PlainObject.into()
        }
        (Some(Reason::NotAScalar), Some(Found::Null)) => Error::null_value(declared).into(),
        (Some(Reason::FieldType), _) => RecipherErrorFields {
            help: Some(CONVERSION_HELP.to_owned()),
            ..RecipherErrorFields::engine(error)
        },
        _ => RecipherErrorFields::engine(error),
    }
}

/// Decrypts ciphertexts through `cipher`: a cipher, or one keyset of it.
/// The function makes one key request for each keyset the ciphertexts
/// were made under.
pub(crate) async fn unseal<'c, K>(
    cipher: impl Into<CipherRef<'c, K>>,
    sealed: Vec<stack_encrypt::Ciphertext>,
) -> NativeResult<Vec<OwnedFrame>>
where
    K: DataKeySource + IndexKeySource + Sync + 'static,
{
    Vec::<OwnedFrame>::decrypt_from(sealed, cipher)
        .await
        .map_err(|error| RecipherErrorFields::engine(&error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_without_the_test_cipher_says_how_to_get_one() {
        let error = RecipherErrorFields::from(Error::NoTesting);
        assert_eq!(error.code, "recipher_js::no_testing");
        assert!(error.help.is_some_and(|help| help.contains("build:debug")));
    }
}
