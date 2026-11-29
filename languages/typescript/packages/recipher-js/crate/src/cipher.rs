//! The [`Cipher`] and [`Keyset`] classes, and the calls that run on the
//! engine. The engine is the Stack Encrypt engine, the `stack-encrypt`
//! crate.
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
use stack_encrypt::dynamic::{frame::OwnedFrame, value, Found, Reason, ValueKind};
use stack_encrypt::kms::{DataKeySource, IndexKeySource, StackKms};
use stack_encrypt::{CipherRef, DecryptFrom, KeysetCipher, Pending, StackCipher};
use vitaminc_aead::plaintext::SealedNull;
use vitaminc_protected::OpaqueDebug;

use crate::ciphertext::{Ciphertext, Declared};
use crate::error::{Error, RecipherErrorFields};
use crate::js;
use crate::json::Json;
use crate::outcome::{not_made, refused, spawn, Outcome};
use crate::record::{field_value, one_field_row, open_rows, seal_rows, RecordPlan};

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

/// Runs `$body` with `$cipher` bound to the cipher that a decrypt call may
/// use. `$confined` selects it: the whole cipher, or its default keyset
/// only. Every decrypt uses this macro, so only this macro decides keyset
/// confinement.
macro_rules! confined {
    ($engine:expr, $confined:expr, |$cipher:ident| $body:expr) => {
        with_engine!($engine, |whole| match $confined {
            Confined::No => {
                let $cipher = CipherRef::from(&**whole);
                $body
            }
            Confined::ToDefault => {
                let keyset = whole.default_keyset();
                let $cipher = CipherRef::from(&keyset);
                $body
            }
        })
    };
}

/// A cipher: the engine, and the keysets it can use. A keyset is a group
/// of keys in ZeroKMS, CipherStash's key service.
///
/// Make a cipher with `Cipher.create()`. In a test, make one with
/// `testCipher()` from `@cipherstash/recipher/testing`. The class has no
/// constructor.
///
/// Call each method on its cipher. A method taken off its cipher, as in
/// `stored.map(cipher.decrypt)`, throws a `TypeError` when it is called.
/// Write `stored.map((ciphertext) => cipher.decrypt(ciphertext))` instead.
#[napi]
#[derive(OpaqueDebug)]
pub struct Cipher {
    engine: Arc<Engine>,
}

/// One keyset of a cipher. A data key is the key that encrypts one value.
/// Each data key is made under one keyset. A ciphertext names the keyset it
/// was made under.
///
/// Get a keyset from `cipher.defaultKeyset()`. The class has no
/// constructor.
///
/// Call each method on its keyset. A method taken off its keyset, as in
/// `values.map(keyset.encrypt)`, throws a `TypeError` when it is called.
#[napi]
#[derive(OpaqueDebug)]
pub struct Keyset {
    engine: Arc<Engine>,
}

#[napi]
impl Cipher {
    /// Makes a cipher that gets its keys from ZeroKMS. The engine looks for
    /// credentials in the `CS_*` environment variables first, then in the
    /// profile that `stash auth login` writes.
    ///
    /// The promise resolves to the engine's error in these cases:
    ///
    /// - there are no credentials;
    /// - the credentials are refused;
    /// - ZeroKMS refuses to load the default keyset.
    ///
    /// `options.records` lists record declarations to check now, before the
    /// engine looks for credentials. A record declaration lists a record's
    /// fields and how to store each one. If the engine refuses a
    /// declaration, the promise resolves to an `Err` that names the record.
    ///
    /// The promise does not reject.
    #[napi(
        ts_args_type = "options?: CipherOptions",
        ts_return_type = "Promise<Result<Cipher, RecipherError>>"
    )]
    pub fn create<'e>(
        env: &'e Env,
        options: Option<Unknown<'_>>,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        if let Err(error) = records_of_options(env, options)
            .and_then(|records| records.map(|records| check(env, records)).unwrap_or(Ok(())))
        {
            return refused(env, error);
        }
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

    /// Returns the client's default keyset: the keyset that a ZeroKMS
    /// administrator set for this client. Encrypting needs a keyset.
    #[napi]
    pub fn default_keyset(&self) -> Keyset {
        Keyset {
            engine: Arc::clone(&self.engine),
        }
    }

    /// Decrypts a ciphertext made under any of this cipher's keysets. The
    /// value decrypts as the type it was encrypted as.
    ///
    /// An array of ciphertexts returns an array of values, in the same
    /// order. The cipher makes one key request for each keyset the
    /// ciphertexts were made under. A key request is one request to ZeroKMS
    /// for data keys.
    ///
    /// With a record declaration as the first argument, `decrypt` decrypts
    /// a stored row of that record, or an array of stored rows. A stored
    /// row is what `keyset.encrypt` returns for a row. Node's `inspect`
    /// shows a decrypted row's field names and hides their values.
    ///
    /// The promise resolves to an `Err` with the code
    /// `recipher_js::not_a_ciphertext` when the argument, or an element of
    /// the array, is not a `Ciphertext`. The promise does not reject.
    #[napi(
        ts_type = "<T>(ciphertext: Ciphertext<T>): Promise<Result<T, RecipherError>>
decrypt<T>(ciphertexts: readonly Ciphertext<T>[]): Promise<Result<T[], RecipherError>>
decrypt<R extends RecordDeclaration>(record: R, row: Stored<R>): Promise<Result<Plaintext<R>, RecipherError>>
decrypt<R extends RecordDeclaration>(record: R, rows: readonly Stored<R>[]): Promise<Result<Plaintext<R>[], RecipherError>>"
    )]
    pub fn decrypt<'e>(
        &self,
        env: &'e Env,
        first: Unknown<'_>,
        second: Option<Unknown<'_>>,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        if js::is_record(env, &first) {
            return open_rows_of(env, &self.engine, first, second, Confined::No);
        }
        if let Some(error) = js::second_without_record(env, &first, second.as_ref()) {
            return refused(env, error);
        }
        open(env, &self.engine, first, Confined::No)
    }

    /// Decrypts one field of a record's stored row, as `encryptField` or
    /// `encrypt` stored it. An array of stored fields decrypts in one key
    /// request. The promise does not reject.
    #[napi(
        ts_type = "<R extends RecordDeclaration, const F extends SealedFieldName<R>>(record: R, field: F, stored: NoInfer<Stored<R>[F]>): Promise<Result<Plaintext<R>[F], RecipherError>>
decryptField<R extends RecordDeclaration, const F extends SealedFieldName<R>>(record: R, field: F, stored: readonly NoInfer<Stored<R>[F]>[]): Promise<Result<Plaintext<R>[F][], RecipherError>>"
    )]
    pub fn decrypt_field<'e>(
        &self,
        env: &'e Env,
        record: Unknown<'_>,
        field: Unknown<'_>,
        stored: Unknown<'_>,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        open_field(env, &self.engine, record, field, stored, Confined::No)
    }

    /// Returns the type's name.
    #[napi(js_name = "toString")]
    pub fn describe(&self) -> &'static str {
        "Cipher"
    }
}

#[napi]
impl Keyset {
    /// Encrypts a value as one ciphertext with its own data key, with no
    /// context. A context is a value that a ciphertext is bound to, and
    /// decrypting needs the same context.
    ///
    /// An array of values returns an array of ciphertexts, in the same
    /// order. The keyset makes one key request for the whole array, however
    /// long it is. A key request is one request to ZeroKMS for data keys.
    /// If any value is refused, the whole array fails, before any request.
    ///
    /// With no options, a value's type sets how it is encrypted. The
    /// package's README lists the mapping of JavaScript types. A `Json` from
    /// `json(..)` is encrypted as a JSON document.
    ///
    /// `{ kind }` declares the kind of the value, such as
    /// `{ kind: kinds.uint64 }`. The value is stored as that kind, and its
    /// ciphertext decrypts as that kind. A number converts to the kind when
    /// the conversion is exact, as it does for a record's field: `34`
    /// declared as `uint64` decrypts as `34n`. A value that does not convert
    /// exactly is refused. For an integer kind, a whole `number` outside the
    /// safe range is refused with the code `recipher_js::unsafe_integer`.
    /// The safe range is 2^53 - 1 either side of zero. Pass a `bigint`
    /// instead. For an array of values, the kind applies to each value.
    /// Options that are not `{ kind }`, `null` included, are an `Err` with
    /// the code `recipher_js::options`.
    ///
    /// `{ kind: nullable(..) }` declares a kind that also takes `null`, such
    /// as `{ kind: nullable(kinds.int64) }`. A value that is not `null`
    /// encrypts as the plain kind would. A `null` of a fixed-width kind is
    /// given to the engine as a typed null of that kind. The engine does
    /// not encrypt a typed null as one value yet, so today that `null` is an
    /// `Err` with the code `recipher_js::null_value`.
    ///
    /// A value that cannot be encrypted resolves to an `Err`. For example, a
    /// plain object is an `Err` with the code `recipher_js::plain_object`.
    /// `null` with no kind, with a kind that is not `nullable(..)`, or with
    /// `nullable(..)` of a variable-width kind such as `kinds.string`, is an
    /// `Err` with the code `recipher_js::null_value`. Store a value that is
    /// not there as a database `NULL`.
    ///
    /// With a record declaration as the first argument, `encrypt` encrypts
    /// a row of that record, or an array of rows in one key request. Each
    /// field is encrypted under its field path: the record's name, then the
    /// field's name. For each encrypted field, the stored row has the
    /// field's ciphertext and its index terms.
    ///
    /// The promise does not reject.
    #[napi(
        ts_type = "<V extends Value>(value: V): Promise<Result<Ciphertext<Opened<V>>, RecipherError>>
encrypt<V extends Value>(values: readonly V[]): Promise<Result<Ciphertext<Opened<V>>[], RecipherError>>
encrypt<K extends Kind, V extends Declared<K>>(value: V, options: EncryptOptions<K>): Promise<Result<Ciphertext<OpenedAs<K, V>>, RecipherError>>
encrypt<K extends Kind, V extends Declared<K>>(values: readonly V[], options: EncryptOptions<K>): Promise<Result<Ciphertext<OpenedAs<K, V>>[], RecipherError>>
encrypt<R extends RecordDeclaration>(record: R, row: Plaintext<R>): Promise<Result<Stored<R>, RecipherError>>
encrypt<R extends RecordDeclaration>(record: R, rows: readonly Plaintext<R>[]): Promise<Result<Stored<R>[], RecipherError>>"
    )]
    pub fn encrypt<'e>(
        &self,
        env: &'e Env,
        first: Unknown<'_>,
        // Not an `Option`: napi reads `null` as `None`, and `null` as the
        // options must be refused. A missing argument is `undefined`.
        second: Unknown<'_>,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        if js::is_record(env, &first) {
            return seal_rows_of(env, &self.engine, first, Some(second));
        }
        if let Some(error) = js::second_without_record(env, &first, Some(&second)) {
            return refused(env, error);
        }
        // With a value as the first argument, the second is its options.
        let declared = match crate::ciphertext::declared_kind(env, second) {
            Ok(declared) => declared,
            Err(error) => return refused(env, error),
        };
        let value = first;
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
                    .collect::<Outcome<Vec<_>>>()?;
                if many {
                    return instances.into_unknown(env).map_err(not_made);
                }
                instances.pop().ok_or_else(|| Error::NoResult.into())
            },
        )
    }

    /// Decrypts a ciphertext made under this keyset, or an array of them. A
    /// ciphertext of another keyset fails with the code
    /// `stack_encrypt::foreign_keyset`, before any key is requested.
    ///
    /// With a record declaration as the first argument, `decrypt` decrypts
    /// a stored row of that record, or an array of stored rows.
    ///
    /// The promise does not reject.
    #[napi(
        ts_type = "<T>(ciphertext: Ciphertext<T>): Promise<Result<T, RecipherError>>
decrypt<T>(ciphertexts: readonly Ciphertext<T>[]): Promise<Result<T[], RecipherError>>
decrypt<R extends RecordDeclaration>(record: R, row: Stored<R>): Promise<Result<Plaintext<R>, RecipherError>>
decrypt<R extends RecordDeclaration>(record: R, rows: readonly Stored<R>[]): Promise<Result<Plaintext<R>[], RecipherError>>"
    )]
    pub fn decrypt<'e>(
        &self,
        env: &'e Env,
        first: Unknown<'_>,
        second: Option<Unknown<'_>>,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        if js::is_record(env, &first) {
            return open_rows_of(env, &self.engine, first, second, Confined::ToDefault);
        }
        if let Some(error) = js::second_without_record(env, &first, second.as_ref()) {
            return refused(env, error);
        }
        open(env, &self.engine, first, Confined::ToDefault)
    }

    /// Encrypts one field of a record, to update that field alone. The
    /// result is the field's stored form, the same form as in a whole stored
    /// row. An array of values returns an array of stored fields, in one key
    /// request. The promise does not reject.
    #[napi(
        ts_type = "<R extends RecordDeclaration, const F extends SealedFieldName<R>>(record: R, field: F, value: NoInfer<Plaintext<R>[F]>): Promise<Result<Stored<R>[F], RecipherError>>
encryptField<R extends RecordDeclaration, const F extends SealedFieldName<R>>(record: R, field: F, values: readonly NoInfer<Plaintext<R>[F]>[]): Promise<Result<Stored<R>[F][], RecipherError>>"
    )]
    pub fn encrypt_field<'e>(
        &self,
        env: &'e Env,
        record: Unknown<'_>,
        field: Unknown<'_>,
        value: Unknown<'_>,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        seal_field(env, &self.engine, record, field, value)
    }

    /// Decrypts one field of a record's stored row made under this keyset.
    /// An array of stored fields decrypts in one key request. The promise
    /// does not reject.
    #[napi(
        ts_type = "<R extends RecordDeclaration, const F extends SealedFieldName<R>>(record: R, field: F, stored: NoInfer<Stored<R>[F]>): Promise<Result<Plaintext<R>[F], RecipherError>>
decryptField<R extends RecordDeclaration, const F extends SealedFieldName<R>>(record: R, field: F, stored: readonly NoInfer<Stored<R>[F]>[]): Promise<Result<Plaintext<R>[F][], RecipherError>>"
    )]
    pub fn decrypt_field<'e>(
        &self,
        env: &'e Env,
        record: Unknown<'_>,
        field: Unknown<'_>,
        stored: Unknown<'_>,
    ) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
        open_field(
            env,
            &self.engine,
            record,
            field,
            stored,
            Confined::ToDefault,
        )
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
/// Only the debug build of the addon has the test cipher. In any other
/// build, the promise resolves to an `Err` with the code
/// `recipher_js::no_testing`. A seed that is not 32 bytes is an `Err` with
/// the code `recipher_js::testing_seed`. The promise does not reject.
///
/// Call `testCipher()` from `@cipherstash/recipher/testing` rather than
/// this function.
#[napi(
    ts_args_type = "seed: unknown",
    ts_return_type = "Promise<Result<Cipher, RecipherError>>"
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
fn cipher_value(env: &Env, engine: Engine) -> Outcome<Unknown<'_>> {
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
                .collect::<Outcome<Vec<_>>>()
        },
        move |env, opened| {
            let mut values = opened
                .into_iter()
                .map(|value| js::build_opened(env, value))
                .collect::<Outcome<Vec<_>>>()?;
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
) -> Outcome<Vec<OwnedFrame>> {
    confined!(engine, confined, |cipher| unseal(cipher, sealed).await)
}

/// Decrypts stored rows of the record that `plan` describes, through
/// `engine`. `confined` selects the whole cipher, or its default keyset
/// only.
pub(crate) async fn open_rows_in(
    engine: &Engine,
    plan: Arc<RecordPlan>,
    rows: Vec<OwnedFrame>,
    confined: Confined,
) -> Outcome<Vec<OwnedFrame>> {
    confined!(engine, confined, |cipher| open_rows(cipher, plan, rows)
        .await)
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

/// Checks record declarations with the engine, without credentials and
/// without any request. Use it in a test or a continuous integration (CI)
/// step. The `Err` is the engine's first refusal. The error names the
/// record and, where there is one, the field. This function does not throw.
#[napi(
    ts_args_type = "declarations: readonly RecordDeclaration[]",
    ts_return_type = "Result<void, RecipherError>"
)]
pub fn check_declarations<'e>(env: &'e Env, records: Unknown<'_>) -> napi::Result<Object<'e>> {
    let checked = check(env, records);
    crate::outcome::settle(env, checked, |env, ()| {
        ().into_unknown(env).map_err(not_made)
    })
}

/// Builds the plan of each declaration in `records`. The argument is one
/// declaration or an array of them.
fn check(env: &Env, records: Unknown<'_>) -> Outcome<()> {
    let records = match js::elements(env, records) {
        Some(records) => records?,
        None => vec![records],
    };
    for record in records {
        let _ = plan_of(env, record)?;
    }
    Ok(())
}

/// Returns the `records` property of `Cipher.create`'s options, if the
/// options have one.
fn records_of_options<'e>(env: &Env, options: Option<Unknown<'e>>) -> Outcome<Option<Unknown<'e>>> {
    match options {
        None => Ok(None),
        Some(options) => js::property(env, options, "records"),
    }
}

/// Returns the plan of the declaration `record`. A plan is the engine's
/// description of how to encrypt each field of a record.
fn plan_of(env: &Env, record: Unknown<'_>) -> Outcome<Arc<RecordPlan>> {
    if !js::is_record(env, &record) {
        return Err(Error::NotARecord.into());
    }
    RecordPlan::of(&js::read(env, record)?)
}

/// Returns the values in `value`, and whether `value` was an array. The
/// values are the array's elements, or `value` alone.
fn one_or_many<'e>(env: &Env, value: Unknown<'e>) -> Outcome<(bool, Vec<Unknown<'e>>)> {
    match js::elements(env, value) {
        Some(elements) => Ok((true, elements?)),
        None => Ok((false, vec![value])),
    }
}

/// Returns a JavaScript array with one value for each result when `many`
/// is true, or the one result alone when it is false.
fn one_or_array<'e>(
    env: &'e Env,
    many: bool,
    mut values: Vec<Unknown<'e>>,
) -> Outcome<Unknown<'e>> {
    if many {
        return values.into_unknown(env).map_err(not_made);
    }
    values.pop().ok_or_else(|| Error::NoResult.into())
}

/// Reads a row of `plan`'s record, with each value read as its field's
/// kind. When the value bridge refuses a value, the failure names the field
/// the value was read from.
fn read_row(env: &Env, plan: &RecordPlan, row: Unknown<'_>) -> Outcome<OwnedFrame> {
    let not_a_row = || RecipherErrorFields::from(Error::NotARow).in_record(plan.name());
    if row.get_type().ok() != Some(napi::ValueType::Object) || row.is_array().unwrap_or(false) {
        return Err(not_a_row());
    }
    let frame = js::read(env, row).map_err(|error| {
        let field = plan.field_names().find(|name| {
            js::property(env, row, name)
                .map(|value| value.is_some_and(|value| js::read(env, value).is_err()))
                .unwrap_or(true)
        });
        error.in_record(plan.name()).at_field(field)
    })?;
    crate::record::conform_row(plan, &frame)
}

/// Runs `keyset.encrypt(record, row | rows)`.
fn seal_rows_of<'e>(
    env: &'e Env,
    engine: &Arc<Engine>,
    record: Unknown<'_>,
    rows: Option<Unknown<'_>>,
) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
    let read = || -> Outcome<(Arc<RecordPlan>, bool, Vec<OwnedFrame>)> {
        let plan = plan_of(env, record)?;
        let rows = rows.unwrap_or(().into_unknown(env).map_err(not_made)?);
        let (many, rows) = one_or_many(env, rows)?;
        let rows = rows
            .into_iter()
            .map(|row| read_row(env, &plan, row))
            .collect::<Outcome<Vec<_>>>()?;
        Ok((plan, many, rows))
    };
    let (plan, many, rows) = match read() {
        Ok(read) => read,
        Err(error) => return refused(env, error),
    };
    let engine = Arc::clone(engine);
    spawn(
        env,
        async move {
            with_engine!(&*engine, |cipher| {
                seal_rows(&cipher.default_keyset(), plan, rows).await
            })
        },
        move |env, stored| {
            let values = stored
                .into_iter()
                .map(|row| js::build(env, row))
                .collect::<Outcome<Vec<_>>>()?;
            one_or_array(env, many, values)
        },
    )
}

/// Runs `cipher.decrypt(record, stored | stored[])` and `keyset.decrypt`.
fn open_rows_of<'e>(
    env: &'e Env,
    engine: &Arc<Engine>,
    record: Unknown<'_>,
    stored: Option<Unknown<'_>>,
    confined: Confined,
) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
    let read = || -> Outcome<(Arc<RecordPlan>, bool, Vec<OwnedFrame>)> {
        let plan = plan_of(env, record)?;
        let stored = stored.unwrap_or(().into_unknown(env).map_err(not_made)?);
        let (many, rows) = one_or_many(env, stored)?;
        let rows = rows
            .into_iter()
            .map(|row| js::read(env, row).map_err(|error| error.in_record(plan.name())))
            .collect::<Outcome<Vec<_>>>()?;
        Ok((plan, many, rows))
    };
    let (plan, many, rows) = match read() {
        Ok(read) => read,
        Err(error) => return refused(env, error),
    };
    let engine = Arc::clone(engine);
    let names: Vec<String> = plan.field_names().map(str::to_owned).collect();
    let record_name = plan.name().to_owned();
    spawn(
        env,
        async move { open_rows_in(&engine, plan, rows, confined).await },
        move |env, opened| {
            let values = opened
                .into_iter()
                .map(|row| js::hidden(env, js::build(env, row)?, &record_name, &names))
                .collect::<Outcome<Vec<_>>>()?;
            one_or_array(env, many, values)
        },
    )
}

/// Returns the plan of the field `field` of `record` on its own, and the
/// field's name.
fn field_plan_of(
    env: &Env,
    record: Unknown<'_>,
    field: Unknown<'_>,
) -> Outcome<(Arc<RecordPlan>, String)> {
    let plan = plan_of(env, record)?;
    let name = js::string(field)
        .ok_or_else(|| RecipherErrorFields::from(Error::NoField).in_record(plan.name()))?;
    Ok((plan.field(&name)?, name))
}

/// Runs `keyset.encryptField(record, field, value | values)`.
fn seal_field<'e>(
    env: &'e Env,
    engine: &Arc<Engine>,
    record: Unknown<'_>,
    field: Unknown<'_>,
    value: Unknown<'_>,
) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
    let read = || -> Outcome<(Arc<RecordPlan>, String, bool, Vec<OwnedFrame>)> {
        let (plan, name) = field_plan_of(env, record, field)?;
        let (many, values) = one_or_many(env, value)?;
        let rows = values
            .into_iter()
            .map(|value| {
                let value = js::read(env, value)
                    .map_err(|error| error.in_record(plan.name()).at_field(Some(&name)))?;
                crate::record::conform_row(&plan, &one_field_row(&name, &value)?)
            })
            .collect::<Outcome<Vec<_>>>()?;
        Ok((plan, name, many, rows))
    };
    let (plan, name, many, rows) = match read() {
        Ok(read) => read,
        Err(error) => return refused(env, error),
    };
    let engine = Arc::clone(engine);
    spawn(
        env,
        async move {
            with_engine!(&*engine, |cipher| {
                seal_rows(&cipher.default_keyset(), plan, rows).await
            })
        },
        move |env, stored| {
            let values = stored
                .iter()
                .map(|row| js::build(env, field_value(row, &name)?))
                .collect::<Outcome<Vec<_>>>()?;
            one_or_array(env, many, values)
        },
    )
}

/// Runs `cipher.decryptField(record, field, stored | stored[])` and
/// `keyset.decryptField`.
fn open_field<'e>(
    env: &'e Env,
    engine: &Arc<Engine>,
    record: Unknown<'_>,
    field: Unknown<'_>,
    stored: Unknown<'_>,
    confined: Confined,
) -> napi::Result<PromiseRaw<'e, Object<'e>>> {
    let read = || -> Outcome<(Arc<RecordPlan>, String, bool, Vec<OwnedFrame>)> {
        let (plan, name) = field_plan_of(env, record, field)?;
        let (many, values) = one_or_many(env, stored)?;
        let rows = values
            .into_iter()
            .map(|value| {
                let value = js::read(env, value)
                    .map_err(|error| error.in_record(plan.name()).at_field(Some(&name)))?;
                one_field_row(&name, &value)
            })
            .collect::<Outcome<Vec<_>>>()?;
        Ok((plan, name, many, rows))
    };
    let (plan, name, many, rows) = match read() {
        Ok(read) => read,
        Err(error) => return refused(env, error),
    };
    let engine = Arc::clone(engine);
    spawn(
        env,
        async move {
            let opened = open_rows_in(&engine, plan, rows, confined).await?;
            opened
                .iter()
                .map(|row| field_value(row, &name))
                .collect::<Outcome<Vec<_>>>()
        },
        move |env, values| {
            let values = values
                .into_iter()
                .map(|value| js::build(env, value))
                .collect::<Outcome<Vec<_>>>()?;
            one_or_array(env, many, values)
        },
    )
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
) -> Outcome<(Sealable, Option<Declared>)> {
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
) -> Outcome<Vec<stack_encrypt::Ciphertext>>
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
        .collect::<Outcome<Vec<_>>>()?;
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
) -> Outcome<Vec<OwnedFrame>>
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
