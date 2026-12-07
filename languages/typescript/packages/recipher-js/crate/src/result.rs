//! The result that every call that can fail returns to JavaScript.
//!
//! A call's work gives a [`NativeResult`]. This module builds it into a
//! plain JavaScript object: `{ ok: true, value }` for a success, or
//! `{ ok: false, error }` for a failure. The `error` has the fields of a
//! `RecipherError`. The package's TypeScript declares that object as
//! `Native.Result`, and turns each one into its `Result` class, `Ok` or
//! `Err`. The language adapter builds no class of the package's, so it
//! needs nothing from the package when it loads.
//!
//! A call never throws for a failure it can describe. It throws only when
//! Node-API cannot make the object itself. A method called without its
//! object throws a `TypeError` before any of its code runs.

use std::future::Future;

use napi::bindgen_prelude::{JsObjectValue, Object, PromiseRaw, ToNapiValue, Unknown};
use napi::Env;

use crate::error::{Error, RecipherErrorFields};

/// The result of a call's work, before the language adapter builds it into
/// a JavaScript `Native.Result`.
pub(crate) type NativeResult<T> = Result<T, RecipherErrorFields>;

/// Returns `{ ok: true, value }`.
fn ok<'e>(env: &'e Env, value: Unknown<'_>) -> napi::Result<Object<'e>> {
    let mut object = Object::new(env)?;
    object.set_named_property("ok", true)?;
    object.set_named_property("value", value)?;
    Ok(object)
}

/// Returns `{ ok: false, error }`, with the fields of the error.
fn err<'e>(env: &'e Env, error: RecipherErrorFields) -> napi::Result<Object<'e>> {
    let mut object = Object::new(env)?;
    object.set_named_property("ok", false)?;
    object.set_named_property("error", error.into_unknown(env)?)?;
    Ok(object)
}

/// Builds the JavaScript object for `result`.
///
/// A success becomes `{ ok: true, value }`, and the `value` function builds
/// its JavaScript value. A failure becomes `{ ok: false, error }`. If the
/// `value` function fails, the object is a failure too, so the call still
/// returns one. The returned `napi::Result` is an error only when napi
/// cannot make the object itself.
pub(crate) fn settle<'e, T>(
    env: &'e Env,
    result: NativeResult<T>,
    value: impl FnOnce(&'e Env, T) -> NativeResult<Unknown<'e>>,
) -> napi::Result<Object<'e>> {
    match result.and_then(|ok| value(env, ok)) {
        Ok(value) => ok(env, value),
        Err(error) => err(env, error),
    }
}

/// Returns the failure for a JavaScript value that napi could not make.
/// The caller did not cause this failure and cannot fix it.
pub(crate) fn not_made(_: napi::Error) -> RecipherErrorFields {
    Error::BuildValue.into()
}

/// Builds the failed result for `error`.
pub(crate) fn failed(env: &Env, error: RecipherErrorFields) -> napi::Result<Object<'_>> {
    err(env, error)
}

/// Runs `work` on napi's asynchronous runtime, and returns a promise of its
/// result. The `value` function builds the success's JavaScript value on
/// the JavaScript thread.
pub(crate) fn spawn<'e, T, F, V>(
    env: &'e Env,
    work: F,
    value: V,
) -> napi::Result<PromiseRaw<'e, Object<'e>>>
where
    T: Send + 'static,
    F: Future<Output = NativeResult<T>> + Send + 'static,
    V: FnOnce(&'e Env, T) -> NativeResult<Unknown<'e>> + 'static,
{
    env.spawn_future_with_callback(async move { Ok(work.await) }, move |env, result| {
        settle(env, result, value)
    })
}

/// Returns a promise of the failed result for `error`. A call uses it when
/// it refuses its arguments before any work starts. The call then still
/// returns a promise, and does not throw.
pub(crate) fn refused(
    env: &Env,
    error: RecipherErrorFields,
) -> napi::Result<PromiseRaw<'_, Object<'_>>> {
    spawn(env, async move { Err::<(), _>(error) }, |env, ()| {
        ().into_unknown(env).map_err(not_made)
    })
}
