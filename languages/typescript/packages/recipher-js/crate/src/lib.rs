//! The Node language adapter of `@cipherstash/recipher`.
//!
//! The adapter is a thin layer over stack-encrypt. It has the native
//! handles [`Cipher`], [`Keyset`], [`Ciphertext`], [`RecordPlan`] and
//! [`Json`], and a few
//! plain calls on them. The package's TypeScript defines the classes an
//! application uses, with their types, over these handles. stack-encrypt
//! encrypts and decrypts values with keys from ZeroKMS, CipherStash's key
//! service.
//!
//! napi-rs generates the handles' declarations (`native.d.ts`) from this
//! crate. Those declarations are internal to the package. The crate reads
//! and builds JavaScript values only through the `recipher-value-napi`
//! crate. The `js` module does that.
//!
//! # Results
//!
//! A call that can fail returns a result object instead of throwing:
//! `{ ok: true, value }` or `{ ok: false, error }`. The `error` has the
//! fields of a `RecipherError`. An asynchronous call resolves to a result
//! object, and does not reject. The package's TypeScript declares the object as
//! `Native.Result`, and turns each one into its `Result` class. The
//! `result` module builds them.
//!
//! Every argument arrives as an untyped JavaScript value, and the
//! adapter checks it. So a value of the wrong type gives a failed result, not
//! an exception.
//!
//! One call of the adapter's throws: a method called without its
//! object. The JavaScript engine checks the object and throws a `TypeError`
//! before any of the adapter's code runs. The package's classes never
//! call a method that way.
//!
//! The wrapper classes are `RcDate`, `RcTimestamp`, `RcDecimal`, and
//! `RcUuid`. The value bridge defines them in JavaScript. An application
//! makes an instance with the class's static `from(text)`, which calls the
//! factory the package installs with [`install_wrapper_from`]. A handle
//! class has no constructor, and calling `new` on one throws. A wrapper
//! class throws a `TypeError` that names `from`.
//!
//! # The interface number
//!
//! [`adapter_interface`] returns [`ADAPTER_INTERFACE`]. That number is the
//! version of the interface that the package's TypeScript calls. The TypeScript
//! states the same number, as `ADAPTER_INTERFACE` in `src/adapter.ts`, and
//! refuses an adapter build that returns another one. So an
//! adapter built from older or newer code fails when it loads, with the code
//! `recipher_js::adapter_interface`. The build does not fail later, on a call
//! whose arguments or result changed shape.
//!
//! Add 1 to the number in both places when a class, a method, or a
//! returned value changes shape after a release. A change between releases
//! needs no new number.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![warn(clippy::mem_forget)]
#![warn(clippy::print_stdout)]
#![warn(clippy::print_stderr)]
#![warn(clippy::dbg_macro)]
// A failure is built field for field as the object JavaScript receives.
// It is built only when a call fails, so boxing it would gain nothing.
#![allow(clippy::result_large_err)]
#![cfg_attr(test, allow(clippy::unwrap_used))]
#![cfg_attr(test, allow(clippy::expect_used))]
#![cfg_attr(test, allow(clippy::panic))]

mod cipher;
mod ciphertext;
mod error;
mod js;
mod json;
mod record;
mod result;

#[cfg(all(test, feature = "testing"))]
mod engine_tests;

pub use cipher::{create_testing, Cipher, Keyset};
pub use ciphertext::Ciphertext;
pub use error::RecipherErrorFields;
pub use js::{install_wrapper_from, wrapper_from};
pub use json::{json_document, Json};
pub use record::{passthrough_frame, passthrough_value, RecordPlan};

use napi::bindgen_prelude::{JsObjectValue, Object, Unknown};
use napi::Env;
use napi_derive::napi;

/// The version of the interface between the package's TypeScript and this
/// build of the adapter.
pub const ADAPTER_INTERFACE: u32 = 1;

/// Returns the version of the interface between the package's TypeScript
/// and this adapter build. The TypeScript refuses a build that returns
/// another version.
#[napi]
pub fn adapter_interface() -> u32 {
    ADAPTER_INTERFACE
}

/// Exports the value bridge's wrapper classes: `RcDate`, `RcTimestamp`,
/// `RcDecimal`, and `RcUuid`. Each class represents a type that JavaScript does
/// not have. The adapter exports the classes so that JavaScript can
/// make instances with their static `from(text)`. A decrypted value is then an
/// instance of the same classes.
// napi's module registration calls this function. `clippy --all-targets`
// also builds the crate as a test, where nothing calls it.
#[cfg_attr(test, allow(dead_code))]
#[napi(module_exports)]
fn wrappers(mut exports: Object<'_>, env: Env) -> napi::Result<()> {
    let classes = recipher_value_napi::Wrappers::exports(&env)?;
    for wrapper in recipher_value_napi::Wrapper::ALL {
        let name = wrapper.class_name();
        exports.set_named_property(name, classes.get_named_property::<Unknown<'_>>(name)?)?;
    }
    Ok(())
}
