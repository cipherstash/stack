//! The Node language binding of `@cipherstash/recipher`.
//!
//! The binding is a thin layer over stack-encrypt. It has the native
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
//! # Outcomes
//!
//! A call that can fail returns an outcome instead of throwing:
//! `{ ok: true, value }` or `{ ok: false, error }`, where `error` holds the
//! fields of a `RecipherError`. An asynchronous call resolves to an
//! outcome, and does not reject. The package's TypeScript turns each
//! outcome into its `Result` class. The `outcome` module builds them.
//!
//! Every argument arrives as an untyped JavaScript value, and the binding
//! checks it. So a value of the wrong type gives a failed outcome, not an
//! exception.
//!
//! One call of the binding's throws: a method called without its object.
//! The JavaScript engine checks the object and throws a `TypeError` before
//! any of the binding's code runs. The package's classes never call a
//! method that way.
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
//! [`binding_interface`] returns [`BINDING_INTERFACE`]. That number is the
//! version of the interface that the package's TypeScript calls. The
//! TypeScript states the same number, as `BINDING_INTERFACE` in
//! `src/binding.ts`, and refuses a binding build that returns another one.
//! So a binding built from older or newer code fails when it loads, with the
//! code `recipher_js::binding_interface`. The build does not fail later, on
//! a call whose arguments or result changed shape.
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
mod outcome;
mod record;

#[cfg(all(test, feature = "testing"))]
mod engine_tests;

pub use cipher::{create_testing, Cipher, Keyset};
pub use ciphertext::Ciphertext;
pub use error::RecipherErrorFields;
pub use js::{install_wrapper_from, wrapper_from};
pub use json::{json_document, Json};
pub use record::RecordPlan;

use napi::bindgen_prelude::{JsObjectValue, Object, Unknown};
use napi::Env;
use napi_derive::napi;

/// The version of the interface between the package's TypeScript and this
/// binding build.
pub const BINDING_INTERFACE: u32 = 1;

/// Returns the version of the interface between the package's TypeScript
/// and this binding build. The TypeScript refuses a build that returns
/// another version.
#[napi]
pub fn binding_interface() -> u32 {
    BINDING_INTERFACE
}

/// Exports the value bridge's wrapper classes: `RcDate`, `RcTimestamp`,
/// `RcDecimal`, and `RcUuid`. Each class represents a type that JavaScript
/// does not have. The binding exports the classes so that JavaScript can make
/// instances with their static `from(text)`. A decrypted value is then an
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
