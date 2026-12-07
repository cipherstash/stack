//! The wrapper classes: `RcDate`, `RcTimestamp`, `RcDecimal`, and `RcUuid`.
//!
//! JavaScript has no type of its own for four kinds of value:
//!
//! - a calendar date;
//! - a timestamp finer than a millisecond;
//! - a decimal;
//! - a universally unique identifier (UUID).
//!
//! This crate represents each one as an instance of a small class. The
//! instance stores the value's text. A class instance is not a plain object.
//! So no code can confuse an instance with a plain one-key object that
//! another language wrote.
//!
//! The JavaScript in `wrappers.js` defines the classes. This crate evaluates
//! that JavaScript once for each environment. The JavaScript returns a frozen
//! object that contains the classes and the plain-object check.
//!
//! This crate keeps the object in a registry keyed by the environment. An
//! environment cleanup hook releases the object. So this crate never reads
//! or changes the binding's own instance data (`napi_set_instance_data`).
//!
//! A binding exports the classes with [`Wrappers::exports`]. An application
//! makes an instance with the class's static `from(text)`. `from` calls the
//! factory that the binding installs with [`Wrappers::install_from`], and
//! returns what the factory returns. A factory that calls
//! [`Wrappers::from_text`] checks the text with the rule that the walk
//! applies when the value is encrypted. So an instance that `from` made is
//! valid.
//!
//! The constructor takes a token that only the script holds, so
//! `new RcDate(..)` throws a `TypeError` that names `from`. The walk in the
//! `js_ref` module recognises an instance with `instanceof`. `JsBuilder`
//! makes instances through the script, with the token.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use napi::bindgen_prelude::{FnArgs, Function, JsObjectValue, JsValue, Object, ObjectRef, Unknown};
use napi::{Env, Error, Result, Status, ValueType};

use crate::error::Refusal;
use crate::scalar::{self, ConversionError};

/// Which wrapper class a value is an instance of.
///
/// A logical type JavaScript has no value for needs a new class, so more
/// variants may come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Wrapper {
    /// `RcDate`: a calendar date as `YYYY-MM-DD`.
    Date,
    /// `RcTimestamp`: an instant as RFC 3339 text, to the nanosecond.
    Timestamp,
    /// `RcDecimal`: a fixed-point decimal as text.
    Decimal,
    /// `RcUuid`: a UUID as hyphenated hexadecimal.
    Uuid,
}

impl Wrapper {
    /// Every wrapper class, in the order the walk asks them.
    pub const ALL: &'static [Wrapper] = &[
        Wrapper::Date,
        Wrapper::Timestamp,
        Wrapper::Decimal,
        Wrapper::Uuid,
    ];

    /// The class name, as JavaScript sees it.
    pub fn class_name(self) -> &'static str {
        match self {
            Wrapper::Date => "RcDate",
            Wrapper::Timestamp => "RcTimestamp",
            Wrapper::Decimal => "RcDecimal",
            Wrapper::Uuid => "RcUuid",
        }
    }

    /// The wrapper class named `name`, as JavaScript sees it, if any.
    pub fn from_class_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|wrapper| wrapper.class_name() == name)
    }

    /// The error for text that is not a value of this class.
    pub(crate) fn invalid(self) -> ConversionError {
        match self {
            Wrapper::Date => ConversionError::InvalidDate,
            Wrapper::Timestamp => ConversionError::InvalidTimestamp,
            Wrapper::Decimal => ConversionError::InvalidDecimal,
            Wrapper::Uuid => ConversionError::InvalidUuid,
        }
    }

    /// Checks `text` with the rule the walk applies when it encrypts an
    /// instance of this class.
    pub(crate) fn check(self, text: &str) -> std::result::Result<(), ConversionError> {
        match self {
            Wrapper::Date => scalar::date(text).map(drop),
            Wrapper::Timestamp => scalar::timestamp(text).map(drop),
            Wrapper::Decimal => scalar::decimal(text).map(drop),
            Wrapper::Uuid => scalar::uuid(text).map(drop),
        }
    }
}

const SOURCE: &str = include_str!("wrappers.js");

/// The own property a wrapper instance holds its text in.
const VALUE: &str = "value";

/// The property of the script's result that answers the plain-object check.
const IS_PLAIN: &str = "isPlain";

/// The property of the script's result that makes an instance, with the
/// token the constructor takes.
const MAKE: &str = "make";

/// The property of the script's result that sets the factory `from` calls.
const INSTALL: &str = "install";

/// One environment's evaluated `wrappers.js`, by the environment's raw
/// handle. An entry is added on first use and removed by the cleanup hook
/// registered then, so a handle a later environment reuses starts fresh.
/// The reference is dropped without the leak warning: it is released by
/// the hook while the environment is still live.
static REALMS: LazyLock<Mutex<HashMap<usize, ObjectRef<false>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn registry_poisoned() -> Error {
    Error::new(Status::GenericFailure, "wrapper class registry is poisoned")
}

/// The wrapper classes of one environment, for one call: a borrowed view
/// that cannot outlive the environment it was taken from.
pub struct Wrappers<'e> {
    classes: Object<'e>,
}

impl<'e> Wrappers<'e> {
    /// The wrapper classes of `env`, defined on first use.
    pub fn get(env: &'e Env) -> Result<Self> {
        let key = env.raw() as usize;
        let existing = REALMS
            .lock()
            .map_err(|_| registry_poisoned())?
            .get(&key)
            .map(|classes| classes.get_value(env))
            .transpose()?;
        let classes = match existing {
            Some(classes) => classes,
            // The script runs outside the lock: it is self-contained, but
            // nothing that runs JavaScript should hold a lock the
            // JavaScript thread may take again.
            None => {
                let classes: Object<'e> = env.run_script(SOURCE)?;
                let reference = classes.create_ref::<false>()?;
                REALMS
                    .lock()
                    .map_err(|_| registry_poisoned())?
                    .insert(key, reference);
                env.add_env_cleanup_hook(key, release_wrappers)?;
                classes
            }
        };
        Ok(Self { classes })
    }

    /// An object with every class under its name, for a binding to re-export:
    /// `RcDate`, `RcTimestamp`, `RcDecimal`, and `RcUuid`.
    pub fn exports(env: &'e Env) -> Result<Object<'e>> {
        let wrappers = Self::get(env)?;
        let mut exports = Object::new(env)?;
        for &wrapper in Wrapper::ALL {
            exports.set_named_property(wrapper.class_name(), wrappers.constructor(wrapper)?)?;
        }
        Ok(exports)
    }

    fn constructor(&self, wrapper: Wrapper) -> Result<Function<'e, String, Unknown<'e>>> {
        self.classes.get_named_property(wrapper.class_name())
    }

    /// Which wrapper class `value` is an instance of, if any.
    pub fn classify(&self, value: &Unknown<'e>) -> Result<Option<Wrapper>> {
        for &wrapper in Wrapper::ALL {
            if value.instanceof(self.constructor(wrapper)?)? {
                return Ok(Some(wrapper));
            }
        }
        Ok(None)
    }

    /// Whether `value` is a plain object: prototype `Object.prototype` or
    /// `null` (`Object.create(null)`). A `Map`, `Set`, `WeakMap`, `WeakSet`,
    /// `RegExp`, `ArrayBuffer` or `SharedArrayBuffer` is not, whatever its
    /// prototype has been set to.
    ///
    /// Anything else stores its state in internal slots or carries class
    /// behaviour that key/value enumeration silently loses: a `Map`'s or
    /// `Set`'s contents enumerate as `{}`, a `RegExp` drops its pattern and
    /// flags, an `ArrayBuffer` or `DataView` its bytes. Encrypting such a
    /// value would destroy the payload with no error at either end, so the
    /// walk refuses it instead, unless it is an instance of a wrapper class.
    /// The question is put to the `Object.getPrototypeOf` captured when the
    /// script was evaluated, which runs a `Proxy`'s trap; `napi_get_prototype`
    /// reports `null` for every proxy, which would pass a proxied `Map` as
    /// `Object.create(null)`.
    ///
    /// A trap that throws leaves its exception pending, so the caller hands
    /// back the very value thrown, as it would for a getter that throws.
    pub fn is_plain(&self, value: Unknown<'e>) -> Result<bool> {
        let is_plain: Function<'e, Unknown<'e>, bool> =
            self.classes.get_named_property(IS_PLAIN)?;
        // napi-rs clears the exception a called function throws and keeps
        // it inside the error, which a `JsFault` cannot carry, so it is
        // thrown again here.
        is_plain.call(value).map_err(|error| {
            let reason = error.reason.clone();
            match Env::from_raw(self.classes.value().env).throw(error) {
                Ok(()) => Error::new(Status::PendingException, reason),
                Err(error) => error,
            }
        })
    }

    /// The text a wrapper instance holds. The class keeps `value` as an
    /// own, read-only string, but an instance can be made without the
    /// constructor (`Object.create`), so the property is read as an own
    /// property and its type checked.
    pub fn text(&self, instance: &Object<'e>) -> Result<Option<Unknown<'e>>> {
        if !instance.has_own_property(VALUE)? {
            return Ok(None);
        }
        let text = crate::js::get_property_unknown(instance, VALUE)?;
        Ok((text.get_type()? == napi::ValueType::String).then_some(text))
    }

    /// A new instance of `wrapper` holding `text`. The text is not
    /// checked: pass text built from a stored value, or checked with
    /// [`Wrappers::from_text`].
    pub fn construct(&self, wrapper: Wrapper, text: &str) -> Result<Unknown<'e>> {
        self.make(wrapper, text.to_owned())
    }

    fn make<T: napi::bindgen_prelude::ToNapiValue>(
        &self,
        wrapper: Wrapper,
        text: T,
    ) -> Result<Unknown<'e>> {
        let make: Function<'e, FnArgs<(&str, T)>, Unknown<'e>> =
            self.classes.get_named_property(MAKE)?;
        make.call((wrapper.class_name(), text).into())
    }

    /// Sets the function every class's static `from(text)` calls, as
    /// `factory(className, text)`. `from` returns what the factory returns.
    /// The factory is set once for each environment. Returns whether it was
    /// set: `false` when the environment already has one, which it keeps.
    ///
    /// Until a factory is set, `from` throws a `TypeError`. A `factory`
    /// that is not a function is not set.
    pub fn install_from(&self, factory: Unknown<'_>) -> Result<bool> {
        let install: Function<'e, Unknown<'_>, bool> = self.classes.get_named_property(INSTALL)?;
        install.call(factory)
    }

    /// A new instance of `wrapper` holding `text`, when `text` is a string
    /// that the walk would encrypt. This is the check a factory for `from`
    /// makes.
    ///
    /// The outer `Result` is an error only when Node-API fails. The inner
    /// one refuses the text with the refusal the walk gives for an
    /// instance holding it:
    ///
    /// - a value that is not a string, or text that is not a value of the
    ///   class, is the class's [`ConversionError`], such as
    ///   `ERR_INVALID_DATE`;
    /// - text with an unpaired surrogate is [`Refusal::UnpairedSurrogate`].
    ///
    /// Nothing is thrown in JavaScript, and no refusal holds the text.
    pub fn from_text(
        &self,
        wrapper: Wrapper,
        text: Unknown<'e>,
    ) -> Result<std::result::Result<Unknown<'e>, Refusal>> {
        if text.get_type()? != ValueType::String {
            return Ok(Err(Refusal::Scalar(wrapper.invalid())));
        }
        let checked = match crate::js::lossless_string(text, wrapper.class_name()) {
            Ok(checked) => checked,
            Err(fault) => {
                return match fault.refusal() {
                    Some(refusal) => Ok(Err(refusal)),
                    None => Err(fault.into()),
                }
            }
        };
        if let Err(error) = wrapper.check(&checked) {
            return Ok(Err(Refusal::Scalar(error)));
        }
        // The instance holds the string it was given, not a copy of it.
        self.make(wrapper, text).map(Ok)
    }
}

/// The environment cleanup hook: delete the reference while the
/// environment can still do so, and forget the entry.
///
/// Only a live environment can run this, so no unit test reaches it; the
/// Worker teardown check in `tests/object-safety.cjs` does.
#[cfg_attr(test, mutants::skip)]
fn release_wrappers(key: usize) {
    let Ok(mut realms) = REALMS.lock() else {
        return;
    };
    if let Some(reference) = realms.remove(&key) {
        let env = Env::from_raw(key as napi::sys::napi_env);
        // A failure here leaves a reference the environment is about to
        // reclaim anyway; there is nobody to report it to.
        let _ = reference.unref(&env);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_wrapper_has_the_class_name_javascript_sees() {
        let names: Vec<&str> = Wrapper::ALL.iter().map(|w| w.class_name()).collect();
        assert_eq!(names, ["RcDate", "RcTimestamp", "RcDecimal", "RcUuid"]);
        for &wrapper in Wrapper::ALL {
            assert_eq!(wrapper.class_name(), format!("Rc{wrapper:?}"));
            assert_eq!(
                Wrapper::from_class_name(wrapper.class_name()),
                Some(wrapper)
            );
        }
        assert_eq!(Wrapper::from_class_name("Date"), None);
    }

    #[test]
    fn a_wrapper_checks_its_text_with_the_rule_encrypt_uses() {
        let cases = [
            (
                Wrapper::Date,
                "2026-11-23",
                "20261123",
                ConversionError::InvalidDate,
            ),
            (
                Wrapper::Timestamp,
                "2026-11-23T01:02:03.000000001Z",
                "2026-11-23",
                ConversionError::InvalidTimestamp,
            ),
            (
                Wrapper::Decimal,
                "1.50",
                "1e5",
                ConversionError::InvalidDecimal,
            ),
            (
                Wrapper::Uuid,
                "123e4567-e89b-12d3-a456-426614174000",
                "{123e4567-e89b-12d3-a456-426614174000}",
                ConversionError::InvalidUuid,
            ),
        ];
        for (wrapper, valid, invalid, error) in cases {
            assert_eq!(wrapper.check(valid), Ok(()), "{wrapper:?}");
            assert_eq!(wrapper.check(invalid), Err(error), "{wrapper:?}");
            assert_eq!(wrapper.invalid(), error, "{wrapper:?}");
        }
        assert_eq!(
            Wrapper::Decimal.check("NaN"),
            Err(ConversionError::NonFiniteDecimal)
        );
    }
}
