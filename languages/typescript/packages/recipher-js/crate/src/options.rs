//! The options of `encrypt` and `decrypt`: the object that each call takes
//! as its second argument.
//!
//! The first argument of a call is the thing to encrypt, or the stored thing
//! to decrypt. The options say what that thing is:
//!
//! - no options: one value, or an array of values;
//! - `{ kind }`: one value of a declared kind, or an array of them. Only
//!   `encrypt` takes a kind;
//! - `{ record }`: a row of the record, or an array of rows;
//! - `{ record, field }`: one field of a row, or an array of values of that
//!   field.
//!
//! Any other key is refused, so an option that this version does not have is
//! never ignored. A key whose value is `undefined` or `null` counts as
//! absent.

use napi::bindgen_prelude::{JsValue, Unknown};
use napi::{Env, ValueType};
use serde::de::IgnoredAny;
use serde::Deserialize;

use crate::ciphertext::{kind_in_options, Declared};
use crate::error::Error;
use crate::js;
use crate::outcome::Outcome;

/// The call that the options are given to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    /// `keyset.encrypt`.
    Encrypt,
    /// `cipher.decrypt` and `keyset.decrypt`.
    Decrypt,
}

/// Which of the keys `kind`, `record`, and `field` an options object has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Keys {
    pub(crate) kind: bool,
    pub(crate) record: bool,
    pub(crate) field: bool,
}

/// What the options ask a call to encrypt or decrypt, decided from their
/// keys alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// One value of a declared kind, or an array of them.
    Kind,
    /// A row of a record, or an array of rows.
    Row,
    /// One field of a row, or an array of values of that field.
    Field,
}

/// What is wrong with the options of a call, or with where its arguments
/// are. Each fault is the error `recipher_js::options`, with a help that
/// says what to pass instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Options that are not an object, or an object with a key that the
    /// call does not take. `null` and an array are not objects here.
    NotOptions,
    /// An object with none of the keys the call takes.
    NoKey,
    /// `kind` and `record` together.
    KindAndRecord,
    /// `field` without `record`.
    FieldWithoutRecord,
    /// `kind` given to `decrypt`.
    DecryptKind,
    /// A record declaration given as the first argument, where the value
    /// goes.
    RecordFirst,
}

/// Every [`Fault`]. The match in the test that reads this list has no
/// wildcard, so a new fault needs an entry here.
#[cfg(test)]
pub(crate) const FAULTS: [Fault; 6] = [
    Fault::NotOptions,
    Fault::NoKey,
    Fault::KindAndRecord,
    Fault::FieldWithoutRecord,
    Fault::DecryptKind,
    Fault::RecordFirst,
];

impl Fault {
    /// What went wrong, in one line.
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::NotOptions => {
                "the options are an object with `kind`, or with `record` and an optional `field`"
            }
            Self::NoKey => "the options have none of `kind`, `record`, and `field`",
            Self::KindAndRecord => "the options have both `kind` and `record`",
            Self::FieldWithoutRecord => "the options have `field` without `record`",
            Self::DecryptKind => "the options of `decrypt` have no `kind`",
            Self::RecordFirst => "a record declaration is the first argument, where the value goes",
        }
    }

    /// What to pass instead.
    pub(crate) fn help(self) -> &'static str {
        match self {
            Self::NotOptions | Self::NoKey => {
                "Pass `{ kind: kinds.int64 }` for one value, `{ record: UserRecord }` for a row, or `{ record: UserRecord, field: 'email' }` for one field of a row. Leave the options out to encrypt a value as its type."
            }
            Self::KindAndRecord => {
                "Pass `kind` for one value, or `record` for a row. A record's fields declare their own kinds."
            }
            Self::FieldWithoutRecord => {
                "Pass the field's record with it, as in `{ record: UserRecord, field: 'email' }`."
            }
            Self::DecryptKind => {
                "A ciphertext's kind is given to `Ciphertext.fromBytes(bytes, kind)`. `decrypt` takes `{ record }`, or `{ record, field }`, or no options."
            }
            Self::RecordFirst => {
                "Pass the row first and its record in the options, as in `keyset.encrypt(user, { record: UserRecord })` and `cipher.decrypt(stored, { record: UserRecord })`."
            }
        }
    }
}

/// Returns what options with `keys` ask `call` to encrypt or decrypt.
///
/// # Errors
///
/// Returns the [`Fault`] of a combination of keys that the call does not
/// take.
pub(crate) fn target(call: Call, keys: Keys) -> Result<Target, Fault> {
    match (keys.kind, keys.record, keys.field) {
        (true, true, _) => Err(Fault::KindAndRecord),
        (_, false, true) => Err(Fault::FieldWithoutRecord),
        (true, false, false) => match call {
            Call::Encrypt => Ok(Target::Kind),
            Call::Decrypt => Err(Fault::DecryptKind),
        },
        (false, true, false) => Ok(Target::Row),
        (false, true, true) => Ok(Target::Field),
        (false, false, false) => Err(Fault::NoKey),
    }
}

/// The options of a call, read.
pub(crate) enum Options<'e> {
    /// No options.
    None,
    /// `{ kind }`, with the kind it declares.
    Kind(Declared),
    /// `{ record }`, with the record declaration as given.
    Row { record: Unknown<'e> },
    /// `{ record, field }`, with the declaration and the field name as
    /// given.
    Field {
        record: Unknown<'e>,
        field: Unknown<'e>,
    },
}

/// The keys an options object may have. Any other key is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Shape {
    #[serde(default)]
    kind: Option<IgnoredAny>,
    #[serde(default)]
    record: Option<IgnoredAny>,
    #[serde(default)]
    field: Option<IgnoredAny>,
}

/// Reads the options of `call`. A missing argument reaches the addon as
/// `undefined`. `undefined` is no options.
///
/// # Errors
///
/// - `recipher_js::options`, for each [`Fault`] of the options;
/// - `recipher_js::not_a_kind`, when `kind` is not one of `kinds`, or
///   `nullable(..)` of one.
pub(crate) fn read<'e>(env: &Env, call: Call, options: Unknown<'e>) -> Outcome<Options<'e>> {
    let refused = |fault: Fault| Err(Error::options(fault).into());
    match options.get_type().ok() {
        Some(ValueType::Undefined) => return Ok(Options::None),
        Some(ValueType::Object) if !options.is_array().unwrap_or(true) => {}
        _ => return refused(Fault::NotOptions),
    }
    // The bridge reads the object's own keys, as it reads a value. So a key
    // on a polluted prototype is never read as an option.
    let frame = js::read(env, options).map_err(|_| Error::options(Fault::NotOptions))?;
    let bytes = frame.frame().as_bytes();
    let shape: Shape = stack_encrypt::dynamic::frame::serde::from_slice(bytes)
        .map_err(|_| Error::options(Fault::NotOptions))?;
    let keys = Keys {
        kind: shape.kind.is_some(),
        record: shape.record.is_some(),
        field: shape.field.is_some(),
    };
    match target(call, keys) {
        Err(fault) => refused(fault),
        Ok(Target::Kind) => kind_in_options(bytes).map(Options::Kind),
        Ok(Target::Row) => Ok(Options::Row {
            record: own(env, options, "record")?,
        }),
        Ok(Target::Field) => Ok(Options::Field {
            record: own(env, options, "record")?,
            field: own(env, options, "field")?,
        }),
    }
}

/// Returns the property `name` of `options`. The bridge has already read
/// `name` as one of the object's own keys.
fn own<'e>(env: &Env, options: Unknown<'e>, name: &str) -> Outcome<Unknown<'e>> {
    js::property(env, options, name)?.ok_or_else(|| Error::options(Fault::NotOptions).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::RecipherErrorFields;

    fn keys(kind: bool, record: bool, field: bool) -> Keys {
        Keys {
            kind,
            record,
            field,
        }
    }

    #[test]
    fn encrypt_takes_kind_or_record_or_record_and_field() {
        let encrypt = |k, r, f| target(Call::Encrypt, keys(k, r, f));
        assert_eq!(encrypt(true, false, false), Ok(Target::Kind));
        assert_eq!(encrypt(false, true, false), Ok(Target::Row));
        assert_eq!(encrypt(false, true, true), Ok(Target::Field));
        assert_eq!(encrypt(false, false, false), Err(Fault::NoKey));
        assert_eq!(encrypt(true, true, false), Err(Fault::KindAndRecord));
        assert_eq!(encrypt(true, true, true), Err(Fault::KindAndRecord));
        assert_eq!(encrypt(false, false, true), Err(Fault::FieldWithoutRecord));
        assert_eq!(encrypt(true, false, true), Err(Fault::FieldWithoutRecord));
    }

    #[test]
    fn decrypt_takes_record_or_record_and_field_and_no_kind() {
        let decrypt = |k, r, f| target(Call::Decrypt, keys(k, r, f));
        assert_eq!(decrypt(true, false, false), Err(Fault::DecryptKind));
        assert_eq!(decrypt(false, true, false), Ok(Target::Row));
        assert_eq!(decrypt(false, true, true), Ok(Target::Field));
        assert_eq!(decrypt(false, false, false), Err(Fault::NoKey));
        assert_eq!(decrypt(true, true, false), Err(Fault::KindAndRecord));
        assert_eq!(decrypt(true, true, true), Err(Fault::KindAndRecord));
        assert_eq!(decrypt(false, false, true), Err(Fault::FieldWithoutRecord));
        assert_eq!(decrypt(true, false, true), Err(Fault::FieldWithoutRecord));
    }

    #[test]
    fn every_fault_is_the_options_error_with_a_help_that_says_what_to_pass() {
        for fault in FAULTS {
            // No wildcard: a new fault needs a check of its help here.
            let names = match fault {
                Fault::NotOptions | Fault::NoKey => &["kind", "record", "field"][..],
                Fault::KindAndRecord => &["kind", "record"],
                Fault::FieldWithoutRecord => &["record", "field"],
                Fault::DecryptKind => &["Ciphertext.fromBytes", "record"],
                Fault::RecordFirst => &["{ record: UserRecord }"],
            };
            let error = RecipherErrorFields::from(Error::options(fault));
            assert_eq!(error.code, "recipher_js::options");
            assert_eq!(error.message, fault.message());
            let help = error.help.expect("every fault has a help");
            assert_eq!(help, fault.help());
            for name in names {
                assert!(help.contains(name), "{fault:?}: {help}");
            }
        }
    }
}
