//! Every failure the adapter reports, in the form of the object
//! JavaScript receives.
//!
//! Each error is a miette diagnostic: an error with a code, a message and
//! optional help. An error comes from one of three places:
//!
//! - the engine: the Stack Encrypt engine, the `stack-encrypt` crate;
//! - the value bridge, the `recipher-value-napi` crate that converts
//!   JavaScript values, as a [`Refusal`](recipher_value_napi::Refusal);
//! - the SDK itself, as an [`Error`].
//!
//! [`RecipherErrorFields::diagnostic`] turns any of them into a
//! [`RecipherErrorFields`]. That object has the error's code, message,
//! help, documentation URL, severity, structured fields and causes. No
//! error here contains a plaintext, a key, a token or a ciphertext.
//!
//! A cause is an error that led to another error. For a cause that is one of
//! CipherStash's own diagnostics, the failure includes its code and message. A
//! diagnostic is CipherStash's own when its code is in one of [`OWN_CODES`].
//! Any other cause, a diagnostic of another library included, is reported as
//! [`UNDESCRIBED_CAUSE`] and nothing else. Its message is text that CipherStash
//! does not control, so the adapter never copies it.

use std::error::Error as StdError;

use miette::Diagnostic;
use napi_derive::napi;
use stack_encrypt::dynamic::ValueKind;
use stack_encrypt::ErrorPayload;

use crate::ciphertext::Declared;

/// The SDK's own errors. They cover what the adapter refuses before
/// the engine reads it, and what goes wrong between the engine and JavaScript.
#[derive(Debug, thiserror::Error, Diagnostic)]
pub(crate) enum Error {
    /// `undefined` given as a value.
    #[error("`undefined` cannot be encrypted")]
    #[diagnostic(
        code(recipher_js::undefined),
        help("Check that the value is set: a misspelt property name gives `undefined`. Store a value that is not there as a database `NULL`.")
    )]
    Undefined,
    /// An `RcUuid`. The engine accepts a UUID, but this version of the SDK
    /// has no kind and no TypeScript type for one, so it refuses an `RcUuid`.
    #[error("this version of the SDK does not encrypt a UUID yet")]
    #[diagnostic(code(recipher_js::uuid), help("Encrypt the UUID as a string instead."))]
    Uuid,
    /// A value outside the engine's value model, or a value that Node-API
    /// failed to read.
    #[error("the value cannot be encrypted: it is not one the engine reads")]
    #[diagnostic(code(recipher_js::value))]
    Value,
    /// A getter in the application threw while the adapter read the
    /// value.
    #[error(
        "reading the value threw. The thrown error is not kept, because its message may hold the value"
    )]
    #[diagnostic(code(recipher_js::threw))]
    Threw,
    /// An array inside an array, given as one value.
    #[error("an array inside an array cannot be encrypted as one value")]
    #[diagnostic(
        code(recipher_js::not_a_scalar),
        help("To encrypt the inner array as a JSON document, wrap it in `json(..)`.")
    )]
    NotAScalar,
    /// An object given as one value.
    #[error("a plain object cannot be encrypted as one value")]
    #[diagnostic(
        code(recipher_js::plain_object),
        help("To encrypt the object as a JSON document, wrap it in `json(..)`.")
    )]
    PlainObject,
    /// `null` given as one value. A ciphertext contains one value, and
    /// `null` is the absence of one. Make it with [`Error::null_value`].
    /// That function picks the help for the kind declared.
    #[error("`null` cannot be encrypted as one value")]
    #[diagnostic(code(recipher_js::null_value))]
    NullValue {
        /// What to do instead: [`NULL_HELP`], [`NULL_HELP_NULLABLE`], or
        /// [`NULL_HELP_TYPED`].
        #[help]
        help: &'static str,
    },
    /// A whole `number` outside the safe range, given with an integer
    /// kind. The engine would store the `number` as it is, and a `number`
    /// that large may not keep the digits that were written.
    #[error("a whole `number` outside the safe range may not keep the digits that were written")]
    #[diagnostic(
        code(recipher_js::unsafe_integer),
        help("The safe range is 2^53 - 1 either side of zero. Pass the integer as a `bigint` instead.")
    )]
    UnsafeInteger,
    /// `decrypt` given something that is not a `Ciphertext`.
    #[error("decrypt accepts a Ciphertext, or an array of ciphertexts")]
    #[diagnostic(
        code(recipher_js::not_a_ciphertext),
        help("Read stored bytes with Ciphertext.fromBytes.")
    )]
    NotACiphertext,
    /// A record's decrypt call given something that is not the transport
    /// bytes of one ciphertext tree.
    #[error("a ciphertext tree is given as its transport bytes, in a Uint8Array")]
    #[diagnostic(code(recipher_js::not_a_tree))]
    NotATree,
    /// `passthroughValue` given something that is not the frame of one
    /// value.
    #[error("a passthrough value is read from its frame, in a Uint8Array")]
    #[diagnostic(code(recipher_js::not_a_frame))]
    NotAFrame,
    /// `RecordPlan.field` given a name that is not a field of the plan.
    #[error("the plan has no field of that name")]
    #[diagnostic(code(recipher_js::no_field))]
    NoField,
    /// `Ciphertext.fromBytes` given something that is not bytes.
    #[error("a ciphertext is read from a Uint8Array")]
    #[diagnostic(code(recipher_js::not_bytes))]
    NotBytes,
    /// Options of `encrypt` that are not an object whose only key is
    /// `kind`.
    #[error("the options of `encrypt` are an object with one key, `kind`")]
    #[diagnostic(
        code(recipher_js::options),
        help("Pass a kind from `kinds`, as in `{{ kind: kinds.int64 }}`.")
    )]
    Options,
    /// A `Json` declared as another kind than `json`, or `json` declared
    /// for a value that is not a `Json`.
    #[error("only a `json(..)` value is encrypted as the kind `json`")]
    #[diagnostic(
        code(recipher_js::json_kind),
        help("Wrap a JSON document in `json(..)`, and declare `kinds.json` or no kind.")
    )]
    JsonKind,
    /// A kind that is not one of `kinds`.
    #[error("the kind is not one of `kinds`")]
    #[diagnostic(
        code(recipher_js::not_a_kind),
        help("Pass a kind that the package exports, such as `kinds.string`, or `nullable(..)` of one.")
    )]
    NotAKind,
    /// A ciphertext that decrypted to a null, read with a kind that is not
    /// nullable. Rust's `decrypt::<i64>` refuses a null the same way.
    #[error(
        "the value decrypted to a null, and the kind given for the ciphertext is not nullable"
    )]
    #[diagnostic(
        code(recipher_js::opened_null),
        help("If the value may be absent, read it with `nullable(..)`, as in `Ciphertext.fromBytes(bytes, nullable(kinds.int64))`.")
    )]
    OpenedNull,
    /// A ciphertext that decrypted to another kind than the one named.
    #[error("the value decrypted, but it was not encrypted as `{kind}`, the kind given for the ciphertext")]
    #[diagnostic(code(recipher_js::opened_type))]
    OpenedType { kind: ValueKind },
    /// A ciphertext named as JSON that decrypted to text that is not JSON.
    #[error("the value decrypted, but it is not a JSON document")]
    #[diagnostic(code(recipher_js::not_a_document))]
    NotADocument,
    /// A test cipher's seed that is not 32 bytes.
    #[error("a test cipher's seed is a Uint8Array of 32 bytes")]
    #[diagnostic(code(recipher_js::testing_seed))]
    TestingSeed,
    /// `createTesting`, called in a build without the test cipher.
    // A build with the test cipher never returns this error.
    #[cfg_attr(feature = "testing", allow(dead_code))]
    #[error("this native build has no test cipher")]
    #[diagnostic(
        code(recipher_js::no_testing),
        help("Build it with `pnpm --filter @cipherstash/recipher build:debug`.")
    )]
    NoTesting,
    /// A call whose stack-encrypt work returned no result.
    #[error("stack-encrypt returned no result")]
    #[diagnostic(
        code(recipher_js::no_result),
        help("Report this as a bug in @cipherstash/recipher.")
    )]
    NoResult,
    /// A result that could not be made into a JavaScript value.
    #[error("the result could not be given to JavaScript")]
    #[diagnostic(
        code(recipher_js::build_value),
        help("Report this as a bug in @cipherstash/recipher.")
    )]
    BuildValue,
}

/// The help of a refused `null` declared as a variable-width kind, such as
/// `string`, plain or `nullable(..)`. A value of that kind has no fixed
/// size, so no declared kind makes a `null` of it encrypt.
pub(crate) const NULL_HELP: &str = "Store a value that is not there as a database `NULL`.";

/// The help of a refused `null` with no declared kind, or declared as a
/// fixed-width kind that is not nullable. The engine does not encrypt a
/// typed null as one value yet, so the help says the call will work later,
/// and does not suggest a call that fails today.
pub(crate) const NULL_HELP_NULLABLE: &str = "Store a value that is not there as a database `NULL`. A `null` declared as `nullable(..)` of a fixed-width kind, such as `{ kind: nullable(kinds.int64) }`, will encrypt once the engine encrypts typed nulls.";

/// The help of a refused `null` declared as `nullable(..)` of a
/// fixed-width kind: the call that will work once the engine encrypts a
/// typed null as one value.
pub(crate) const NULL_HELP_TYPED: &str = "Store a value that is not there as a database `NULL`. This `null` will encrypt once the engine encrypts typed nulls.";

impl Error {
    /// Returns the error for a `null` given as one value, with `declared`,
    /// the kind declared for it, if any.
    pub(crate) fn null_value(declared: Option<Declared>) -> Self {
        let help = match declared {
            Some(declared) if !crate::ciphertext::fixed_width(declared.kind) => NULL_HELP,
            Some(declared) if declared.nullable => NULL_HELP_TYPED,
            _ => NULL_HELP_NULLABLE,
        };
        Self::NullValue { help }
    }
}

/// How serious a failure is, as the diagnostic states it.
#[napi(string_enum = "snake_case")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// A failure: the call did not do what was asked.
    Error,
    /// Something a caller should look at.
    Warning,
    /// A suggestion.
    Advice,
}

impl From<miette::Severity> for Severity {
    fn from(severity: miette::Severity) -> Self {
        match severity {
            miette::Severity::Error => Self::Error,
            miette::Severity::Warning => Self::Warning,
            miette::Severity::Advice => Self::Advice,
        }
    }
}

/// A failure, as JavaScript receives it.
#[napi(object)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipherErrorFields {
    /// The error's code. A code is stable, so a caller can match on it.
    /// The code is one of three kinds:
    ///
    /// - a diagnostic's code, such as the engine's `stack_encrypt::aead`;
    /// - the value bridge's code for a scalar it refused, such as
    ///   `ERR_INTEGER_RANGE`;
    /// - the SDK's own code, such as `recipher_js::not_a_ciphertext`.
    pub code: String,
    /// What went wrong, in one line.
    pub message: String,
    /// What to do about the error, when the error says.
    pub help: Option<String>,
    /// A documentation page for the error, when it has one.
    pub url: Option<String>,
    /// How serious the failure is. The severity is `error` unless the
    /// diagnostic states another one.
    pub severity: Severity,
    /// The error's structured fields, keyed by `snake_case` name. For
    /// example, a ZeroKMS failure has `request_kind`. The map is empty when
    /// the error has no fields.
    #[napi(ts_type = "Record<string, JsonValue>")]
    pub fields: serde_json::Map<String, serde_json::Value>,
    /// The errors that caused this one, outermost first.
    pub causes: Vec<ErrorCause>,
    /// The field at fault, when it is known.
    pub field: Option<String>,
    /// The name of the record declaration at fault, when it is known. The
    /// fault is in the declaration, in a record of it, or in an encrypted
    /// record of it.
    pub record: Option<String>,
}

/// One error in a failure's cause chain.
#[napi(object)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorCause {
    /// The cause's code, when the cause is one of the engine's own errors.
    pub code: Option<String>,
    /// The message of the engine's error. For an error from another
    /// library, the message is this fixed text:
    /// `an error from another library`.
    pub message: String,
}

/// The message reported for a cause from another library.
pub const UNDESCRIBED_CAUSE: &str = "an error from another library";

/// The most causes the adapter reads from a cause chain. A chain this
/// long is a loop or a bug. The limit means a looping chain cannot make the
/// walk run forever.
const MAX_CAUSES: usize = 16;

/// The code prefixes of CipherStash's own diagnostics: the engine's
/// crates and this SDK's. A cause whose code has another prefix is from
/// another library, and its message is not copied.
const OWN_CODES: [&str; 5] = [
    "stack_encrypt",
    "stack_kms",
    "stack_auth",
    "stack_profile",
    "recipher_js",
];

/// Whether `diagnostic` is one of CipherStash's own, by its code.
fn is_own(diagnostic: &dyn Diagnostic) -> bool {
    diagnostic.code().is_some_and(|code| {
        let code = code.to_string();
        OWN_CODES
            .iter()
            .any(|prefix| stack_encrypt::diagnostic::is_code_of(prefix, &code))
    })
}

/// One cause in a cause chain.
enum Cause<'a> {
    /// A diagnostic, found as a diagnostic source. It is CipherStash's own
    /// only when [`is_own`] says so.
    Ours(&'a dyn Diagnostic),
    /// Any error found as a plain source.
    Foreign(&'a (dyn StdError + 'static)),
}

/// Returns the cause of a diagnostic: its diagnostic source if it has one,
/// or else its plain source.
fn next_of(diagnostic: &dyn Diagnostic) -> Option<Cause<'_>> {
    diagnostic
        .diagnostic_source()
        .map(Cause::Ours)
        .or_else(|| diagnostic.source().map(Cause::Foreign))
}

/// Returns the error's causes, in order. After the first cause that is not
/// one of CipherStash's own diagnostics, the walk follows only plain
/// sources, to the end of the chain.
fn causes_of(error: &dyn Diagnostic) -> Vec<ErrorCause> {
    let mut out = Vec::new();
    let mut next = next_of(error);
    while let Some(cause) = next {
        if out.len() == MAX_CAUSES {
            break;
        }
        next = match cause {
            Cause::Ours(diagnostic) if is_own(diagnostic) => {
                out.push(ErrorCause {
                    code: diagnostic.code().map(|code| code.to_string()),
                    message: diagnostic.to_string(),
                });
                next_of(diagnostic)
            }
            Cause::Ours(diagnostic) => {
                out.push(ErrorCause {
                    code: None,
                    message: UNDESCRIBED_CAUSE.to_owned(),
                });
                diagnostic.source().map(Cause::Foreign)
            }
            Cause::Foreign(foreign) => {
                out.push(ErrorCause {
                    code: None,
                    message: UNDESCRIBED_CAUSE.to_owned(),
                });
                foreign.source().map(Cause::Foreign)
            }
        };
    }
    out
}

impl RecipherErrorFields {
    /// Returns the failure for any diagnostic. The structured fields come
    /// from `payload`, when there is one. The failure's `field` is the
    /// payload's `field`, when the payload has one.
    pub(crate) fn diagnostic(
        error: &dyn Diagnostic,
        payload: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Self {
        let fields = payload.unwrap_or_default();
        Self {
            // Every error the adapter reports has a code, so
            // JavaScript never receives this fallback.
            code: error.code().map_or_else(
                || "recipher_js::unknown".to_owned(),
                |code| code.to_string(),
            ),
            message: error.to_string(),
            help: error.help().map(|help| help.to_string()),
            url: error.url().map(|url| url.to_string()),
            severity: error.severity().map_or(Severity::Error, Severity::from),
            field: fields
                .get("field")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            causes: causes_of(error),
            fields,
            record: None,
        }
    }

    /// Returns the failure for an engine error, with its structured fields.
    pub(crate) fn engine<E: ErrorPayload>(error: &E) -> Self {
        Self::diagnostic(error, Some(error.payload()))
    }
}

impl From<Error> for RecipherErrorFields {
    fn from(error: Error) -> Self {
        Self::diagnostic(&error, None)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Error, ErrorCause, RecipherErrorFields, Severity, NULL_HELP, NULL_HELP_NULLABLE,
        NULL_HELP_TYPED, UNDESCRIBED_CAUSE,
    };
    use crate::ciphertext::Declared;
    use stack_encrypt::dynamic::ValueKind;

    #[test]
    fn an_aead_failure_keeps_the_engine_code_message_and_help() {
        let error = RecipherErrorFields::engine(&stack_encrypt::Error::Aead);
        assert_eq!(error.code, "stack_encrypt::aead");
        // The message is the engine's one-line message. The help is a
        // separate field, and is never appended to the message.
        assert_eq!(error.message, stack_encrypt::Error::Aead.to_string());
        assert!(error
            .help
            .as_deref()
            .is_some_and(|help| help.starts_with("Open the value under the context")));
        assert_eq!(error.url, None);
        // A diagnostic that states no severity is an error.
        assert_eq!(error.severity, Severity::Error);
        assert!(error.causes.is_empty());
    }

    #[derive(Debug, thiserror::Error, miette::Diagnostic)]
    #[error("inner")]
    #[diagnostic(code(stack_encrypt::probe_inner))]
    struct Inner(#[source] std::io::Error);

    #[derive(Debug, thiserror::Error, miette::Diagnostic)]
    #[error("outer")]
    #[diagnostic(
        code(probe::outer),
        help("try again"),
        url("https://example.com/outer"),
        severity(Warning)
    )]
    struct Outer(
        #[source]
        #[diagnostic_source]
        Inner,
    );

    #[test]
    fn a_diagnostic_keeps_its_help_url_fields_and_causes() {
        let secret = "library text that may quote a value";
        let outer = Outer(Inner(std::io::Error::other(secret)));
        let payload = [
            ("field".to_owned(), "age".into()),
            ("count".to_owned(), 3.into()),
        ]
        .into_iter()
        .collect();
        let error = RecipherErrorFields::diagnostic(&outer, Some(payload));
        assert_eq!(error.code, "probe::outer");
        assert_eq!(error.message, "outer");
        assert_eq!(error.help.as_deref(), Some("try again"));
        assert_eq!(error.url.as_deref(), Some("https://example.com/outer"));
        assert_eq!(error.severity, Severity::Warning);
        // Every payload field reaches the failure, and the payload's
        // `field` also sets the typed `field`.
        assert_eq!(error.fields["count"], 3);
        assert_eq!(error.field.as_deref(), Some("age"));
        // The engine's own cause keeps its code. The other library's cause
        // is reported as one from another library, and its message is not
        // copied.
        assert_eq!(
            error.causes,
            [
                ErrorCause {
                    code: Some("stack_encrypt::probe_inner".to_owned()),
                    message: "inner".to_owned(),
                },
                ErrorCause {
                    code: None,
                    message: UNDESCRIBED_CAUSE.to_owned(),
                },
            ]
        );
        assert!(!format!("{error:?}").contains(secret));
    }

    #[test]
    fn an_error_of_the_sdks_own_has_its_code_message_and_help() {
        let error = RecipherErrorFields::from(Error::Undefined);
        assert_eq!(error.code, "recipher_js::undefined");
        assert_eq!(error.message, "`undefined` cannot be encrypted");
        assert_eq!(
            error.help.as_deref(),
            Some("Check that the value is set: a misspelt property name gives `undefined`. Store a value that is not there as a database `NULL`.")
        );
        assert_eq!(error.severity, Severity::Error);
        assert!(error.fields.is_empty() && error.causes.is_empty());
    }

    /// A diagnostic from another library, whose message quotes a value.
    #[derive(Debug, thiserror::Error, miette::Diagnostic)]
    #[error("library text that may quote a value")]
    #[diagnostic(code(other_library::refused))]
    struct ForeignDiagnostic;

    #[derive(Debug, thiserror::Error, miette::Diagnostic)]
    #[error("outer")]
    #[diagnostic(code(stack_encrypt::probe_outer))]
    struct WrapsForeign(
        #[source]
        #[diagnostic_source]
        ForeignDiagnostic,
    );

    #[test]
    fn a_diagnostic_cause_from_another_library_is_not_copied() {
        let error = RecipherErrorFields::diagnostic(&WrapsForeign(ForeignDiagnostic), None);
        assert_eq!(
            error.causes,
            [ErrorCause {
                code: None,
                message: UNDESCRIBED_CAUSE.to_owned(),
            }]
        );
        assert!(!format!("{error:?}").contains("quote a value"));
    }

    /// A diagnostic that is its own diagnostic source: a looping chain.
    #[derive(Debug)]
    struct DiagnosticLoop;

    impl std::fmt::Display for DiagnosticLoop {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("loop")
        }
    }

    impl std::error::Error for DiagnosticLoop {}

    impl miette::Diagnostic for DiagnosticLoop {
        fn code<'a>(&'a self) -> Option<Box<dyn std::fmt::Display + 'a>> {
            Some(Box::new("stack_encrypt::probe_loop"))
        }

        fn diagnostic_source(&self) -> Option<&dyn miette::Diagnostic> {
            Some(self)
        }
    }

    /// An error that is its own source: a looping chain of plain errors.
    #[derive(Debug)]
    struct SourceLoop;

    impl std::fmt::Display for SourceLoop {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("library text that may quote a value")
        }
    }

    impl std::error::Error for SourceLoop {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self)
        }
    }

    #[derive(Debug, thiserror::Error, miette::Diagnostic)]
    #[error("outer")]
    #[diagnostic(code(stack_encrypt::probe_outer))]
    struct WrapsSourceLoop(#[source] SourceLoop);

    #[test]
    fn a_looping_diagnostic_chain_stops_at_the_limit() {
        let error = RecipherErrorFields::diagnostic(&DiagnosticLoop, None);
        assert_eq!(error.causes.len(), super::MAX_CAUSES);
        assert!(error
            .causes
            .iter()
            .all(|cause| cause.code.as_deref() == Some("stack_encrypt::probe_loop")));
    }

    #[test]
    fn a_looping_chain_of_plain_errors_stops_at_the_limit() {
        let error = RecipherErrorFields::diagnostic(&WrapsSourceLoop(SourceLoop), None);
        assert_eq!(error.causes.len(), super::MAX_CAUSES);
        assert!(error
            .causes
            .iter()
            .all(|cause| cause.code.is_none() && cause.message == UNDESCRIBED_CAUSE));
    }

    /// Returns one of each variant of [`Error`]. The match has no wildcard,
    /// so the crate does not compile when a new variant has no entry here.
    fn every_error() -> Vec<Error> {
        let all = vec![
            Error::Undefined,
            Error::Uuid,
            Error::Value,
            Error::Threw,
            Error::NotAScalar,
            Error::PlainObject,
            Error::null_value(None),
            Error::UnsafeInteger,
            Error::NotACiphertext,
            Error::NotATree,
            Error::NotAFrame,
            Error::NoField,
            Error::NotBytes,
            Error::Options,
            Error::JsonKind,
            Error::NotAKind,
            Error::OpenedNull,
            Error::OpenedType {
                kind: ValueKind::String,
            },
            Error::NotADocument,
            Error::TestingSeed,
            Error::NoTesting,
            Error::NoResult,
            Error::BuildValue,
        ];
        for error in &all {
            match error {
                Error::Undefined
                | Error::Uuid
                | Error::Value
                | Error::Threw
                | Error::NotAScalar
                | Error::PlainObject
                | Error::NullValue { .. }
                | Error::UnsafeInteger
                | Error::NotACiphertext
                | Error::NotATree
                | Error::NotAFrame
                | Error::NoField
                | Error::NotBytes
                | Error::Options
                | Error::JsonKind
                | Error::NotAKind
                | Error::OpenedNull
                | Error::OpenedType { .. }
                | Error::NotADocument
                | Error::TestingSeed
                | Error::NoTesting
                | Error::NoResult
                | Error::BuildValue => {}
            }
        }
        all
    }

    /// Returns the help that `error` states, or `None` for an error that
    /// leaves nothing for the caller to do. The match has no wildcard, so a
    /// new variant needs an entry here.
    fn help_of(error: &Error) -> Option<&'static str> {
        match error {
            Error::Undefined => Some("Check that the value is set: a misspelt property name gives `undefined`. Store a value that is not there as a database `NULL`."),
            Error::Uuid => Some("Encrypt the UUID as a string instead."),
            Error::NotAScalar => {
                Some("To encrypt the inner array as a JSON document, wrap it in `json(..)`.")
            }
            Error::PlainObject => {
                Some("To encrypt the object as a JSON document, wrap it in `json(..)`.")
            }
            Error::NullValue { .. } => Some(NULL_HELP_NULLABLE),
            Error::UnsafeInteger => Some(
                "The safe range is 2^53 - 1 either side of zero. Pass the integer as a `bigint` instead.",
            ),
            Error::Options => Some("Pass a kind from `kinds`, as in `{ kind: kinds.int64 }`."),
            Error::JsonKind => {
                Some("Wrap a JSON document in `json(..)`, and declare `kinds.json` or no kind.")
            }
            Error::NotACiphertext => Some("Read stored bytes with Ciphertext.fromBytes."),
            Error::NotAKind => {
                Some("Pass a kind that the package exports, such as `kinds.string`, or `nullable(..)` of one.")
            }
            Error::OpenedNull => Some("If the value may be absent, read it with `nullable(..)`, as in `Ciphertext.fromBytes(bytes, nullable(kinds.int64))`."),
            Error::NoTesting => {
                Some("Build it with `pnpm --filter @cipherstash/recipher build:debug`.")
            }
            Error::NoResult | Error::BuildValue => {
                Some("Report this as a bug in @cipherstash/recipher.")
            }
            Error::Value
            | Error::Threw
            | Error::NotATree
            | Error::NotAFrame
            | Error::NoField
            | Error::NotBytes
            | Error::OpenedType { .. }
            | Error::NotADocument
            | Error::TestingSeed => None,
        }
    }

    #[test]
    fn a_null_has_the_help_for_its_declared_kind() {
        let help = |declared| RecipherErrorFields::from(Error::null_value(declared)).help;
        let nullable = |kind| Declared {
            kind,
            nullable: true,
        };
        // No kind, or a fixed-width kind that is not nullable: declare it
        // `nullable(..)`.
        for declared in [
            None,
            Some(Declared::plain(ValueKind::Int64)),
            Some(Declared::plain(ValueKind::Timestamp)),
        ] {
            assert_eq!(help(declared).as_deref(), Some(NULL_HELP_NULLABLE));
        }
        // `nullable(..)` of a fixed-width kind: the call is the one to use,
        // once the engine encrypts typed nulls.
        for kind in [ValueKind::Int64, ValueKind::Bool, ValueKind::Timestamp] {
            assert_eq!(help(Some(nullable(kind))).as_deref(), Some(NULL_HELP_TYPED));
        }
        // A variable-width kind, plain or nullable: no kind helps.
        for kind in [ValueKind::String, ValueKind::Bytes, ValueKind::Json] {
            assert_eq!(
                help(Some(Declared::plain(kind))).as_deref(),
                Some(NULL_HELP)
            );
            assert_eq!(help(Some(nullable(kind))).as_deref(), Some(NULL_HELP));
        }
    }

    #[test]
    fn every_error_states_its_help_and_no_other() {
        for error in every_error() {
            let help = help_of(&error);
            let fields = RecipherErrorFields::from(error);
            assert_eq!(fields.help.as_deref(), help, "{}", fields.code);
        }
    }

    #[test]
    fn every_error_has_a_recipher_code_of_its_own() {
        let mut codes = std::collections::BTreeSet::new();
        for error in every_error() {
            let code = RecipherErrorFields::from(error).code;
            assert!(
                stack_encrypt::diagnostic::is_code_of("recipher_js", &code),
                "{code} is not `recipher_js::` and a snake_case name"
            );
            assert!(codes.insert(code.clone()), "{code} is used twice");
        }
    }
}
