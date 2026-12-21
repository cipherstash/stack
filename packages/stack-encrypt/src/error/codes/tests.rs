use miette::Diagnostic;
use uuid::Uuid;

use crate::diagnostic::is_code_of;
use crate::index::{TermBytesError, TermError};
use crate::{BlobError, Descriptor, Error, LabelError, PlanError, SealedValueError};

/// One row per variant of an enum, written `pattern => value`. The
/// patterns are the arms of a match with no wildcard, so a variant with
/// no row fails to compile, and each value must match its own pattern.
macro_rules! variants {
    ($($pattern:pat => $value:expr),+ $(,)?) => {{
        let rows = vec![$({
            let value = $value;
            assert!(matches!(value, $pattern), "{value:?} is not {}", stringify!($pattern));
            value
        }),+];
        for row in &rows {
            match row {
                $($pattern => {})+
            }
        }
        rows
    }};
}

/// A test's row: an error, boxed with its type's name.
type Row = (&'static str, Box<dyn Diagnostic>);

fn boxed<E: Diagnostic + 'static>(rows: Vec<E>) -> impl Iterator<Item = Row> {
    rows.into_iter().map(crate::diagnostic::named)
}

/// A storage profile error, from reading `bytes` as a `u32`: the
/// profile's errors have no public constructor, so one is provoked.
fn storage_error(bytes: &[u8]) -> recipher_frame::storage::Error {
    recipher_frame::storage::from_slice::<u32>(bytes).unwrap_err()
}

/// One of every variant of every error type here.
fn every_variant() -> Vec<Row> {
    let cause = || Box::new(std::io::Error::other("cause"));
    let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let field = || "age".to_string();
    let mut errors = Vec::new();
    errors.extend(boxed(variants![
        Error::Kms(_) => Error::Kms(crate::kms::Error::Unexpected("kms".into())),
        Error::Aead => Error::Aead,
        Error::OpenedType { .. } => Error::OpenedType { expected: "i32" },
        Error::JsonWrongEntry { .. } => Error::JsonWrongEntry {
            expected: "the entry at the path asked for",
        },
        Error::JsonWildcardTruncated { .. } => Error::JsonWildcardTruncated { bound: 64 },
        Error::JsonNotALeaf => Error::JsonNotALeaf,
        Error::KeyCountMismatch { .. } => Error::KeyCountMismatch {
            expected: 2,
            received: 1,
        },
        Error::DescriptorTooLong { .. } => Error::DescriptorTooLong { len: 513 },
        Error::PathSegment { .. } => Error::PathSegment {
            index: 1,
            why: crate::context::SegmentError::Empty,
        },
        Error::Config(_) => Error::Config(cause()),
        Error::Term(_) => Error::Term(TermError::EmptyTermText),
        Error::Other(_) => Error::Other(cause()),
        // The same refusal as the dynamic `Error::Source` row, whose
        // code it shows through.
        Error::Input(_) => Error::Input(Box::new(crate::error::refusal::Error::bad_source(
            crate::error::refusal::Reason::FieldMissing,
        ))),
        Error::UnsupportedShape => Error::UnsupportedShape,
        Error::ContextMismatch { .. } => Error::ContextMismatch {
            stored: Descriptor::of("users"),
        },
        Error::ResponseShape => Error::ResponseShape,
        Error::KeysetMismatch { .. } => Error::KeysetMismatch { left: a, right: b },
        Error::KeysetLoad { .. } => Error::KeysetLoad {
            keyset_id: a,
            source: std::sync::Arc::new(Error::KeysetMismatch { left: a, right: b }),
        },
        Error::ForeignKeyset { .. } => Error::ForeignKeyset {
            expected: a,
            found: b,
        },
        Error::NoKeyset => Error::NoKeyset,
        Error::NotOpened => Error::NotOpened,
        Error::Plan(_) => Error::Plan(PlanError::BindInQuery),
        Error::Blob(_) => Error::Blob(BlobError::NotABlob),
    ]));
    errors.extend(boxed(variants![
        BlobError::Unwritable(_) => BlobError::Unwritable(storage_error(b"VCS\x01\x0a\x01\x00\x00\x00")),
        BlobError::NotABlob => BlobError::NotABlob,
        BlobError::UnsupportedVersion { .. } => BlobError::UnsupportedVersion { version: 2 },
        BlobError::Malformed(_) => BlobError::Malformed(storage_error(b"VCS\x01\xff")),
        BlobError::Mismatch(_) => BlobError::Mismatch(storage_error(b"VCS\x01\x0a\x01\x00\x00\x00x")),
    ]));
    errors.extend(boxed(variants![
        SealedValueError::UnknownVersion(_) => SealedValueError::UnknownVersion(9),
        SealedValueError::Truncated => SealedValueError::Truncated,
        SealedValueError::TagTooLong(_) => SealedValueError::TagTooLong(70_000),
    ]));
    errors.extend(boxed(variants![
        TermError::Prf(_) => TermError::Prf(cause()),
        TermError::Ore(_) => TermError::Ore(clww_ore::Error),
        TermError::OreBlockTooLong => TermError::OreBlockTooLong,
        TermError::OreBlockTrailingNul => TermError::OreBlockTrailingNul,
        TermError::OreBlock(_) => TermError::OreBlock(cause()),
        TermError::InvalidOptions(_) => TermError::InvalidOptions("k out of range"),
        TermError::EmptyTermText => TermError::EmptyTermText,
        TermError::NoEqualityTerm => TermError::NoEqualityTerm,
        TermError::NoOrderTerm => TermError::NoOrderTerm,
        TermError::Normalize(_) => {
            TermError::Normalize(recipher_normalize::NormalizeError::UnassignedCodePoint)
        },
        TermError::Bytes(_) => TermError::Bytes(TermBytesError::OddMatchTermsLength(3)),
        TermError::JsonPath(_) => TermError::JsonPath(crate::index::json::JsonPathError {
            reason: "expected `$`",
            at: 0,
        }),
        TermError::JsonTooDeep => TermError::JsonTooDeep,
        TermError::JsonTooWide => TermError::JsonTooWide,
        TermError::JsonWildcardTooWide => TermError::JsonWildcardTooWide,
        TermError::JsonLeafNotOrdered => TermError::JsonLeafNotOrdered,
        TermError::JsonPathNotOrdered => TermError::JsonPathNotOrdered,
        TermError::JsonOrderingAtPosition => TermError::JsonOrderingAtPosition,
        TermError::JsonValueNotScalar => TermError::JsonValueNotScalar,
        TermError::JsonNumberNotFinite => TermError::JsonNumberNotFinite,
    ]));
    errors.extend(boxed(variants![
        TermBytesError::WrongEqualityTermLength(_) => {
            TermBytesError::WrongEqualityTermLength(3)
        },
        TermBytesError::OddMatchTermsLength(_) => TermBytesError::OddMatchTermsLength(3),
        TermBytesError::MatchPositionOutOfRange { .. } => {
            TermBytesError::MatchPositionOutOfRange {
                position: 900,
                filter_size: 256,
            }
        },
        TermBytesError::MalformedCllwCiphertext(_) => {
            TermBytesError::MalformedCllwCiphertext(3)
        },
        TermBytesError::MalformedOreBlockCiphertext(_) => {
            TermBytesError::MalformedOreBlockCiphertext(3)
        },
    ]));
    errors.extend(boxed(variants![
        LabelError::Empty => LabelError::Empty,
        LabelError::EmptySegment { .. } => LabelError::EmptySegment { index: 0 },
        LabelError::Separator { .. } => LabelError::Separator { index: 0 },
        LabelError::Reserved { .. } => LabelError::Reserved {
            index: 0,
            found: '(',
        },
        LabelError::ReservedPrefix { .. } => LabelError::ReservedPrefix { index: 0 },
        LabelError::NotText => LabelError::NotText,
    ]));
    errors.extend(boxed(variants![
        PlanError::ContextLabel(_) => PlanError::ContextLabel(LabelError::Empty),
        PlanError::FieldLabel { .. } => PlanError::FieldLabel {
            field: field(),
            source: LabelError::Empty,
        },
        PlanError::DuplicateField { .. } => PlanError::DuplicateField { field: field() },
        PlanError::SharedIdentity { .. } => PlanError::SharedIdentity {
            identity: "age".into(),
            first: "age".into(),
            second: "years".into(),
        },
        PlanError::DuplicateIndex { .. } => PlanError::DuplicateIndex {
            at: field(),
            index: "eq",
        },
        PlanError::EmptyIndexes => PlanError::EmptyIndexes,
        PlanError::EmptyComponent => PlanError::EmptyComponent,
        PlanError::ContextNotStorable { .. } => PlanError::ContextNotStorable {
            field: "users/email".into(),
        },
        PlanError::NotInPlan { .. } => PlanError::NotInPlan { field: field() },
        PlanError::NotInValue { .. } => PlanError::NotInValue { field: field() },
        PlanError::FieldType { .. } => PlanError::FieldType {
            field: field(),
            expected: "int64",
        },
        PlanError::NoSuchField { .. } => PlanError::NoSuchField { field: field() },
        PlanError::IndexOverlap { .. } => PlanError::IndexOverlap {
            at: field(),
            first: "ore",
            second: "ope",
            operator: crate::op::Op::Lt,
        },
        PlanError::TwoContextSources { .. } => PlanError::TwoContextSources {
            first: "the plan",
            second: "the call",
        },
        PlanError::BindInQuery => PlanError::BindInQuery,
    ]));
    #[cfg(feature = "dynamic")]
    errors.extend(dynamic_variants());
    errors
}

#[cfg(feature = "dynamic")]
fn dynamic_variants() -> Vec<Row> {
    use crate::dynamic::{Error, Found, Reason, TargetError, ValueKind};
    use crate::error::refusal::{Path, Step};
    use crate::target::IndexSpec;
    let name = || "email".to_string();
    let target = || "TextEq".to_string();
    let mut errors = Vec::new();
    errors.extend(boxed(variants![
        Error::Context { .. } => Error::bad_context(Reason::EmptyContext),
        Error::Term { .. } => Error::Term {
            field: Some(name()),
            kind: IndexSpec::Equality,
        },
        Error::Plan { .. } => Error::bad_plan(Reason::NoFields),
        Error::UntypedIndex { .. } => Error::UntypedIndex { field: name() },
        Error::Source { .. } => Error::bad_source(Reason::FieldMissing),
        Error::Value { .. } => Error::bad_value(Reason::NotAScalar, Found::Null),
        Error::SourceFailed { .. } => Error::SourceFailed {
            place: Path::new(vec![Step::Key(name())]),
            row: None,
            cause: recipher_aead::plaintext::SourceError::msg("getter threw"),
        },
        Error::IndexRefused { .. } => Error::IndexRefused {
            place: Path::new(vec![Step::Key(name())]),
            row: None,
            cause: TermError::OreBlockTooLong,
        },
        Error::Record { .. } => Error::bad_record(Reason::NoCiphertextNode),
        Error::Predicate { .. } => Error::Predicate {
            field: Some(name()),
            reason: Reason::JsonPredicateUnsupported,
            construct: "`like_regex`",
            at: 4,
        },
        Error::Internal => Error::Internal,
        Error::Target(_) => Error::Target(TargetError::NoTargets { name: target() }),
        Error::Cipher(_) => Error::Cipher(crate::Error::Aead),
    ]));
    errors.extend(boxed(variants![
        TargetError::NoTargets { .. } => TargetError::NoTargets { name: target() },
        TargetError::Unknown { .. } => TargetError::Unknown { name: target() },
        TargetError::Unproducible { .. } => TargetError::Unproducible {
            name: target(),
            reason: "block ORE".into(),
        },
        TargetError::NoQuery { .. } => TargetError::NoQuery { name: target() },
        TargetError::ContextField { .. } => TargetError::ContextField {
            name: name(),
            context_field: "tenant".into(),
        },
        TargetError::Kind { .. } => TargetError::Kind {
            name: name(),
            target: target(),
            expected: Some(ValueKind::String),
            declared: ValueKind::UInt64,
        },
        TargetError::Column { .. } => TargetError::Column {
            name: name(),
            label: "app/users/email".into(),
            reason: "two segments".into(),
        },
        TargetError::Plaintext { .. } => TargetError::Plaintext {
            name: name(),
            target: target(),
            expected: Some(ValueKind::String),
            found: None,
        },
        TargetError::Stored { .. } => TargetError::Stored {
            name: name(),
            target: target(),
            reason: "not JSON".into(),
        },
        TargetError::Json { .. } => TargetError::Json {
            name: name(),
            target: target(),
            reason: "json_duplicate_key",
        },
        TargetError::Other(_) => TargetError::Other(Box::new(std::io::Error::other("boom"))),
    ]));
    errors
}

/// Every variant has a code in this crate's namespace and `snake_case`,
/// save one that carries a stack-kms error, whose code is that error's.
#[test]
fn every_variant_has_a_code_of_this_crate() {
    for (_, error) in every_variant() {
        let code = error
            .code()
            .unwrap_or_else(|| panic!("{error:?} has no code"))
            .to_string();
        assert!(
            is_code_of("stack_encrypt", &code) || is_code_of("stack_kms", &code),
            "{code}"
        );
    }
}

/// No two variants share a code: callers branch on it.
#[test]
fn no_two_variants_share_a_code_by_mistake() {
    let errors = every_variant();
    let shared =
        crate::diagnostic::shared_codes(errors.iter().map(|(name, error)| (*name, error.as_ref())));
    let codes: Vec<&str> = shared.keys().map(String::as_str).collect();
    assert_eq!(codes, [] as [&str; 0], "{shared:#?}");
}

/// A stored context can be customer data: its descriptor stays out of
/// the message and the payload, which give its length and parts.
#[test]
fn a_context_mismatch_does_not_render_the_stored_context() {
    use crate::ErrorPayload;
    let error = Error::ContextMismatch {
        stored: Descriptor::of(("tenant", "marker-tenant")),
    };
    let shown = format!("{error} {:?}", error.payload());
    assert!(!shown.contains("marker-tenant"), "{shown}");
    assert_eq!(error.payload()["stored_parts"], 2);
}

/// A PRF backend's error is another library's: it is the source and
/// never the message.
#[test]
fn a_prf_backends_message_is_the_source_only() {
    let error = TermError::Prf(Box::new(std::io::Error::other("marker-cause")));
    assert!(!error.to_string().contains("marker-cause"), "{error}");
    assert!(std::error::Error::source(&error)
        .is_some_and(|source| source.to_string().contains("marker-cause")));
}

/// The slots an implementation fills show its message as given: the
/// implementation answers for it under the rule, and its own report is
/// the useful one ("unsupported EQL ciphertext producer or version").
#[test]
fn an_implementations_own_error_shows_its_message() {
    let error = Error::Other("the implementation's own words".into());
    assert_eq!(error.to_string(), "the implementation's own words");
    assert_eq!(
        error.code().map(|code| code.to_string()).as_deref(),
        Some("stack_encrypt::other")
    );
}

#[test]
fn a_foreign_keyset_carries_both_keysets() {
    use crate::ErrorPayload;
    let (expected, found) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let error = Error::ForeignKeyset { expected, found };
    assert_eq!(error.payload()["expected"], expected.to_string());
    assert_eq!(error.payload()["found"], found.to_string());
    assert!(error.help().is_some());
}

/// `Kms` is transparent all the way: a ZeroKMS keyset-not-found reads
/// as itself, code and help, through the encryption error.
#[test]
fn a_kms_error_shows_through() {
    let error = Error::Kms(crate::kms::Error::Unexpected("kms".into()));
    assert_eq!(
        error.code().map(|code| code.to_string()).as_deref(),
        Some("stack_kms::unexpected")
    );
    assert_eq!(error.to_string(), "Unexpected error: kms");
}

/// The code and the help of an error, as text.
fn code_and_help(error: &dyn Diagnostic) -> (Option<String>, Option<String>) {
    (
        error.code().map(|code| code.to_string()),
        error.help().map(|help| help.to_string()),
    )
}

/// A report of an index's refusal shows the refusal's code and help, and
/// the code and help of its cause below them. The crate's error shows the
/// same, through `Input`.
#[test]
fn an_index_refusal_reports_the_code_and_help_of_its_cause() {
    use crate::error::refusal::{self, Path, Step};

    let refused = refusal::Error::IndexRefused {
        place: Path::new(vec![Step::Key(String::from("tags")), Step::Index(1)]),
        row: None,
        cause: TermError::OreBlockTooLong,
    };
    let error = Error::Input(Box::new(refused));

    let (code, help) = code_and_help(&error);
    assert_eq!(code.as_deref(), Some("stack_encrypt::index_refused"));
    assert!(
        help.is_some_and(|help| help.starts_with("The cause says why")),
        "the refusal should have its own help"
    );

    let cause = error.diagnostic_source().map(code_and_help);
    assert_eq!(
        cause
            .as_ref()
            .map(|(code, help)| (code.as_deref(), help.is_some())),
        Some((Some("stack_encrypt::ore_block_too_long"), true)),
        "the cause should be a diagnostic, with its code and its help"
    );

    let mut report = String::new();
    miette::NarratableReportHandler::new()
        .render_report(&mut report, &error)
        .expect("the report should render");
    assert_eq!(
        report.lines().collect::<Vec<_>>(),
        [
            "an index refused a value (field \"tags\"[1]): the value is too long for a block \
             ORE term: it is longer than 1023 bytes, text counted by its fold",
            "    Diagnostic severity: error",
            "    Caused by: the value is too long for a block ORE term: it is longer than 1023 \
             bytes, text counted by its fold",
            "diagnostic help: The cause says why the index has no term for the value. The \
             place names the field and each element on the way to the value.",
            "diagnostic code: stack_encrypt::index_refused",
        ],
        "the report should name the place, the cause, the help, and the code"
    );
}

/// Every error type's structured fields, one variant per arm. A binding
/// hands these over as they are, so a field that goes missing or changes
/// name is a break for every caller that reads it.
fn every_payload() -> Vec<(Box<dyn crate::ErrorPayload>, serde_json::Value)> {
    use serde_json::json;
    let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let payloads: Vec<(Box<dyn crate::ErrorPayload>, serde_json::Value)> = vec![
        (
            Box::new(Error::Kms(crate::kms::Error::GenerateKey(
                crate::kms::GenerateKeyError::InvalidNumberOfKeys {
                    expected: 3,
                    received: 2,
                },
            ))),
            json!({ "expected": 3, "received": 2 }),
        ),
        (
            Box::new(Error::Term(TermError::Bytes(
                TermBytesError::WrongEqualityTermLength(31),
            ))),
            json!({ "len": 31 }),
        ),
        (
            Box::new(Error::Plan(PlanError::NoSuchField {
                field: "age".into(),
            })),
            json!({ "field": "age" }),
        ),
        (
            Box::new(Error::Input(Box::new(
                crate::error::refusal::Error::Predicate {
                    field: None,
                    reason: crate::error::refusal::Reason::JsonPredicateSyntax,
                    construct: "a path",
                    at: 3,
                },
            ))),
            json!({ "reason": "json_predicate_syntax", "construct": "a path", "at": 3 }),
        ),
        (
            Box::new(Error::KeyCountMismatch {
                expected: 2,
                received: 1,
            }),
            json!({ "expected": 2, "received": 1 }),
        ),
        (
            Box::new(Error::DescriptorTooLong { len: 513 }),
            json!({ "len": 513, "limit": Descriptor::MAX_LEN }),
        ),
        (
            Box::new(Error::PathSegment {
                index: 1,
                why: crate::context::SegmentError::LeadingOrTrailingWhitespace,
            }),
            json!({ "index": 1, "rule": "leading_or_trailing_whitespace" }),
        ),
        (
            Box::new(Error::PathSegment {
                index: 0,
                why: crate::context::SegmentError::Empty,
            }),
            json!({ "index": 0, "rule": "empty" }),
        ),
        (
            Box::new(Error::PathSegment {
                index: 2,
                why: crate::context::SegmentError::ControlCharacter,
            }),
            json!({ "index": 2, "rule": "control_character" }),
        ),
        (
            Box::new(Error::ContextMismatch {
                stored: Descriptor::of(("users", "email")),
            }),
            json!({
                "stored_len": Descriptor::of(("users", "email")).len(),
                "stored_parts": 2,
            }),
        ),
        (
            Box::new(Error::KeysetMismatch { left: a, right: b }),
            json!({ "left": a.to_string(), "right": b.to_string() }),
        ),
        (Box::new(Error::Aead), json!({})),
        (
            Box::new(Error::OpenedType { expected: "i32" }),
            json!({ "expected": "i32" }),
        ),
        (
            Box::new(Error::JsonWrongEntry {
                expected: "the entry at the path asked for",
            }),
            json!({ "expected": "the entry at the path asked for" }),
        ),
        (
            Box::new(Error::JsonWildcardTruncated { bound: 64 }),
            json!({ "bound": 64 }),
        ),
        (
            Box::new(SealedValueError::UnknownVersion(9)),
            json!({ "version": 9 }),
        ),
        (
            Box::new(SealedValueError::TagTooLong(70_000)),
            json!({ "len": 70_000 }),
        ),
        (Box::new(SealedValueError::Truncated), json!({})),
        (
            Box::new(TermError::Bytes(TermBytesError::OddMatchTermsLength(3))),
            json!({ "len": 3 }),
        ),
        (Box::new(TermError::EmptyTermText), json!({})),
        (Box::new(TermError::NoEqualityTerm), json!({})),
        (Box::new(TermError::NoOrderTerm), json!({})),
        (
            Box::new(TermError::Normalize(
                recipher_normalize::NormalizeError::UnassignedCodePoint,
            )),
            json!({}),
        ),
        (
            Box::new(TermBytesError::MalformedCllwCiphertext(5)),
            json!({ "len": 5 }),
        ),
        (
            Box::new(TermBytesError::MalformedOreBlockCiphertext(7)),
            json!({ "len": 7 }),
        ),
        (Box::new(TermError::OreBlockTooLong), json!({})),
        (Box::new(TermError::OreBlockTrailingNul), json!({})),
        (
            Box::new(TermBytesError::MatchPositionOutOfRange {
                position: 900,
                filter_size: 256,
            }),
            json!({ "filter_size": 256 }),
        ),
        (Box::new(LabelError::Empty), json!({})),
        (
            Box::new(LabelError::EmptySegment { index: 1 }),
            json!({ "segment": 1 }),
        ),
        (
            Box::new(LabelError::Reserved {
                index: 0,
                found: '(',
            }),
            json!({ "segment": 0 }),
        ),
        (
            Box::new(PlanError::ContextLabel(LabelError::Separator { index: 2 })),
            json!({ "segment": 2 }),
        ),
        (
            Box::new(PlanError::FieldLabel {
                field: "age".into(),
                source: LabelError::ReservedPrefix { index: 1 },
            }),
            json!({ "segment": 1, "field": "age" }),
        ),
        (
            Box::new(PlanError::DuplicateField {
                field: "age".into(),
            }),
            json!({ "field": "age" }),
        ),
        (
            Box::new(PlanError::SharedIdentity {
                identity: "age".into(),
                first: "age".into(),
                second: "years".into(),
            }),
            json!({ "identity": "age", "first": "age", "second": "years" }),
        ),
        (
            Box::new(PlanError::DuplicateIndex {
                at: "age".into(),
                index: "eq",
            }),
            json!({ "field": "age", "index": "eq" }),
        ),
        (
            Box::new(PlanError::FieldType {
                field: "age".into(),
                expected: "int64",
            }),
            json!({ "field": "age", "expected": "int64" }),
        ),
        (
            Box::new(PlanError::TwoContextSources {
                first: "the plan",
                second: "the call",
            }),
            json!({ "first": "the plan", "second": "the call" }),
        ),
        (Box::new(PlanError::BindInQuery), json!({})),
    ];
    // The builder error's fields come through the box.
    #[cfg(feature = "http")]
    let payloads = {
        let mut payloads = payloads;
        payloads.push((
            Box::new(Error::from(
                crate::kms::StackKmsBuilderError::InvalidEndpoint {
                    env_var: "CS_ZEROKMS_HOST",
                    source: crate::kms::InvalidEndpoint::Userinfo,
                },
            )),
            json!({ "env_var": "CS_ZEROKMS_HOST" }),
        ));
        payloads
    };
    #[cfg(feature = "dynamic")]
    let payloads = payloads.into_iter().chain(dynamic_payloads()).collect();
    payloads
}

#[cfg(feature = "dynamic")]
fn dynamic_payloads() -> Vec<(Box<dyn crate::ErrorPayload>, serde_json::Value)> {
    use crate::dynamic::{Error, Reason, TargetError, ValueKind};
    use crate::error::refusal::{Path, Step};
    use crate::target::IndexSpec;
    use serde_json::json;
    let name = || "email".to_string();
    let target = || "TextEq".to_string();
    vec![
        (
            Box::new(Error::Target(TargetError::Unknown { name: target() })),
            json!({ "target": "TextEq" }),
        ),
        (
            Box::new(Error::Cipher(crate::Error::KeyCountMismatch {
                expected: 2,
                received: 1,
            })),
            json!({ "expected": 2, "received": 1 }),
        ),
        (
            Box::new(Error::Term {
                field: Some(name()),
                kind: IndexSpec::Equality,
            }),
            json!({ "index": "eq", "field": "email" }),
        ),
        (
            Box::new(Error::bad_context(Reason::EmptyContext).in_field("email")),
            json!({ "field": "email", "reason": "empty_context" }),
        ),
        (
            Box::new(Error::bad_record(Reason::NoCiphertextNode)),
            json!({ "reason": "no_ciphertext_node" }),
        ),
        (
            Box::new(Error::bad_record(Reason::NoTermNode)),
            json!({ "reason": "no_term_node" }),
        ),
        (
            Box::new(Error::bad_record(Reason::ExtraNode)),
            json!({ "reason": "extra_node" }),
        ),
        (
            Box::new(Error::Record {
                field: None,
                row: Some(2),
                reason: Reason::NotAnObject,
                found: Some(crate::dynamic::Found::Sealed),
            }),
            json!({ "reason": "not_an_object", "row": 2, "found": "sealed" }),
        ),
        (
            Box::new(Error::SourceFailed {
                place: Path::new(vec![Step::Key(name())]),
                row: Some(0),
                cause: recipher_aead::plaintext::SourceError::msg("getter threw"),
            }),
            json!({ "field": "email", "place": ["email"], "reason": "source_failed", "row": 0 }),
        ),
        (
            // The code of the cause, then the place and the row.
            Box::new(Error::IndexRefused {
                place: Path::new(vec![Step::Key(String::from("tags")), Step::Index(1)]),
                row: Some(2),
                cause: TermError::OreBlockTooLong,
            }),
            json!({
                "cause": "stack_encrypt::ore_block_too_long",
                "field": "tags",
                "place": ["tags", 1],
                "row": 2
            }),
        ),
        (
            // A field is a string. An element is an integer.
            Box::new(Error::Source {
                place: Path::new(vec![Step::Key(String::from("tags")), Step::Index(0)]),
                row: Some(3),
                reason: Reason::NotAScalar,
                found: None,
            }),
            json!({ "field": "tags", "place": ["tags", 0], "reason": "not_a_scalar", "row": 3 }),
        ),
        (
            // A place with no steps is left out.
            Box::new(Error::bad_source(Reason::Unframeable)),
            json!({ "reason": "unframeable" }),
        ),
        (
            // One value names no field, even after `in_field`.
            Box::new(
                Error::bad_value(
                    Reason::NotAScalar,
                    crate::dynamic::Found::Kind(ValueKind::Array),
                )
                .in_field("email"),
            ),
            json!({ "reason": "not_a_scalar", "found": "array" }),
        ),
        (
            Box::new(Error::UntypedIndex { field: name() }),
            json!({ "field": "email" }),
        ),
        (
            Box::new(
                Error::Predicate {
                    field: None,
                    reason: Reason::JsonPredicateUnsupported,
                    construct: "`like_regex`",
                    at: 4,
                }
                .in_field("email"),
            ),
            json!({
                "field": "email",
                "reason": "json_predicate_unsupported",
                "construct": "`like_regex`",
                "at": 4
            }),
        ),
        (Box::new(Error::Internal), json!({})),
        (
            Box::new(TargetError::NoTargets { name: target() }),
            json!({ "target": "TextEq" }),
        ),
        (
            Box::new(TargetError::Unproducible {
                name: target(),
                reason: "block ORE".into(),
            }),
            json!({ "target": "TextEq", "reason": "block ORE" }),
        ),
        (
            Box::new(TargetError::ContextField {
                name: name(),
                context_field: "tenant".into(),
            }),
            json!({ "field": "email", "context_field": "tenant" }),
        ),
        // Before the lowering names the field, there is none to give.
        (
            Box::new(TargetError::ContextField {
                name: String::new(),
                context_field: "tenant".into(),
            }),
            json!({ "context_field": "tenant" }),
        ),
        (
            Box::new(TargetError::Kind {
                name: name(),
                target: target(),
                expected: Some(ValueKind::String),
                declared: ValueKind::UInt64,
            }),
            json!({
                "field": "email",
                "target": "TextEq",
                "expected": "string",
                "declared": "uint64",
            }),
        ),
        (
            Box::new(TargetError::Column {
                name: name(),
                label: "app/users/email".into(),
                reason: "two segments".into(),
            }),
            json!({
                "field": "email",
                "label": "app/users/email",
                "reason": "two segments",
            }),
        ),
        (
            Box::new(TargetError::Plaintext {
                name: name(),
                target: target(),
                expected: Some(ValueKind::String),
                found: None,
            }),
            json!({
                "field": "email",
                "target": "TextEq",
                "expected": "string",
                "found": null,
            }),
        ),
        (
            Box::new(TargetError::Stored {
                name: name(),
                target: target(),
                reason: "not JSON".into(),
            }),
            json!({ "field": "email", "target": "TextEq", "reason": "not JSON" }),
        ),
        (
            Box::new(TargetError::Other(Box::new(std::io::Error::other("boom")))),
            json!({}),
        ),
    ]
}

#[test]
fn every_payload_carries_its_fields() {
    for (error, expected) in every_payload() {
        assert_eq!(
            serde_json::Value::Object(error.payload()),
            expected,
            "{error:?}"
        );
    }
}
