//! The language-neutral record-scalars-v1 profile. See conformance/stack-encrypt.
#![cfg(feature = "dynamic")]

mod common;

use stack_encrypt::AsProtectedRef as _;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use common::conformance::{refusal, stored_outputs, value, Input};
use common::frames::{frame, object};
use common::{hex, unhex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use stack_encrypt::dynamic::{self, frame::OwnedFrame, record, Fidelity, NoTargets, Op, Operand};
use stack_encrypt::target::IndexSpec;
use stack_encrypt::value::Uuid;
use stack_encrypt::{
    CipherText, Ciphertext, Error, KeysetCipher, Label, SealedValue, StackCipherText,
};

const PROFILE: &str = "record-scalars-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    version: u32,
    profile: String,
    seed: String,
    context: Vec<String>,
    field: String,
    required_capabilities: Vec<String>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    kind: String,
    input: Input,
    /// Other spellings of a UUID input's text, in another letter case,
    /// that a host's UUID parser must read as the same UUID.
    #[serde(default)]
    spellings: Vec<String>,
    expected_error: Option<ExpectedError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedError {
    code: String,
    reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Artifacts {
    version: u32,
    profile: String,
    producer: String,
    cases: BTreeMap<String, Artifact>,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct Artifact {
    frame: String,
    ciphertext: String,
    equality: String,
}

/// The UUID a corpus text spells. `value` has already held an input's text
/// to the canonical lowercase spelling; a case's `spellings` are checked
/// against it before they reach here.
fn parse_uuid(text: &str) -> uuid::Uuid {
    uuid::Uuid::try_parse(text).expect("a hyphenated UUID")
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/stack-encrypt/v1")
}

fn plan(corpus: &Corpus, case: &Case) -> record::Plan {
    let mut context = corpus.context.clone();
    context.push(corpus.field.clone());
    let declaration = json!({corpus.field.clone(): {
        "context": context, "outputs": ["c", "eq"], "type": case.kind,
    }});
    record::plan(
        recipher_frame::serde::to_vec(&declaration)
            .unwrap()
            .as_protected_ref(),
    )
    .unwrap()
}

fn stored(corpus: &Corpus, artifact: &Artifact) -> StackCipherText {
    CipherText::Map(vec![(
        corpus.field.clone(),
        CipherText::Map(vec![
            (
                "c".into(),
                CipherText::Single(SealedValue::from_bytes(&unhex(&artifact.ciphertext)).unwrap()),
            ),
            (
                "eq".into(),
                CipherText::Passthrough(common::passthrough(unhex(&artifact.equality))),
            ),
        ]),
    )])
}

// Exercise the owned scalar API independently of dynamic record lowering.
async fn scalar(
    keyset: &KeysetCipher<'_, common::DeterministicSource>,
    input: &Input,
    context: &Label,
) -> Ciphertext {
    macro_rules! seal {
        ($value:expr) => {
            keyset
                .encrypt_with_context($value, context.clone())
                .await
                .unwrap()
        };
    }
    match input.kind.as_str() {
        "int32" => seal!(input.text.parse::<i32>().unwrap()),
        "int64" => seal!(input.text.parse::<i64>().unwrap()),
        "uint64" => seal!(input.text.parse::<u64>().unwrap()),
        "bool" => seal!(input.text.parse::<bool>().unwrap()),
        "string" => seal!(input.text.clone()),
        "uuid" => seal!(Uuid::new(parse_uuid(&input.text))),
        other => panic!("unsupported scalar {other}"),
    }
}

async fn open_scalar(
    keyset: &KeysetCipher<'_, common::DeterministicSource>,
    bytes: &[u8],
    kind: &str,
    context: &Label,
) -> OwnedFrame {
    let ct = Ciphertext::from_bytes(bytes).unwrap();
    macro_rules! open {
        ($ty:ty) => {
            frame(
                keyset
                    .decrypt_with_context::<$ty>(ct, context.clone())
                    .await
                    .unwrap(),
            )
        };
    }
    match kind {
        "int32" => open!(i32),
        "int64" => open!(i64),
        "uint64" => open!(u64),
        "bool" => open!(bool),
        "string" => open!(String),
        "uuid" => open!(Uuid),
        other => panic!("unsupported scalar {other}"),
    }
}

#[tokio::test]
async fn shared_record_scalar_profile() {
    let corpus: Corpus = serde_json::from_slice(
        &std::fs::read(root().join("record-scalars-v1.cases.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(corpus.version, 1);
    assert_eq!(corpus.profile, PROFILE);
    assert_eq!(
        corpus.required_capabilities,
        ["records", "equality", "context-binding", "query-errors"]
    );
    assert!(!corpus.cases.is_empty());
    let ids: BTreeSet<_> = corpus.cases.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), corpus.cases.len(), "duplicate case IDs");
    assert!(!ids.contains(""));
    let positive_ids: BTreeSet<_> = corpus
        .cases
        .iter()
        .filter(|c| c.expected_error.is_none())
        .map(|c| c.id.as_str())
        .collect();
    assert!(!positive_ids.is_empty());

    for case in &corpus.cases {
        assert!(
            case.spellings.is_empty() || case.input.kind == "uuid",
            "{}: only a UUID input has other spellings",
            case.id
        );
        for spelling in &case.spellings {
            assert!(
                spelling != &case.input.text && spelling.eq_ignore_ascii_case(&case.input.text),
                "{}: {spelling} is not the input's text in another letter case",
                case.id
            );
        }
    }

    let update = std::env::var("STACK_CONFORMANCE_UPDATE").as_deref() == Ok("1");
    let imported = std::env::var_os("STACK_CONFORMANCE_INPUT");
    assert!(
        !(update && imported.is_some()),
        "cannot update from external artifacts"
    );
    let baseline: Option<Artifacts> = if update {
        None
    } else {
        let file = imported
            .map(PathBuf::from)
            .unwrap_or_else(|| root().join("record-scalars-v1.expected.rust-native.json"));
        let artifacts: Artifacts = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert_eq!(artifacts.version, 1);
        assert_eq!(artifacts.profile, PROFILE);
        assert!(!artifacts.producer.is_empty());
        assert_eq!(
            artifacts
                .cases
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            positive_ids
        );
        Some(artifacts)
    };
    // An update keeps the frozen ciphertext of a case whose frame and
    // equality term have not changed, so the diff shows only the cases that
    // did. The kept ciphertext is opened below as any reference is.
    let previous: Option<Artifacts> = update
        .then(|| std::fs::read(root().join("record-scalars-v1.expected.rust-native.json")).ok())
        .flatten()
        .map(|bytes| serde_json::from_slice(&bytes).unwrap());

    let cipher =
        common::deterministic_cipher(unhex(&corpus.seed).try_into().expect("32-byte seed")).await;
    let keyset = cipher.default_keyset();
    let context = Label::new(corpus.context.iter().chain(std::iter::once(&corpus.field))).unwrap();
    let (counting, generates, retrieves) = common::counting_cipher().await;
    let mut output = Artifacts {
        version: 1,
        profile: PROFILE.into(),
        producer: format!("rust-native/stack-encrypt-{}", env!("CARGO_PKG_VERSION")),
        cases: BTreeMap::new(),
    };

    for case in &corpus.cases {
        eprintln!("conformance: {}", case.id);
        let plan = plan(&corpus, case);
        if let Some(expected) = &case.expected_error {
            let scope = counting.default_keyset();
            let error = match dynamic::query_term(
                &scope,
                &plan,
                &corpus.field,
                Op::Eq,
                value(&case.input),
                &NoTargets,
            ) {
                Err(error) => error,
                Ok(_) => panic!("{}: expected preflight rejection", case.id),
            };
            refusal(&error, &expected.code, &expected.reason, &corpus.field);
            assert_eq!(generates.load(Ordering::SeqCst), 0);
            assert_eq!(retrieves.load(Ordering::SeqCst), 0);
            continue;
        }
        assert_eq!(case.kind, case.input.kind);
        let input = value(&case.input);
        let expected_row = object(vec![(corpus.field.clone(), value(&case.input))]);
        let fresh = record::encrypt(&keyset, &expected_row, &plan)
            .unwrap()
            .await
            .unwrap();
        let stored_term = stored_outputs(&fresh, &corpus.field).unwrap().0;
        let opened = record::decrypt(keyset.clone(), fresh, &plan, None)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            opened.frame().as_bytes(),
            expected_row.frame().as_bytes(),
            "{}: record roundtrip",
            case.id
        );

        let term = dynamic::query_term(
            &keyset,
            &plan,
            &corpus.field,
            Op::Eq,
            value(&case.input),
            &NoTargets,
        )
        .unwrap()
        .await
        .unwrap();
        assert_eq!(term.operator(), Op::Eq);
        assert_eq!(term.index(), &IndexSpec::Equality);
        assert_eq!(term.fidelity(), Fidelity::Exact);
        assert_eq!(term.encoding(), "bytes");
        assert_eq!(term.domain(), None);
        let Operand::One(term) = term.operand() else {
            panic!("expected one equality term")
        };
        assert_eq!(&stored_term, term, "{}: stored equality", case.id);
        let ct = scalar(&keyset, &case.input, &context).await;
        let artifact = Artifact {
            frame: hex(input.frame().as_bytes()),
            ciphertext: hex(&ct.to_bytes()),
            equality: hex(term),
        };
        for spelling in &case.spellings {
            let spelt = frame(Uuid::new(parse_uuid(spelling)));
            assert_eq!(
                hex(spelt.frame().as_bytes()),
                artifact.frame,
                "{}: the spelling {spelling}",
                case.id
            );
        }
        let kept = previous
            .as_ref()
            .and_then(|p| p.cases.get(&case.id))
            .filter(|old| old.frame == artifact.frame && old.equality == artifact.equality);
        let reference = baseline
            .as_ref()
            .map(|a| &a.cases[&case.id])
            .or(kept)
            .unwrap_or(&artifact);
        assert_eq!(artifact.frame, reference.frame, "{}: typed frame", case.id);
        assert_eq!(
            artifact.equality, reference.equality,
            "{}: equality bytes",
            case.id
        );
        for (origin, candidate) in [("fresh", &artifact), ("reference", reference)] {
            let opened =
                open_scalar(&keyset, &unhex(&candidate.ciphertext), &case.kind, &context).await;
            assert_eq!(
                opened.frame().as_bytes(),
                input.frame().as_bytes(),
                "{}: {origin} scalar cross-open",
                case.id
            );
            let opened = record::decrypt(keyset.clone(), stored(&corpus, candidate), &plan, None)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(
                opened.frame().as_bytes(),
                expected_row.frame().as_bytes(),
                "{}: {origin} record cross-open",
                case.id
            );
        }

        let mut wrong = corpus.context.clone();
        wrong.push("wrong".into());
        wrong.push(corpus.field.clone());
        let wrong = Label::new(wrong).unwrap();
        let result = keyset
            .decrypt_tree::<OwnedFrame, _>(
                CipherText::Single(SealedValue::from_bytes(&unhex(&reference.ciphertext)).unwrap()),
                wrong,
            )
            .await;
        assert!(
            matches!(result, Err(Error::Kms(stack_kms::Error::RetrieveKey(
            stack_kms::RetrieveKeyError::RequestFailed(ref error)
        ))) if matches!(error.kind, zerokms_protocol::ViturRequestErrorKind::Forbidden)),
            "{}: wrong context: {result:?}",
            case.id
        );
        let written = if update { reference.clone() } else { artifact };
        output.cases.insert(case.id.clone(), written);
    }
    if update {
        std::fs::write(
            root().join("record-scalars-v1.expected.rust-native.json"),
            serde_json::to_string_pretty(&output).unwrap() + "\n",
        )
        .unwrap();
    }
    if let Some(path) = std::env::var_os("STACK_CONFORMANCE_OUTPUT") {
        std::fs::write(path, serde_json::to_string_pretty(&output).unwrap() + "\n").unwrap();
    }
}
